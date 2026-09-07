/*
 * Mosaic — process-semantics compatibility analysis.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#include <mosaic/compatibility/ProcessSemantics.h>

#include <algorithm>
#include <string_view>

namespace mosaic::compatibility {
namespace {

std::string_view canonicalSymbol(std::string_view symbol) {
    while (!symbol.empty() && symbol.front() == '_') symbol.remove_prefix(1);
    return symbol;
}

bool isOneOf(std::string_view value, std::initializer_list<std::string_view> names) {
    return std::find(names.begin(), names.end(), value) != names.end();
}

bool processSymbol(std::string_view symbol) {
    const auto name = canonicalSymbol(symbol);
    return isOneOf(name, {
        "fork", "vfork",
        "posix_spawn", "posix_spawnp",
        "execv", "execve", "execvp", "execvP", "fexecve",
        "execl", "execle", "execlp",
        "wait", "waitpid", "wait3", "wait4", "waitid",
        "system", "popen", "pclose",
    });
}

}  // namespace

ProcessSemanticsProfile ProcessSemanticsInspector::inspect(const loader::ImageInfo& image) const {
    ProcessSemanticsProfile profile;
    for (const auto& symbol : image.importedSymbols) {
        if (!processSymbol(symbol)) continue;
        profile.importedProcessSymbols.push_back(symbol);
        const auto name = canonicalSymbol(symbol);
        profile.usesFork |= name == "fork";
        profile.usesVFork |= name == "vfork";
        profile.usesSpawn |= name == "posix_spawn" || name == "posix_spawnp";
        profile.usesExec |= isOneOf(name, {
            "execv", "execve", "execvp", "execvP", "fexecve",
            "execl", "execle", "execlp",
        });
        profile.usesWait |= isOneOf(name, {"wait", "waitpid", "wait3", "wait4", "waitid"});
        profile.usesShellHelpers |= isOneOf(name, {"system", "popen", "pclose"});
    }

    if (!profile.usesProcessPrimitives()) {
        profile.strategy = ProcessExecutionStrategy::None;
        profile.rationale = "No process-control imports were detected in the main image.";
        return profile;
    }

    const bool hasForkPrimitive = profile.usesFork || profile.usesVFork;
    profile.forkExecPatternLikely = hasForkPrimitive && profile.usesExec && profile.usesWait;

    if (!hasForkPrimitive) {
        profile.strategy = ProcessExecutionStrategy::Brokered;
        profile.brokerVirtualizable = true;
        profile.rationale =
            "Process usage is expressible through Mosaic's brokered spawn/exec/wait surface.";
        return profile;
    }

    if (profile.forkExecPatternLikely || profile.usesSpawn) {
        profile.strategy = ProcessExecutionStrategy::ForkExecRewrite;
        profile.brokerVirtualizable = true;
        profile.rationale =
            "fork/vfork is paired with exec/wait-style process control and is a candidate for a semantics-preserving broker rewrite.";
        return profile;
    }

    profile.strategy = ProcessExecutionStrategy::GuestProcessClone;
    profile.requiresAddressSpaceClone = true;
    profile.rationale =
        "fork/vfork is imported without a recognizable exec/wait handoff; transparent support requires cloning guest process state rather than emulating only spawn.";
    return profile;
}

ProcessBackendPlan planProcessBackend(
    const ProcessSemanticsProfile& profile,
    const ProcessBackendCapabilities& capabilities) {
    ProcessBackendPlan plan;
    switch (profile.strategy) {
        case ProcessExecutionStrategy::None:
            plan.backend = ProcessBackendKind::None;
            plan.available = true;
            plan.rationale = "The image does not require process virtualization.";
            return plan;
        case ProcessExecutionStrategy::Brokered:
            if (capabilities.commandBroker) {
                plan.backend = ProcessBackendKind::CommandBroker;
                plan.available = true;
                plan.rationale = "The active command broker can service the requested process primitives.";
            } else if (capabilities.isolatedWorkerPool) {
                plan.backend = ProcessBackendKind::IsolatedWorkerPool;
                plan.available = true;
                plan.rationale = "An isolated worker pool can service subprocess launches without host fork().";
            } else {
                plan.backend = ProcessBackendKind::CommandBroker;
                plan.available = false;
                plan.rationale = "The image needs brokered subprocess execution, but no process backend is active.";
            }
            return plan;
        case ProcessExecutionStrategy::ForkExecRewrite:
            plan.backend = ProcessBackendKind::ForkExecRewrite;
            plan.available = capabilities.forkExecRewrite;
            plan.requiresPreparation = !capabilities.forkExecRewrite;
            plan.rationale = capabilities.forkExecRewrite
                ? "The execution backend can rewrite the recognized fork/exec handoff into a brokered child launch."
                : "A fork/exec handoff was detected, but the selected execution backend has not enabled the rewrite pass.";
            return plan;
        case ProcessExecutionStrategy::GuestProcessClone:
            plan.backend = ProcessBackendKind::GuestProcessClone;
            plan.available = capabilities.guestProcessClone;
            plan.requiresPreparation = !capabilities.guestProcessClone;
            plan.rationale = capabilities.guestProcessClone
                ? "The execution backend can clone explicit guest process state."
                : "The image requires true guest process-state cloning; spawn-only virtualization is insufficient.";
            return plan;
    }
    return plan;
}

const char* processExecutionStrategyName(ProcessExecutionStrategy strategy) noexcept {
    switch (strategy) {
        case ProcessExecutionStrategy::None: return "none";
        case ProcessExecutionStrategy::Brokered: return "brokered";
        case ProcessExecutionStrategy::ForkExecRewrite: return "fork-exec-rewrite";
        case ProcessExecutionStrategy::GuestProcessClone: return "guest-process-clone";
    }
    return "none";
}

const char* processBackendKindName(ProcessBackendKind backend) noexcept {
    switch (backend) {
        case ProcessBackendKind::None: return "none";
        case ProcessBackendKind::CommandBroker: return "command-broker";
        case ProcessBackendKind::IsolatedWorkerPool: return "isolated-worker-pool";
        case ProcessBackendKind::ForkExecRewrite: return "fork-exec-rewrite";
        case ProcessBackendKind::GuestProcessClone: return "guest-process-clone";
    }
    return "none";
}

}  // namespace mosaic::compatibility
