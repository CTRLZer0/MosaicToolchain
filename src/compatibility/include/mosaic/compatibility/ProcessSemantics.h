/*
 * Mosaic — process-semantics compatibility analysis.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Classifies process primitives imported by a Mach-O image so the runtime can
 * select broker virtualization, fork->exec rewriting, or a stronger guest
 * process-clone backend without application-specific policy.
 */
#pragma once

#include <string>
#include <vector>

#include <mosaic/loader/MachOLoader.h>

namespace mosaic::compatibility {

enum class ProcessExecutionStrategy {
    None,
    Brokered,
    ForkExecRewrite,
    GuestProcessClone,
};

enum class ProcessBackendKind {
    None,
    CommandBroker,
    IsolatedWorkerPool,
    ForkExecRewrite,
    GuestProcessClone,
};

struct ProcessBackendCapabilities {
    bool commandBroker = false;
    bool isolatedWorkerPool = false;
    bool forkExecRewrite = false;
    bool guestProcessClone = false;
};

struct ProcessBackendPlan {
    ProcessBackendKind backend = ProcessBackendKind::None;
    bool available = true;
    bool requiresPreparation = false;
    std::string rationale;
};

struct ProcessSemanticsProfile {
    ProcessExecutionStrategy strategy = ProcessExecutionStrategy::None;
    std::vector<std::string> importedProcessSymbols;
    bool usesFork = false;
    bool usesVFork = false;
    bool usesSpawn = false;
    bool usesExec = false;
    bool usesWait = false;
    bool usesShellHelpers = false;
    bool brokerVirtualizable = false;
    bool forkExecPatternLikely = false;
    bool requiresAddressSpaceClone = false;
    std::string rationale;

    bool usesProcessPrimitives() const {
        return usesFork || usesVFork || usesSpawn || usesExec || usesWait || usesShellHelpers;
    }
};

class ProcessSemanticsInspector {
public:
    ProcessSemanticsProfile inspect(const loader::ImageInfo& image) const;
};

ProcessBackendPlan planProcessBackend(
    const ProcessSemanticsProfile& profile,
    const ProcessBackendCapabilities& capabilities);

const char* processExecutionStrategyName(ProcessExecutionStrategy strategy) noexcept;
const char* processBackendKindName(ProcessBackendKind backend) noexcept;

}  // namespace mosaic::compatibility
