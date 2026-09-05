/*
 * Mosaic — Compatibility Engine CLI.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: complete command-line frontend for support projects, packs, static
 * analysis, runtime learning and performance diagnostics.
 * Changelog:
 * - 2026-08-30: initial engine-first CLI.
 */
#include <mosaic/compatibility/CompatibilityEngine.h>
#include <mosaic/compatibility/SupportProject.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace mc = mosaic::compatibility;

namespace {

using Args = std::vector<std::string>;

void usage() {
    std::cout
        << "mosaic-compat — Mosaic compatibility engine CLI\n\n"
        << "Usage:\n"
        << "  mosaic-compat analyze <App.app> [--pack-dir DIR] [--profiles DIR] [--knowledge FILE] [--json]\n"
        << "  mosaic-compat suggest <App.app> [--pack-dir DIR] [--profiles DIR] [--knowledge FILE] [--json]\n"
        << "  mosaic-compat learn <runtime.log> --knowledge FILE [--pack-dir DIR]\n"
        << "  mosaic-compat knowledge <FILE> [--pack-dir DIR] [--json]\n"
        << "  mosaic-compat registry [--json]\n"
        << "  mosaic-compat benchmark <App.app> [--iterations N] [--pack-dir DIR] [--profiles DIR]\n"
        << "  mosaic-compat build <project.mosaicproj> -o <pack.mosaicpack>\n"
        << "  mosaic-compat project init <project.mosaicproj> --name NAME --id IDENTIFIER [--version V] [--min-mosaic V]\n"
        << "  mosaic-compat project validate <project.mosaicproj>\n"
        << "  mosaic-compat project list <project.mosaicproj>\n"
        << "  mosaic-compat project add-shim <project.mosaicproj> --component C --category C --install-name PATH\n"
        << "      --implementation <nativeForwarded|nativeAugmented|mosaicReimplementation|compatibilityFallback>\n"
        << "      --maturity <implemented|functionalSubset|fallback|stubOnly> [--sdk SDK] [--notes TEXT]\n"
        << "  mosaic-compat project remove-shim <project.mosaicproj> --component C\n"
        << "  mosaic-compat pack validate <pack.mosaicpack>\n"
        << "  mosaic-compat pack inspect <pack.mosaicpack> [--json]\n"
        << "  mosaic-compat pack apply-dir <DIR>\n";
}

std::optional<std::string> optionValue(const Args& args, std::string_view option) {
    for (size_t i = 0; i + 1 < args.size(); ++i) {
        if (args[i] == option) return args[i + 1];
    }
    return std::nullopt;
}

bool hasFlag(const Args& args, std::string_view flag) {
    return std::find(args.begin(), args.end(), flag) != args.end();
}

bool writeBytes(const std::filesystem::path& path, std::span<const std::byte> bytes) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    if (!stream) return false;
    if (!bytes.empty()) {
        stream.write(reinterpret_cast<const char*>(bytes.data()),
                     static_cast<std::streamsize>(bytes.size()));
    }
    return static_cast<bool>(stream);
}

void appendJsonEscaped(std::ostream& out, std::string_view value) {
    constexpr char hex[] = "0123456789abcdef";
    out << '"';
    for (const unsigned char c : value) {
        switch (c) {
            case '"': out << "\\\""; break;
            case '\\': out << "\\\\"; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (c < 0x20) {
                    out << "\\u00" << hex[(c >> 4) & 0xf] << hex[c & 0xf];
                } else {
                    out << static_cast<char>(c);
                }
                break;
        }
    }
    out << '"';
}

mc::CompatibilityEngineOptions engineOptions(const Args& args) {
    mc::CompatibilityEngineOptions options;
    if (const auto value = optionValue(args, "--pack-dir")) options.supportPackDirectory = *value;
    if (const auto value = optionValue(args, "--profiles")) options.profileDirectory = *value;
    if (const auto value = optionValue(args, "--cache-capacity")) {
        try {
            options.cacheCapacity = static_cast<size_t>(std::stoull(*value));
            options.enableCache = options.cacheCapacity != 0;
        } catch (...) {
            options.cacheCapacity = 64;
        }
    }
    return options;
}

bool loadOptionalKnowledge(mc::CompatibilityEngine& engine, const Args& args) {
    const auto path = optionValue(args, "--knowledge");
    if (!path.has_value()) return true;
    std::error_code error;
    if (!std::filesystem::exists(*path, error)) return true;
    if (!engine.loadKnowledge(*path)) {
        std::cerr << "error: could not load knowledge file: " << *path << '\n';
        return false;
    }
    return true;
}

void printSuggestionText(const mc::CompatibilitySuggestion& suggestion) {
    std::cout << "- [" << mc::compatibilitySuggestionKindName(suggestion.kind) << "] "
              << (suggestion.component.empty() ? "unknown" : suggestion.component);
    if (!suggestion.subject.empty()) std::cout << " :: " << suggestion.subject;
    std::cout << "\n  confidence=" << std::fixed << std::setprecision(2) << suggestion.confidence
              << " evidence=" << suggestion.evidenceCount
              << " automatic=" << (suggestion.automatic ? "yes" : "no") << "\n  "
              << suggestion.rationale << '\n';
}

void printSuggestionsJson(const std::vector<mc::CompatibilitySuggestion>& suggestions) {
    std::cout << '[';
    for (size_t i = 0; i < suggestions.size(); ++i) {
        if (i != 0) std::cout << ',';
        const auto& suggestion = suggestions[i];
        std::cout << "{\"kind\":";
        appendJsonEscaped(std::cout, mc::compatibilitySuggestionKindName(suggestion.kind));
        std::cout << ",\"component\":";
        appendJsonEscaped(std::cout, suggestion.component);
        std::cout << ",\"subject\":";
        appendJsonEscaped(std::cout, suggestion.subject);
        std::cout << ",\"confidence\":" << std::fixed << std::setprecision(4)
                  << suggestion.confidence << ",\"evidenceCount\":" << suggestion.evidenceCount
                  << ",\"automatic\":" << (suggestion.automatic ? "true" : "false")
                  << ",\"rationale\":";
        appendJsonEscaped(std::cout, suggestion.rationale);
        std::cout << '}';
    }
    std::cout << ']';
}

int commandAnalyze(const Args& args, bool suggestionsOnly) {
    if (args.size() < 3) {
        usage();
        return 2;
    }
    mc::CompatibilityEngine engine(engineOptions(args));
    auto status = engine.initialize();
    if (!status) {
        std::cerr << "error: " << status.message << '\n';
        return 1;
    }
    if (!loadOptionalKnowledge(engine, args)) return 1;

    mc::CompatibilityEngineResult result;
    status = engine.analyze(args[2], result);
    if (!status) {
        std::cerr << "error: " << status.message << '\n';
        return 1;
    }

    if (hasFlag(args, "--json")) {
        if (suggestionsOnly) {
            printSuggestionsJson(result.suggestions);
            std::cout << '\n';
            return 0;
        }
        std::cout << "{\"bundleIdentifier\":";
        appendJsonEscaped(std::cout, result.report.identity.bundleIdentifier);
        std::cout << ",\"executable\":";
        appendJsonEscaped(std::cout, result.report.identity.executableName);
        std::cout << ",\"version\":";
        appendJsonEscaped(std::cout, result.report.identity.version);
        std::cout << ",\"state\":";
        appendJsonEscaped(std::cout, mc::compatibilityStateName(result.report.state));
        std::cout << ",\"executionPreference\":";
        appendJsonEscaped(std::cout, mc::executionPreferenceName(result.report.executionPreference));
        std::cout << ",\"reason\":";
        appendJsonEscaped(std::cout, result.report.reason);
        std::cout << ",\"fingerprint\":" << result.fingerprint
                  << ",\"cacheHit\":" << (result.cacheHit ? "true" : "false")
                  << ",\"prediction\":{\"outcome\":";
        appendJsonEscaped(std::cout, mc::compatibilityPredictionOutcomeName(result.prediction.outcome));
        std::cout << ",\"readinessScore\":" << result.prediction.readinessScore
                  << ",\"confidence\":" << std::fixed << std::setprecision(4)
                  << result.prediction.confidence
                  << ",\"runtimeSuccessEvidence\":" << result.prediction.runtimeSuccessEvidence
                  << ",\"runtimeFailureEvidence\":" << result.prediction.runtimeFailureEvidence
                  << ",\"blockerCount\":" << result.prediction.blockers.size()
                  << ",\"riskCount\":" << result.prediction.risks.size() << "}"
                  << ",\"suggestions\":";
        printSuggestionsJson(result.suggestions);
        std::cout << "}\n";
        return 0;
    }

    if (!suggestionsOnly) {
        std::cout << result.report.toMarkdown() << '\n';
        std::cout << "## End-to-end readiness\n\n"
                  << "outcome=" << mc::compatibilityPredictionOutcomeName(result.prediction.outcome)
                  << ", score=" << result.prediction.readinessScore << "/100"
                  << ", confidence=" << std::fixed << std::setprecision(2)
                  << result.prediction.confidence << "\n\n";
    }
    std::cout << "## Compatibility suggestions\n\n";
    if (result.suggestions.empty()) {
        std::cout << "No candidate changes.\n";
    } else {
        for (const auto& suggestion : result.suggestions) printSuggestionText(suggestion);
    }
    const auto stats = engine.stats();
    std::cout << "\nanalysis-cache: " << (result.cacheHit ? "hit" : "miss")
              << ", packs=" << stats.packsLoaded << ", rejected-packs=" << stats.packsRejected << '\n';
    return 0;
}

int commandLearn(const Args& args) {
    if (args.size() < 3) {
        usage();
        return 2;
    }
    const auto knowledgePath = optionValue(args, "--knowledge");
    if (!knowledgePath.has_value()) {
        std::cerr << "error: learn requires --knowledge FILE\n";
        return 2;
    }
    std::ifstream stream(args[2], std::ios::binary);
    if (!stream) {
        std::cerr << "error: could not open log: " << args[2] << '\n';
        return 1;
    }

    mc::CompatibilityEngine engine(engineOptions(args));
    auto status = engine.initialize();
    if (!status) {
        std::cerr << "error: " << status.message << '\n';
        return 1;
    }
    std::error_code fsError;
    if (std::filesystem::exists(*knowledgePath, fsError) && !engine.loadKnowledge(*knowledgePath)) {
        std::cerr << "error: invalid knowledge file: " << *knowledgePath << '\n';
        return 1;
    }

    uint64_t lines = 0;
    uint64_t learned = 0;
    std::string line;
    while (std::getline(stream, line)) {
        ++lines;
        if (engine.ingestLogLine(line)) ++learned;
    }
    if (!engine.saveKnowledge(*knowledgePath)) {
        std::cerr << "error: could not save knowledge file: " << *knowledgePath << '\n';
        return 1;
    }
    const auto stats = engine.stats();
    std::cout << "processed=" << lines << " learned=" << learned
              << " knowledge-entries=" << stats.knowledgeEntries << '\n';
    const auto suggestions = engine.knowledgeSuggestions();
    for (const auto& suggestion : suggestions) printSuggestionText(suggestion);
    return 0;
}

int commandKnowledge(const Args& args) {
    if (args.size() < 3) {
        usage();
        return 2;
    }
    mc::CompatibilityEngine engine(engineOptions(args));
    auto status = engine.initialize();
    if (!status) {
        std::cerr << "error: " << status.message << '\n';
        return 1;
    }
    if (!engine.loadKnowledge(args[2])) {
        std::cerr << "error: invalid knowledge file: " << args[2] << '\n';
        return 1;
    }
    const auto suggestions = engine.knowledgeSuggestions();
    if (hasFlag(args, "--json")) {
        const auto knowledge = engine.knowledgeSnapshot();
        std::cout << "{\"evidence\":" << engine.totalEvidence()
                  << ",\"entries\":" << knowledge.size()
                  << ",\"suggestions\":";
        printSuggestionsJson(suggestions);
        std::cout << "}\n";
        return 0;
    }
    const auto knowledge = engine.knowledgeSnapshot();
    std::cout << "evidence=" << engine.totalEvidence()
              << " entries=" << knowledge.size() << '\n';
    for (const auto& entry : knowledge) {
        std::cout << "- " << mc::runtimeObservationKindName(entry.kind) << " " << entry.component;
        if (!entry.subject.empty()) std::cout << " :: " << entry.subject;
        std::cout << " (" << entry.hits << ")\n";
    }
    std::cout << "\nSuggestions:\n";
    for (const auto& suggestion : suggestions) printSuggestionText(suggestion);
    return 0;
}

int commandBenchmark(const Args& args) {
    if (args.size() < 3) {
        usage();
        return 2;
    }
    size_t iterations = 25;
    if (const auto value = optionValue(args, "--iterations")) {
        try {
            iterations = std::max<size_t>(1, std::min<size_t>(10000, std::stoull(*value)));
        } catch (...) {
            std::cerr << "error: invalid --iterations value\n";
            return 2;
        }
    }
    mc::CompatibilityEngine engine(engineOptions(args));
    auto status = engine.initialize();
    if (!status) {
        std::cerr << "error: " << status.message << '\n';
        return 1;
    }
    const auto begin = std::chrono::steady_clock::now();
    for (size_t i = 0; i < iterations; ++i) {
        mc::CompatibilityEngineResult result;
        status = engine.analyze(args[2], result);
        if (!status) {
            std::cerr << "error: " << status.message << '\n';
            return 1;
        }
    }
    const auto end = std::chrono::steady_clock::now();
    const auto micros = std::chrono::duration_cast<std::chrono::microseconds>(end - begin).count();
    const auto stats = engine.stats();
    std::cout << "iterations=" << iterations << " total-us=" << micros
              << " avg-us=" << (static_cast<double>(micros) / static_cast<double>(iterations))
              << " cache-hits=" << stats.cacheHits << " cache-misses=" << stats.cacheMisses << '\n';
    return 0;
}

int commandBuild(const Args& args) {
    if (args.size() < 3) {
        usage();
        return 2;
    }
    auto output = optionValue(args, "-o");
    if (!output) output = optionValue(args, "--output");
    if (!output) {
        std::cerr << "error: build requires -o <pack.mosaicpack>\n";
        return 2;
    }
    mc::SupportProjectDocument project;
    mc::SupportProjectError projectError = mc::SupportProjectError::None;
    if (!mc::SupportProjectCodec::load(args[2], project, &projectError)) {
        std::cerr << "error: project: " << mc::supportProjectErrorName(projectError) << '\n';
        return 1;
    }
    const auto bytes = mc::SupportPack::encode(project.shims);
    if (bytes.empty() || !writeBytes(*output, bytes)) {
        std::cerr << "error: could not encode/write support pack\n";
        return 1;
    }
    std::cout << "built " << *output << " shims=" << project.shims.size()
              << " bytes=" << bytes.size() << '\n';
    return 0;
}

int projectInit(const Args& args) {
    if (args.size() < 4) {
        usage();
        return 2;
    }
    const auto name = optionValue(args, "--name");
    const auto identifier = optionValue(args, "--id");
    if (!name || !identifier) {
        std::cerr << "error: project init requires --name and --id\n";
        return 2;
    }
    mc::SupportProjectDocument project;
    project.name = *name;
    project.identifier = *identifier;
    if (const auto value = optionValue(args, "--version")) project.version = *value;
    if (const auto value = optionValue(args, "--min-mosaic")) project.minimumMosaicVersion = *value;
    mc::SupportProjectError error = mc::SupportProjectError::None;
    if (!mc::SupportProjectCodec::save(args[3], project, &error)) {
        std::cerr << "error: " << mc::supportProjectErrorName(error) << '\n';
        return 1;
    }
    std::cout << "created " << args[3] << '\n';
    return 0;
}

int projectValidate(const Args& args) {
    if (args.size() < 4) return 2;
    mc::SupportProjectDocument project;
    mc::SupportProjectError error = mc::SupportProjectError::None;
    if (!mc::SupportProjectCodec::load(args[3], project, &error)) {
        std::cerr << "invalid: " << mc::supportProjectErrorName(error) << '\n';
        return 1;
    }
    std::cout << "valid: " << project.identifier << " version=" << project.version
              << " shims=" << project.shims.size() << '\n';
    return 0;
}

int projectList(const Args& args) {
    if (args.size() < 4) return 2;
    mc::SupportProjectDocument project;
    mc::SupportProjectError error = mc::SupportProjectError::None;
    if (!mc::SupportProjectCodec::load(args[3], project, &error)) {
        std::cerr << "error: " << mc::supportProjectErrorName(error) << '\n';
        return 1;
    }
    std::cout << project.name << " (" << project.identifier << ") " << project.version << '\n';
    for (const auto& shim : project.shims) {
        std::cout << "- " << shim.component << " [" << shim.category << "] "
                  << mc::supportProjectImplementationName(shim.implementation) << "/"
                  << mc::supportProjectMaturityName(shim.maturity) << " -> "
                  << shim.runtimeInstallName << '\n';
    }
    return 0;
}

int projectAddShim(const Args& args) {
    if (args.size() < 4) return 2;
    const auto component = optionValue(args, "--component");
    const auto category = optionValue(args, "--category");
    const auto installName = optionValue(args, "--install-name");
    const auto implementation = optionValue(args, "--implementation");
    const auto maturity = optionValue(args, "--maturity");
    if (!component || !category || !installName || !implementation || !maturity) {
        std::cerr << "error: add-shim requires component, category, install-name, implementation and maturity\n";
        return 2;
    }
    mc::SupportProjectDocument project;
    mc::SupportProjectError error = mc::SupportProjectError::None;
    if (!mc::SupportProjectCodec::load(args[3], project, &error)) {
        std::cerr << "error: " << mc::supportProjectErrorName(error) << '\n';
        return 1;
    }
    if (std::any_of(project.shims.begin(), project.shims.end(), [&](const auto& shim) {
            return shim.component == *component;
        })) {
        std::cerr << "error: component already exists: " << *component << '\n';
        return 1;
    }
    mc::ShimDescriptor shim;
    shim.sdk = optionValue(args, "--sdk").value_or("apple-ios");
    shim.category = *category;
    shim.component = *component;
    shim.runtimeInstallName = *installName;
    shim.notes = optionValue(args, "--notes").value_or("");
    if (!mc::parseSupportProjectImplementation(*implementation, shim.implementation) ||
        !mc::parseSupportProjectMaturity(*maturity, shim.maturity)) {
        std::cerr << "error: invalid implementation or maturity value\n";
        return 2;
    }
    project.shims.push_back(std::move(shim));
    if (!mc::SupportProjectCodec::save(args[3], project, &error)) {
        std::cerr << "error: " << mc::supportProjectErrorName(error) << '\n';
        return 1;
    }
    std::cout << "added " << *component << '\n';
    return 0;
}

int projectRemoveShim(const Args& args) {
    if (args.size() < 4) return 2;
    const auto component = optionValue(args, "--component");
    if (!component) {
        std::cerr << "error: remove-shim requires --component\n";
        return 2;
    }
    mc::SupportProjectDocument project;
    mc::SupportProjectError error = mc::SupportProjectError::None;
    if (!mc::SupportProjectCodec::load(args[3], project, &error)) {
        std::cerr << "error: " << mc::supportProjectErrorName(error) << '\n';
        return 1;
    }
    const auto oldSize = project.shims.size();
    std::erase_if(project.shims, [&](const auto& shim) { return shim.component == *component; });
    if (project.shims.size() == oldSize) {
        std::cerr << "error: component not found: " << *component << '\n';
        return 1;
    }
    if (!mc::SupportProjectCodec::save(args[3], project, &error)) {
        std::cerr << "error: " << mc::supportProjectErrorName(error) << '\n';
        return 1;
    }
    std::cout << "removed " << *component << '\n';
    return 0;
}

int commandProject(const Args& args) {
    if (args.size() < 3) {
        usage();
        return 2;
    }
    if (args[2] == "init") return projectInit(args);
    if (args[2] == "validate") return projectValidate(args);
    if (args[2] == "list") return projectList(args);
    if (args[2] == "add-shim") return projectAddShim(args);
    if (args[2] == "remove-shim") return projectRemoveShim(args);
    usage();
    return 2;
}

void printPackDescriptorJson(const mc::ShimDescriptor& shim) {
    std::cout << "{\"sdk\":";
    appendJsonEscaped(std::cout, shim.sdk);
    std::cout << ",\"category\":";
    appendJsonEscaped(std::cout, shim.category);
    std::cout << ",\"component\":";
    appendJsonEscaped(std::cout, shim.component);
    std::cout << ",\"runtimeInstallName\":";
    appendJsonEscaped(std::cout, shim.runtimeInstallName);
    std::cout << ",\"runtimeProvider\":";
    appendJsonEscaped(std::cout, mc::shimRuntimeProviderName(shim.runtimeInstallName));
    std::cout << ",\"implementation\":";
    appendJsonEscaped(std::cout, mc::shimImplementationName(shim.implementation));
    std::cout << ",\"maturity\":";
    appendJsonEscaped(std::cout, mc::shimMaturityName(shim.maturity));
    std::cout << ",\"notes\":";
    appendJsonEscaped(std::cout, shim.notes);
    std::cout << '}';
}

int commandRegistry(const Args& args) {
    const auto registry = mc::ShimRegistry::makeDefault();
    if (hasFlag(args, "--json")) {
        std::cout << '[';
        const auto& descriptors = registry.descriptors();
        for (size_t i = 0; i < descriptors.size(); ++i) {
            if (i != 0) std::cout << ',';
            printPackDescriptorJson(descriptors[i]);
        }
        std::cout << "]\n";
        return 0;
    }
    for (const auto& shim : registry.descriptors()) {
        std::cout << shim.component << " [" << shim.category << "] "
                  << mc::shimImplementationName(shim.implementation) << "/"
                  << mc::shimMaturityName(shim.maturity) << " -> "
                  << shim.runtimeInstallName << '\n';
    }
    return 0;
}

int commandPack(const Args& args) {
    if (args.size() < 4) {
        usage();
        return 2;
    }
    if (args[2] == "apply-dir") {
        auto registry = mc::ShimRegistry::makeDefault();
        const auto result = mc::SupportPack::applyDirectory(args[3], registry);
        std::cout << "loaded=" << result.loaded << " rejected=" << result.rejected << '\n';
        return result.rejected == 0 ? 0 : 1;
    }

    mc::SupportPack pack;
    mc::SupportPackError error = mc::SupportPackError::None;
    if (!mc::SupportPack::load(args[3], pack, &error)) {
        std::cerr << "invalid: " << mc::supportPackErrorName(error) << '\n';
        return 1;
    }
    if (args[2] == "validate") {
        std::cout << "valid: shims=" << pack.descriptors().size() << '\n';
        return 0;
    }
    if (args[2] == "inspect") {
        if (hasFlag(args, "--json")) {
            std::cout << '[';
            for (size_t i = 0; i < pack.descriptors().size(); ++i) {
                if (i != 0) std::cout << ',';
                printPackDescriptorJson(pack.descriptors()[i]);
            }
            std::cout << "]\n";
        } else {
            for (const auto& shim : pack.descriptors()) {
                std::cout << shim.component << " [" << shim.category << "] "
                          << mc::shimImplementationName(shim.implementation) << "/"
                          << mc::shimMaturityName(shim.maturity) << " -> "
                          << shim.runtimeInstallName << '\n';
            }
        }
        return 0;
    }
    usage();
    return 2;
}

}  // namespace

int main(int argc, char** argv) {
    Args args;
    args.reserve(static_cast<size_t>(argc));
    for (int i = 0; i < argc; ++i) args.emplace_back(argv[i]);
    if (args.size() < 2 || args[1] == "--help" || args[1] == "-h") {
        usage();
        return args.size() < 2 ? 2 : 0;
    }
    if (args[1] == "analyze") return commandAnalyze(args, false);
    if (args[1] == "suggest") return commandAnalyze(args, true);
    if (args[1] == "learn") return commandLearn(args);
    if (args[1] == "knowledge") return commandKnowledge(args);
    if (args[1] == "registry") return commandRegistry(args);
    if (args[1] == "benchmark") return commandBenchmark(args);
    if (args[1] == "build") return commandBuild(args);
    if (args[1] == "project") return commandProject(args);
    if (args[1] == "pack") return commandPack(args);
    usage();
    return 2;
}
