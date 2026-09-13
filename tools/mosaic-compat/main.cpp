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
#include <mosaic/compatibility/GuestClosureInspector.h>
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
        << "  mosaic-compat init-model learn <runtime.log> --models FILE [--app-id ID] [--headless] [--outcome OUTCOME]\n"
        << "  mosaic-compat init-model predict <runtime.log> --models FILE [--app-id ID] [--headless] [--limit N] [--json]\n"
        << "  mosaic-compat init-model inspect <models.db> [--json]\n"
        << "  mosaic-compat registry [--json]\n"
        << "  mosaic-compat closure <App.app|Mach-O> [--json] [--seed-list FILE]\n"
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


std::string_view architectureName(mosaic::loader::Architecture architecture) {
    switch (architecture) {
        case mosaic::loader::Architecture::Armv7: return "armv7";
        case mosaic::loader::Architecture::Armv7s: return "armv7s";
        case mosaic::loader::Architecture::Arm64: return "arm64";
        case mosaic::loader::Architecture::Arm64e: return "arm64e";
        case mosaic::loader::Architecture::X86_64: return "x86_64";
    }
    return "unknown";
}

std::string_view imageTypeName(mosaic::loader::ImageType type) {
    switch (type) {
        case mosaic::loader::ImageType::Executable: return "executable";
        case mosaic::loader::ImageType::DynamicLibrary: return "dylib";
        case mosaic::loader::ImageType::Bundle: return "bundle";
        case mosaic::loader::ImageType::Unknown: return "unknown";
    }
    return "unknown";
}

void printClosureJson(const mc::GuestClosureReport& report) {
    std::cout << "{\"schemaVersion\":1,\"rootPath\":";
    appendJsonEscaped(std::cout, report.rootPath);
    std::cout << ",\"visitedFiles\":" << report.visitedFiles
              << ",\"seedImages\":" << report.seedImages
              << ",\"expandedImages\":" << report.expandedImages
              << ",\"images\":[";
    for (size_t imageIndex = 0; imageIndex < report.images.size(); ++imageIndex) {
        if (imageIndex != 0) std::cout << ',';
        const auto& image = report.images[imageIndex];
        std::cout << "{\"path\":";
        appendJsonEscaped(std::cout, image.path);
        std::cout << ",\"installName\":";
        appendJsonEscaped(std::cout, image.installName);
        std::cout << ",\"architecture\":";
        appendJsonEscaped(std::cout, architectureName(image.architecture));
        std::cout << ",\"imageType\":";
        appendJsonEscaped(std::cout, imageTypeName(image.type));
        std::cout << ",\"fixupDiscoveryComplete\":"
                  << (image.fixupDiscoveryComplete ? "true" : "false")
                  << ",\"dependencies\":[";
        for (size_t i = 0; i < image.dependencies.size(); ++i) {
            if (i != 0) std::cout << ',';
            appendJsonEscaped(std::cout, image.dependencies[i]);
        }
        std::cout << "],\"runPaths\":[";
        for (size_t i = 0; i < image.runPaths.size(); ++i) {
            if (i != 0) std::cout << ',';
            appendJsonEscaped(std::cout, image.runPaths[i]);
        }
        std::cout << "],\"imports\":[";
        for (size_t i = 0; i < image.imports.size(); ++i) {
            if (i != 0) std::cout << ',';
            const auto& imported = image.imports[i];
            std::cout << "{\"name\":";
            appendJsonEscaped(std::cout, imported.name);
            std::cout << ",\"providerInstallName\":";
            appendJsonEscaped(std::cout, imported.providerInstallName);
            std::cout << ",\"libraryOrdinal\":" << imported.libraryOrdinal
                      << ",\"addend\":" << imported.addend
                      << ",\"weakImport\":" << (imported.weakImport ? "true" : "false")
                      << '}';
        }
        std::cout << "],\"exports\":[";
        for (size_t i = 0; i < image.exports.size(); ++i) {
            if (i != 0) std::cout << ',';
            const auto& exported = image.exports[i];
            std::cout << "{\"name\":";
            appendJsonEscaped(std::cout, exported.name);
            std::cout << ",\"importName\":";
            appendJsonEscaped(std::cout, exported.importName);
            std::cout << ",\"imageOffset\":" << exported.imageOffset
                      << ",\"flags\":" << exported.flags
                      << ",\"resolverOffset\":" << exported.resolverOffset
                      << ",\"reexportOrdinal\":" << exported.reexportOrdinal << '}';
        }
        std::cout << "]}";
    }
    std::cout << "],\"failures\":[";
    for (size_t i = 0; i < report.failures.size(); ++i) {
        if (i != 0) std::cout << ',';
        std::cout << "{\"path\":";
        appendJsonEscaped(std::cout, report.failures[i].path);
        std::cout << ",\"message\":";
        appendJsonEscaped(std::cout, report.failures[i].message);
        std::cout << '}';
    }
    std::cout << "]}\n";
}

int commandClosure(const Args& args) {
    if (args.size() < 3) {
        usage();
        return 2;
    }
    mc::GuestClosureInspector inspector;
    mc::GuestClosureReport report;
    std::vector<std::string> seeds;
    const auto seedList = optionValue(args, "--seed-list");
    if (seedList.has_value()) {
        std::ifstream stream(*seedList);
        if (!stream) {
            std::cerr << "error: could not open seed list: " << *seedList << '\n';
            return 2;
        }
        std::string line;
        while (std::getline(stream, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty() && line.front() != '#') seeds.push_back(line);
        }
        if (seeds.empty()) {
            std::cerr << "error: seed list contains no paths\n";
            return 2;
        }
    }
    const auto status = seedList.has_value()
        ? inspector.inspectSeeded(args[2], seeds, report)
        : inspector.inspect(args[2], report);
    if (!status) {
        std::cerr << "error: " << status.message << '\n';
        return 1;
    }
    if (hasFlag(args, "--json")) {
        printClosureJson(report);
        return report.failures.empty() ? 0 : 3;
    }
    std::size_t importCount = 0;
    std::size_t exportCount = 0;
    std::size_t incompleteImages = 0;
    for (const auto& image : report.images) {
        importCount += image.imports.size();
        exportCount += image.exports.size();
        incompleteImages += image.fixupDiscoveryComplete ? 0U : 1U;
    }
    std::cout << "images=" << report.images.size()
              << " imports=" << importCount
              << " exports=" << exportCount
              << " visited-files=" << report.visitedFiles
              << " seed-images=" << report.seedImages
              << " expanded-images=" << report.expandedImages
              << " incomplete-images=" << incompleteImages
              << " failures=" << report.failures.size() << '\n';
    for (const auto& failure : report.failures) {
        std::cerr << failure.path << ": " << failure.message << '\n';
    }
    return report.failures.empty() ? 0 : 3;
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

size_t boundedSizeOption(const Args& args, std::string_view option,
                         size_t fallback, size_t maximum) {
    const auto value = optionValue(args, option);
    if (!value.has_value()) return fallback;
    try {
        return std::max<size_t>(1, std::min<size_t>(maximum, std::stoull(*value)));
    } catch (...) {
        return fallback;
    }
}

bool loadInitializationModelsIfPresent(mc::InitializationModelDatabase& database,
                                       const std::filesystem::path& path) {
    std::error_code error;
    if (!std::filesystem::exists(path, error)) return !error;
    return database.load(path);
}

void printInitializationEventJson(const mc::InitializationEvent& event) {
    std::cout << "{\"kind\":";
    appendJsonEscaped(std::cout, mc::initializationEventKindName(event.kind));
    std::cout << ",\"stage\":";
    appendJsonEscaped(std::cout, mc::initializationStageName(event.stage));
    std::cout << ",\"component\":";
    appendJsonEscaped(std::cout, event.component);
    std::cout << ",\"subject\":";
    appendJsonEscaped(std::cout, event.subject);
    std::cout << '}';
}

void printInitializationOracleJson(
    const mc::InitializationRun& run,
    const std::vector<mc::InitializationModelMatch>& matches,
    const std::vector<mc::InitializationNextPrediction>& predictions) {
    std::cout << "{\"applicationId\":";
    appendJsonEscaped(std::cout, run.applicationId);
    std::cout << ",\"headless\":" << (run.headless ? "true" : "false")
              << ",\"outcome\":";
    appendJsonEscaped(std::cout, mc::initializationOutcomeName(run.outcome));
    std::cout << ",\"events\":" << run.events.size() << ",\"matches\":[";
    for (size_t i = 0; i < matches.size(); ++i) {
        if (i != 0) std::cout << ',';
        const auto& match = matches[i];
        std::cout << "{\"applicationId\":";
        appendJsonEscaped(std::cout, match.applicationId);
        std::cout << ",\"score\":" << std::fixed << std::setprecision(6) << match.score
                  << ",\"nodeCoverage\":" << match.nodeCoverage
                  << ",\"edgeCoverage\":" << match.edgeCoverage
                  << ",\"stageConsistency\":" << match.stageConsistency
                  << ",\"historicalSuccessRate\":" << match.historicalSuccessRate
                  << ",\"modelRuns\":" << match.modelRuns
                  << ",\"matchedNodes\":" << match.matchedNodes
                  << ",\"matchedEdges\":" << match.matchedEdges << '}';
    }
    std::cout << "],\"predictions\":[";
    for (size_t i = 0; i < predictions.size(); ++i) {
        if (i != 0) std::cout << ',';
        const auto& prediction = predictions[i];
        std::cout << "{\"event\":";
        printInitializationEventJson(prediction.event);
        std::cout << ",\"action\":";
        appendJsonEscaped(std::cout, mc::initializationActionName(prediction.action));
        std::cout << ",\"automaticSafe\":" << (prediction.automaticSafe ? "true" : "false")
                  << ",\"probability\":" << std::fixed << std::setprecision(6)
                  << prediction.probability
                  << ",\"confidence\":" << prediction.confidence
                  << ",\"historicalSuccessRate\":" << prediction.historicalSuccessRate
                  << ",\"support\":" << prediction.support << ",\"rationale\":";
        appendJsonEscaped(std::cout, prediction.rationale);
        std::cout << '}';
    }
    std::cout << "]}\n";
}

int initModelLearn(const Args& args) {
    if (args.size() < 4) {
        usage();
        return 2;
    }
    const auto appId = optionValue(args, "--app-id");
    const auto modelsPath = optionValue(args, "--models");
    if (!modelsPath.has_value()) {
        std::cerr << "error: init-model learn requires --models FILE\n";
        return 2;
    }
    std::ifstream stream(args[3], std::ios::binary);
    if (!stream) {
        std::cerr << "error: could not open initialization log: " << args[3] << '\n';
        return 1;
    }
    mc::InitializationModelDatabase database;
    if (!loadInitializationModelsIfPresent(database, *modelsPath)) {
        std::cerr << "error: invalid initialization model database: " << *modelsPath << '\n';
        return 1;
    }
    mc::InitializationTraceRecorder recorder;
    recorder.begin(appId.value_or("unknown"), hasFlag(args, "--headless"));
    uint64_t lines = 0;
    uint64_t traced = 0;
    std::string line;
    while (std::getline(stream, line)) {
        ++lines;
        if (recorder.ingestLogLine(line)) ++traced;
    }
    if (!stream.eof()) {
        std::cerr << "error: initialization log could not be read completely\n";
        return 1;
    }
    std::optional<mc::InitializationOutcome> forcedOutcome;
    if (const auto value = optionValue(args, "--outcome")) {
        mc::InitializationOutcome parsed;
        if (!mc::parseInitializationOutcome(*value, parsed)) {
            std::cerr << "error: invalid --outcome value: " << *value << '\n';
            return 2;
        }
        forcedOutcome = parsed;
    }
    const auto run = recorder.finish(forcedOutcome);
    if (run.applicationId.empty() || run.applicationId == "unknown") {
        std::cerr << "error: trace has no bundle identity; pass --app-id ID\n";
        return 2;
    }
    if (traced == 0 || run.events.size() <= 1) {
        std::cerr << "error: log contains no compatibility-relevant initialization evidence\n";
        return 1;
    }
    if (!database.observe(run) || !database.save(*modelsPath)) {
        std::cerr << "error: could not merge/write initialization model database\n";
        return 1;
    }
    std::cout << "processed=" << lines << " traced=" << traced
              << " first-use-events=" << run.events.size()
              << " app=" << run.applicationId
              << " version=" << (run.applicationVersion.empty() ? "unknown" : run.applicationVersion)
              << " outcome=" << mc::initializationOutcomeName(run.outcome)
              << " applications=" << database.applications().size()
              << " runs=" << database.totalRuns() << '\n';
    return 0;
}

int initModelPredict(const Args& args) {
    if (args.size() < 4) {
        usage();
        return 2;
    }
    const auto modelsPath = optionValue(args, "--models");
    if (!modelsPath.has_value()) {
        std::cerr << "error: init-model predict requires --models FILE\n";
        return 2;
    }
    mc::InitializationModelDatabase database;
    if (!database.load(*modelsPath)) {
        std::cerr << "error: invalid initialization model database: " << *modelsPath << '\n';
        return 1;
    }
    std::ifstream stream(args[3], std::ios::binary);
    if (!stream) {
        std::cerr << "error: could not open initialization log: " << args[3] << '\n';
        return 1;
    }
    mc::InitializationTraceRecorder recorder;
    recorder.begin(optionValue(args, "--app-id").value_or("oracle-query"),
                   hasFlag(args, "--headless"));
    uint64_t traced = 0;
    std::string line;
    while (std::getline(stream, line)) {
        if (recorder.ingestLogLine(line)) ++traced;
    }
    if (!stream.eof() || traced == 0) {
        std::cerr << "error: log contains no readable initialization evidence\n";
        return 1;
    }
    const auto run = recorder.snapshot();
    const size_t limit = boundedSizeOption(args, "--limit", 8, 100);
    const size_t neighbors = boundedSizeOption(args, "--neighbors", 8, 100);
    const auto matches = database.nearest(run, neighbors);
    const auto predictions = database.predictNext(run, limit, neighbors);
    if (hasFlag(args, "--json")) {
        printInitializationOracleJson(run, matches, predictions);
        return 0;
    }
    std::cout << "trace-events=" << run.events.size() << " model-runs=" << database.totalRuns()
              << " model-applications=" << database.applications().size() << "\n\nNearest initialization models:\n";
    for (const auto& match : matches) {
        std::cout << "- " << match.applicationId << " score=" << std::fixed << std::setprecision(3)
                  << match.score << " nodes=" << match.matchedNodes
                  << " edges=" << match.matchedEdges
                  << " success=" << match.historicalSuccessRate
                  << " runs=" << match.modelRuns << '\n';
    }
    std::cout << "\nPredicted next compatibility units:\n";
    for (const auto& prediction : predictions) {
        std::cout << "- [" << mc::initializationEventKindName(prediction.event.kind) << "] "
                  << prediction.event.component;
        if (!prediction.event.subject.empty() &&
            prediction.event.subject != prediction.event.component) {
            std::cout << " :: " << prediction.event.subject;
        }
        std::cout << " action=" << mc::initializationActionName(prediction.action)
                  << (prediction.automaticSafe ? "[safe]" : "[review]")
                  << " probability=" << std::fixed << std::setprecision(3)
                  << prediction.probability << " confidence=" << prediction.confidence
                  << " support=" << prediction.support
                  << " historical-success=" << prediction.historicalSuccessRate << '\n';
    }
    return 0;
}

int initModelInspect(const Args& args) {
    if (args.size() < 4) {
        usage();
        return 2;
    }
    mc::InitializationModelDatabase database;
    if (!database.load(args[3])) {
        std::cerr << "error: invalid initialization model database: " << args[3] << '\n';
        return 1;
    }
    if (hasFlag(args, "--json")) {
        std::cout << "{\"runs\":" << database.totalRuns()
                  << ",\"applications\":[";
        size_t index = 0;
        for (const auto& [id, model] : database.applications()) {
            if (index++ != 0) std::cout << ',';
            std::cout << "{\"applicationId\":";
            appendJsonEscaped(std::cout, id);
            std::cout << ",\"runs\":" << model.runs
                      << ",\"successfulRuns\":" << model.successfulRuns
                      << ",\"failedRuns\":" << model.failedRuns
                      << ",\"headlessRuns\":" << model.headlessRuns
                      << ",\"versions\":" << model.versions.size()
                      << ",\"nodes\":" << model.nodes.size()
                      << ",\"edges\":" << model.edges.size() << '}';
        }
        std::cout << "]}\n";
        return 0;
    }
    std::cout << "runs=" << database.totalRuns()
              << " applications=" << database.applications().size() << '\n';
    for (const auto& [id, model] : database.applications()) {
        const uint64_t labeled = model.successfulRuns + model.failedRuns;
        const double success = labeled == 0 ? 0.5
            : static_cast<double>(model.successfulRuns + 1) / static_cast<double>(labeled + 2);
        std::cout << "- " << id << " runs=" << model.runs
                  << " success=" << std::fixed << std::setprecision(3) << success
                  << " headless=" << model.headlessRuns
                  << " versions=" << model.versions.size()
                  << " nodes=" << model.nodes.size() << " edges=" << model.edges.size() << '\n';
    }
    return 0;
}

int commandInitModel(const Args& args) {
    if (args.size() < 3) {
        usage();
        return 2;
    }
    if (args[2] == "learn") return initModelLearn(args);
    if (args[2] == "predict") return initModelPredict(args);
    if (args[2] == "inspect") return initModelInspect(args);
    usage();
    return 2;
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
    if (args[1] == "init-model") return commandInitModel(args);
    if (args[1] == "registry") return commandRegistry(args);
    if (args[1] == "closure") return commandClosure(args);
    if (args[1] == "benchmark") return commandBenchmark(args);
    if (args[1] == "build") return commandBuild(args);
    if (args[1] == "project") return commandProject(args);
    if (args[1] == "pack") return commandPack(args);
    usage();
    return 2;
}
