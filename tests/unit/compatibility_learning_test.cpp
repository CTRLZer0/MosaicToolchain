/*
 * Mosaic — compatibility learning contracts.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 * Changelog:
 * - 2026-08-30 — cover semantic contract absence and execution-fault evidence.
 */
#include <mosaic/compatibility/CompatibilityLearning.h>

#include <filesystem>
#include <fstream>
#include <iostream>

using namespace mosaic::compatibility;

namespace {
int fail(const char* message) {
    std::cerr << "compatibility_learning_test: " << message << '\n';
    return 1;
}
}  // namespace

int main() {
    CompatibilityKnowledgeBase knowledge;
    const std::string selector =
        "*** -[NSOpenGLPixelFormat getValues:forParameter:]: unrecognized selector sent to instance";
    if (!knowledge.ingestLogLine(selector) || !knowledge.ingestLogLine(selector)) {
        return fail("selector evidence was not recognized");
    }
    if (!knowledge.ingestLogLine(
            "[MosaicSemantic] missing semantic contract -[NSFoo value] unrecognized selector abi=ret=q args=@,:")) {
        return fail("missing semantic contract was not recognized");
    }
    if (!knowledge.ingestLogLine(
            "[MosaicSemantic] execution fault -[NSBar setValue:] reason=verified contract could not execute")) {
        return fail("semantic execution fault was not recognized");
    }
    const std::string dependencyChunk =
        "Error loading required libraries: Library not loaded: @rpath/XcodeKit.framework/Versions/A/XcodeKit\n"
        "  Referenced from: /Guest.app/Contents/Frameworks/libIDEApplicationLoader.dylib\n"
        "  Reason: tried: /usr/lib/swift/XcodeKit.framework/Versions/A/XcodeKit";
    if (!knowledge.ingestLogLine(dependencyChunk)) {
        return fail("dependency evidence was not recognized");
    }
    if (knowledge.entries().size() != 4 || knowledge.totalEvidence() != 5) {
        return fail("evidence was not aggregated by semantic kind");
    }

    auto registry = ShimRegistry::makeDefault();
    const auto suggestions = knowledge.suggestions(registry);
    if (suggestions.size() != 4 || suggestions.front().automatic) {
        return fail("ranked suggestions are missing or unexpectedly automatic");
    }
    bool sawSelector = false;
    bool sawSemanticMissing = false;
    bool sawSemanticFault = false;
    bool sawCanonicalDependency = false;
    for (const auto& suggestion : suggestions) {
        if (suggestion.kind == CompatibilitySuggestionKind::SelectorSurface &&
            suggestion.subject == "getValues:forParameter:" && suggestion.evidenceCount == 2) {
            sawSelector = true;
        }
        if (suggestion.kind == CompatibilitySuggestionKind::SemanticContract &&
            suggestion.component == "NSFoo" && suggestion.subject == "value") {
            sawSemanticMissing = true;
        }
        if (suggestion.kind == CompatibilitySuggestionKind::SemanticContract &&
            suggestion.component == "NSBar" && suggestion.subject == "setValue:") {
            sawSemanticFault = true;
        }
        if (suggestion.kind == CompatibilitySuggestionKind::DependencyProvider &&
            suggestion.component == "XcodeKit" &&
            suggestion.subject == "@rpath/XcodeKit.framework/Versions/A/XcodeKit") {
            sawCanonicalDependency = true;
        }
    }
    if (!sawSelector || !sawSemanticMissing || !sawSemanticFault || !sawCanonicalDependency) {
        return fail("semantic, selector, and dependency suggestions were not classified independently");
    }

    const auto path = std::filesystem::temp_directory_path() /
                      "mosaic-compatibility-learning-test.mosaicknowledge";
    std::error_code error;
    std::filesystem::remove(path, error);
    if (!knowledge.save(path)) return fail("knowledge save failed");
    CompatibilityKnowledgeBase reloaded;
    if (!reloaded.load(path) || reloaded.entries().size() != knowledge.entries().size() ||
        reloaded.totalEvidence() != knowledge.totalEvidence()) {
        return fail("knowledge persistence round-trip failed");
    }
    std::filesystem::remove(path, error);

    const auto legacyPath = std::filesystem::temp_directory_path() /
                            "mosaic-compatibility-learning-legacy.mosaicknowledge";
    std::filesystem::remove(legacyPath, error);
    {
        std::ofstream legacy(legacyPath, std::ios::binary | std::ios::trunc);
        legacy << "MOSAIC-KNOWLEDGE\t1\n"
               << "missing-dependency\t3\tXcodeKit\t"
                  "@rpath/XcodeKit.framework/Versions/A/XcodeKit\\n  Referenced from: /old/cache/IDEKit"
                  "\tlegacy detail\n";
    }
    CompatibilityKnowledgeBase migrated;
    if (!migrated.load(legacyPath) || migrated.entries().size() != 1 ||
        migrated.totalEvidence() != 3 ||
        migrated.entries().front().component != "XcodeKit" ||
        migrated.entries().front().subject != "@rpath/XcodeKit.framework/Versions/A/XcodeKit") {
        return fail("legacy multiline dependency knowledge was not canonicalized on load");
    }
    std::filesystem::remove(legacyPath, error);

    std::cout << "compatibility learning contracts: ok\n";
    return 0;
}
