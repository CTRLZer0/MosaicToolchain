/*
 * Mosaic — compatibility learning contracts.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#include <mosaic/compatibility/CompatibilityLearning.h>

#include <filesystem>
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
            "dyld: Library not loaded: /System/Library/Frameworks/Quartz.framework/Quartz")) {
        return fail("dependency evidence was not recognized");
    }
    if (knowledge.entries().size() != 2 || knowledge.totalEvidence() != 3) {
        return fail("evidence was not aggregated");
    }

    auto registry = ShimRegistry::makeDefault();
    const auto suggestions = knowledge.suggestions(registry);
    if (suggestions.size() != 2 ||
        suggestions.front().kind != CompatibilitySuggestionKind::SelectorSurface ||
        suggestions.front().evidenceCount != 2 || suggestions.front().automatic) {
        return fail("confidence-ranked suggestions are incorrect");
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

    std::cout << "compatibility learning contracts: ok\n";
    return 0;
}
