/*
 * Mosaic — portable compatibility intelligence engine.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: frontend-independent analysis, caching, support-pack layering and
 * evidence-driven suggestions shared by CLI, desktop and future mobile hosts.
 * Changelog:
 * - 2026-08-30: expose immutable knowledge queries for thread-safe frontends.
 * - 2026-08-30: initial engine-first compatibility coordinator.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <mosaic/compatibility/CompatibilityAnalyzer.h>
#include <mosaic/compatibility/CompatibilityLearning.h>
#include <mosaic/compatibility/SupportPack.h>
#include <mosaic/core/Status.h>

namespace mosaic::compatibility {

struct CompatibilityEngineOptions {
    std::filesystem::path supportPackDirectory;
    std::filesystem::path profileDirectory;
    size_t cacheCapacity = 64;
    bool enableCache = true;
};

struct CompatibilityEngineStats {
    uint64_t analyses = 0;
    uint64_t cacheHits = 0;
    uint64_t cacheMisses = 0;
    uint64_t learnedLines = 0;
    size_t cacheEntries = 0;
    size_t knowledgeEntries = 0;
    size_t packsLoaded = 0;
    size_t packsRejected = 0;
};

struct CompatibilityEngineResult {
    CompatibilityReport report;
    std::vector<CompatibilitySuggestion> suggestions;
    uint64_t fingerprint = 0;
    bool cacheHit = false;
};

/// Coordinates Mosaic's compatibility intelligence without depending on a UI
/// toolkit or platform lifecycle. Runtime dispatch remains in ShimRegistry;
/// this engine only performs cold-path analysis, learning and authoring help.
class CompatibilityEngine {
public:
    explicit CompatibilityEngine(CompatibilityEngineOptions options = {});

    core::Status initialize();
    core::Status reloadSupportPacks();

    core::Status analyze(const std::string& bundlePath, CompatibilityEngineResult& out);

    bool ingestLogLine(std::string_view line);
    bool loadKnowledge(const std::filesystem::path& path);
    bool saveKnowledge(const std::filesystem::path& path) const;
    void clearKnowledge();
    void clearCache();

    CompatibilityEngineStats stats() const;
    ShimRegistry registrySnapshot() const;
    std::vector<CompatibilityKnowledgeEntry> knowledgeSnapshot() const;
    std::vector<CompatibilitySuggestion> knowledgeSuggestions() const;
    uint64_t totalEvidence() const;

private:
    struct CacheEntry {
        uint64_t fingerprint = 0;
        CompatibilityReport report;
        uint64_t stamp = 0;
    };

    static uint64_t fingerprintBundle(const std::filesystem::path& bundlePath);
    static void appendStaticSuggestions(const CompatibilityReport& report,
                                        std::vector<CompatibilitySuggestion>& suggestions);
    void trimCacheLocked();

    CompatibilityEngineOptions options_;
    mutable std::mutex mutex_;
    CompatibilityDatabase database_;
    ShimRegistry registry_;
    CompatibilityKnowledgeBase knowledge_;
    std::unordered_map<std::string, CacheEntry> cache_;
    uint64_t stamp_ = 0;
    CompatibilityEngineStats stats_;
};

}  // namespace mosaic::compatibility
