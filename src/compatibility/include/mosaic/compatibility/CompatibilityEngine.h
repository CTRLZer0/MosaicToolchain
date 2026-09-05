/*
 * Mosaic — portable compatibility intelligence engine.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: frontend-independent analysis, semantic contracts, caching,
 * support-pack layering and evidence-driven compatibility intelligence.
 * Changelog:
 * - 2026-08-30: make trust-gated semantic contracts first-class engine state.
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
#include <mosaic/compatibility/InitializationModel.h>
#include <mosaic/compatibility/SemanticContract.h>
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
    uint64_t initializationTraceLines = 0;
    size_t cacheEntries = 0;
    size_t knowledgeEntries = 0;
    size_t semanticContracts = 0;
    size_t initializationModelApplications = 0;
    uint64_t initializationModelRuns = 0;
    size_t packsLoaded = 0;
    size_t packsRejected = 0;
};

enum class CompatibilityPredictionOutcome : uint8_t {
    Blocked,
    Risky,
    StaticReady,
    RuntimeObserved,
};

struct CompatibilityPrediction {
    CompatibilityPredictionOutcome outcome = CompatibilityPredictionOutcome::Risky;
    uint32_t readinessScore = 0;
    double confidence = 0.0;
    uint64_t runtimeSuccessEvidence = 0;
    uint64_t runtimeFailureEvidence = 0;
    std::vector<std::string> blockers;
    std::vector<std::string> risks;
};

struct CompatibilityEngineResult {
    CompatibilityReport report;
    std::vector<CompatibilitySuggestion> suggestions;
    CompatibilityPrediction prediction;
    uint64_t fingerprint = 0;
    bool cacheHit = false;
};

const char* compatibilityPredictionOutcomeName(CompatibilityPredictionOutcome outcome) noexcept;

/// Coordinates Mosaic's cold-path compatibility intelligence. ABI discovery,
/// runtime evidence and semantic behavior intentionally remain distinct:
/// observations may suggest contracts, but only trust-gated contracts are
/// executable by the runtime-facing semantic layer.
class CompatibilityEngine {
public:
    explicit CompatibilityEngine(CompatibilityEngineOptions options = {});

    core::Status initialize();
    core::Status reloadSupportPacks();

    core::Status analyze(const std::string& bundlePath, CompatibilityEngineResult& out);

    bool ingestLogLine(std::string_view line);

    /// Starts one compatibility-centric initialization trace. While active,
    /// ingestLogLine() feeds both generic compatibility learning and this
    /// temporal first-use graph.
    void beginInitializationRun(std::string applicationId, bool headless = false);
    bool finishInitializationRun(
        std::optional<InitializationOutcome> outcome = std::nullopt,
        InitializationRun* completedRun = nullptr);
    InitializationRun initializationTraceSnapshot() const;
    std::vector<InitializationModelMatch> initializationMatches(size_t limit = 5) const;
    std::vector<InitializationNextPrediction> initializationPredictions(
        size_t limit = 8, size_t neighborLimit = 8) const;
    bool loadInitializationModels(const std::filesystem::path& path);
    bool saveInitializationModels(const std::filesystem::path& path) const;
    void clearInitializationModels();
    InitializationModelDatabase initializationModelsSnapshot() const;

    bool loadKnowledge(const std::filesystem::path& path);
    bool saveKnowledge(const std::filesystem::path& path) const;
    void clearKnowledge();
    void clearCache();

    /// Installs one reviewed semantic contract. Registry validation rejects
    /// malformed contracts and prevents a lower-precedence definition from
    /// silently replacing a stronger one.
    bool installSemanticContract(SemanticContract contract, std::string* error = nullptr);
    void clearSemanticContracts();

    CompatibilityEngineStats stats() const;
    ShimRegistry registrySnapshot() const;
    SemanticContractRegistry semanticRegistrySnapshot() const;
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
    static CompatibilityPrediction predict(
        const CompatibilityReport& report,
        const std::vector<CompatibilityKnowledgeEntry>& knowledge);
    void trimCacheLocked();

    CompatibilityEngineOptions options_;
    mutable std::mutex mutex_;
    CompatibilityDatabase database_;
    ShimRegistry registry_;
    SemanticContractRegistry semanticRegistry_;
    CompatibilityKnowledgeBase knowledge_;
    InitializationTraceRecorder initializationTrace_;
    InitializationModelDatabase initializationModels_;
    std::unordered_map<std::string, CacheEntry> cache_;
    uint64_t stamp_ = 0;
    CompatibilityEngineStats stats_;
};

}  // namespace mosaic::compatibility
