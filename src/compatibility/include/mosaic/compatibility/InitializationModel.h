/*
 * Mosaic — initialization compatibility model and oracle.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Runtime initialization traces are reduced to compatibility-relevant first-use
 * events. The resulting temporal graph stays deterministic/interpretable and is
 * also suitable as a future graph-ML training corpus.
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace mosaic::compatibility {

inline constexpr size_t kInitializationModelMaxApplications = 10000;
inline constexpr size_t kInitializationModelMaxNodesPerApplication = 100000;
inline constexpr size_t kInitializationModelMaxEdgesPerApplication = 250000;
inline constexpr size_t kInitializationModelMaxEventsPerRun = 100000;
inline constexpr size_t kInitializationModelMaxFileBytes = 256 * 1024 * 1024;

enum class InitializationEventKind : uint8_t {
    ProcessStart,
    ImageLoad,
    Initializer,
    ProviderBind,
    DynamicLoad,
    SemanticUse,
    Fallback,
    Milestone,
    Failure,
};

enum class InitializationStage : uint8_t {
    Bootstrap,
    RuntimeImages,
    Initializers,
    GuestMain,
    Interactive,
    Stable,
};

enum class InitializationOutcome : uint8_t {
    Unknown,
    InitializationReady,
    HeadlessReady,
    UiReady,
    Succeeded,
    Failed,
    Crashed,
};

enum class InitializationAction : uint8_t {
    Observe,
    EnsureImage,
    PrepareInitializer,
    PrepareProvider,
    PreAuditDynamicImage,
    VerifySemanticContract,
    ReplaceFallback,
    InvestigateFailure,
};

struct InitializationEvent {
    InitializationEventKind kind = InitializationEventKind::Milestone;
    InitializationStage stage = InitializationStage::Bootstrap;
    std::string component;
    std::string subject;
    uint64_t ordinal = 0;
    uint64_t occurrences = 1;
};

struct InitializationRun {
    std::string applicationId;
    std::string applicationVersion;
    bool headless = false;
    InitializationOutcome outcome = InitializationOutcome::Unknown;
    std::vector<InitializationEvent> events;
};

struct InitializationNodeStats {
    InitializationEventKind kind = InitializationEventKind::Milestone;
    std::string component;
    std::string subject;
    uint64_t occurrences = 0;
    uint64_t runs = 0;
    uint64_t successfulRuns = 0;
    uint64_t failedRuns = 0;
    uint64_t firstOrdinalTotal = 0;
    std::array<uint64_t, 6> stageRuns{};
};

struct InitializationEdgeStats {
    std::string fromKey;
    std::string toKey;
    uint64_t runs = 0;
    uint64_t successfulRuns = 0;
    uint64_t failedRuns = 0;
    uint64_t ordinalDeltaTotal = 0;
};

struct InitializationApplicationModel {
    std::string applicationId;
    uint64_t runs = 0;
    uint64_t successfulRuns = 0;
    uint64_t failedRuns = 0;
    uint64_t headlessRuns = 0;
    std::map<std::string, uint64_t> versions;
    std::map<std::string, InitializationNodeStats> nodes;
    std::map<std::string, InitializationEdgeStats> edges;
};

struct InitializationModelMatch {
    std::string applicationId;
    double score = 0.0;
    double nodeCoverage = 0.0;
    double edgeCoverage = 0.0;
    double stageConsistency = 0.0;
    double historicalSuccessRate = 0.0;
    uint64_t modelRuns = 0;
    size_t matchedNodes = 0;
    size_t matchedEdges = 0;
};

struct InitializationNextPrediction {
    InitializationEvent event;
    InitializationAction action = InitializationAction::Observe;
    bool automaticSafe = false;
    double probability = 0.0;
    double confidence = 0.0;
    double historicalSuccessRate = 0.0;
    uint64_t support = 0;
    std::string rationale;
};

class InitializationTraceRecorder {
public:
    void begin(std::string applicationId, bool headless = false);
    void clear();

    /// Adds one compatibility-relevant event. Repeated events increment the
    /// occurrence count but do not pollute first-use transition ordering.
    bool observe(InitializationEventKind kind, std::string component,
                 std::string subject,
                 std::optional<InitializationStage> stage = std::nullopt);

    /// Parses Mosaic's structured initialization/dynamic/semantic/fallback
    /// runtime logs plus stable milestones already emitted by the runner.
    bool ingestLogLine(std::string_view line);

    void setOutcome(InitializationOutcome outcome) noexcept { outcome_ = outcome; }
    InitializationOutcome outcome() const noexcept { return outcome_; }
    InitializationStage stage() const noexcept { return stage_; }
    bool active() const noexcept { return active_; }

    InitializationRun snapshot() const;
    InitializationRun finish(std::optional<InitializationOutcome> outcome = std::nullopt);

private:
    void advanceStage(InitializationStage stage) noexcept;

    bool active_ = false;
    bool headless_ = false;
    std::string applicationId_;
    std::string applicationVersion_;
    InitializationOutcome outcome_ = InitializationOutcome::Unknown;
    InitializationStage stage_ = InitializationStage::Bootstrap;
    uint64_t nextOrdinal_ = 0;
    std::vector<InitializationEvent> events_;
    std::unordered_map<std::string, size_t> eventIndex_;
};

class InitializationModelDatabase {
public:
    void clear();
    bool observe(const InitializationRun& run);

    const std::map<std::string, InitializationApplicationModel>& applications() const noexcept {
        return applications_;
    }
    uint64_t totalRuns() const noexcept { return totalRuns_; }

    std::vector<InitializationModelMatch> nearest(
        const InitializationRun& partialRun, size_t limit = 5) const;
    std::vector<InitializationNextPrediction> predictNext(
        const InitializationRun& partialRun, size_t limit = 8,
        size_t neighborLimit = 8) const;

    bool load(const std::filesystem::path& path);
    bool save(const std::filesystem::path& path) const;

private:
    std::map<std::string, InitializationApplicationModel> applications_;
    uint64_t totalRuns_ = 0;
};

std::string initializationEventKey(const InitializationEvent& event);
const char* initializationEventKindName(InitializationEventKind kind) noexcept;
const char* initializationStageName(InitializationStage stage) noexcept;
const char* initializationOutcomeName(InitializationOutcome outcome) noexcept;
const char* initializationActionName(InitializationAction action) noexcept;
InitializationAction initializationActionForEvent(InitializationEventKind kind) noexcept;
bool initializationActionAutomaticSafe(InitializationAction action) noexcept;
bool parseInitializationEventKind(std::string_view value, InitializationEventKind& out) noexcept;
bool parseInitializationStage(std::string_view value, InitializationStage& out) noexcept;
bool parseInitializationOutcome(std::string_view value, InitializationOutcome& out) noexcept;

}  // namespace mosaic::compatibility
