/*
 * Mosaic — portable compatibility learning engine.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: aggregates runtime evidence and produces reviewable compatibility
 * suggestions without downloading or generating native executable code.
 * Changelog:
 * - 2026-08-30: distinguish missing/execution semantic contracts from raw selectors.
 * - 2026-08-30: support 64-bit evidence weights and bounded crash-safe persistence.
 * - 2026-08-30: initial log learning, persistence and confidence scoring.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <mosaic/compatibility/ShimRegistry.h>

namespace mosaic::compatibility {

inline constexpr size_t kCompatibilityKnowledgeMaxEntries = 100000;
inline constexpr size_t kCompatibilityKnowledgeMaxBytes = 64 * 1024 * 1024;
inline constexpr size_t kCompatibilityKnowledgeMaxLineBytes = 8192;

enum class RuntimeObservationKind : uint8_t {
    MissingDependency,
    MissingSymbol,
    MissingSelector,
    MissingSemanticContract,
    SemanticExecutionFault,
    FallbackHit,
    DynamicLoad,
    LaunchSuccess,
    LaunchFailure,
    Crash,
};

struct RuntimeObservation {
    RuntimeObservationKind kind = RuntimeObservationKind::LaunchFailure;
    std::string component;
    std::string subject;
    std::string detail;
    uint64_t weight = 1;
};

struct CompatibilityKnowledgeEntry {
    RuntimeObservationKind kind = RuntimeObservationKind::LaunchFailure;
    std::string component;
    std::string subject;
    std::string detail;
    uint64_t hits = 0;
};

enum class CompatibilitySuggestionKind : uint8_t {
    DependencyProvider,
    SymbolSurface,
    SelectorSurface,
    SemanticContract,
    FallbackReplacement,
    ProcessBackend,
    StabilityInvestigation,
};

struct CompatibilitySuggestion {
    CompatibilitySuggestionKind kind = CompatibilitySuggestionKind::StabilityInvestigation;
    std::string component;
    std::string subject;
    double confidence = 0.0;
    uint64_t evidenceCount = 0;
    bool automatic = false;
    std::string rationale;
};

class CompatibilityKnowledgeBase {
public:
    void clear();
    void observe(RuntimeObservation observation);

    /// Recognizes generic loader/runtime failure signatures. Semantic contract
    /// faults are intentionally distinct from raw unknown-selector evidence so
    /// the engine recommends behavioral verification instead of another stub.
    bool ingestLogLine(std::string_view line);

    std::vector<CompatibilitySuggestion> suggestions(const ShimRegistry& registry) const;

    bool load(const std::filesystem::path& path);
    bool save(const std::filesystem::path& path) const;

    const std::vector<CompatibilityKnowledgeEntry>& entries() const noexcept { return entries_; }
    uint64_t totalEvidence() const noexcept { return totalEvidence_; }

private:
    static std::string makeKey(RuntimeObservationKind kind, std::string_view component,
                               std::string_view subject);

    std::vector<CompatibilityKnowledgeEntry> entries_;
    std::unordered_map<std::string, size_t> index_;
    uint64_t totalEvidence_ = 0;
};

const char* runtimeObservationKindName(RuntimeObservationKind kind) noexcept;
const char* compatibilitySuggestionKindName(CompatibilitySuggestionKind kind) noexcept;

}  // namespace mosaic::compatibility
