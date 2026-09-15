#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include <mosaic/core/Status.h>
#include <mosaic/dependency/Model.h>

namespace mosaic::dependency {

struct RuntimeEvidence {
    std::string symbol;
    std::uint64_t hits = 1;
};

struct ImageReachability {
    std::string identity;
    std::size_t depth = static_cast<std::size_t>(-1);
    bool reachable = false;
};

struct DemandSummary {
    std::string symbol;
    std::vector<std::string> consumers;
    std::vector<std::string> providers;
    std::uint64_t staticReferences = 0;
    std::uint64_t runtimeHits = 0;
    std::size_t minimumDepth = static_cast<std::size_t>(-1);
    bool weakOnly = true;
    bool unresolved = true;
    bool ambiguousProvider = false;
    bool runtimeSupported = false;
    bool actionable = true;
    bool directlyReachableFromEntry = false;
    std::size_t directEntryDepth = static_cast<std::size_t>(-1);
    bool reachableFromEntry = false;
    std::size_t entryDepth = static_cast<std::size_t>(-1);
    std::string family;
    std::uint64_t familyRuntimeHits = 0;
    double priority = 0.0;
};

struct CombinedSummaryIndex {
    std::vector<ImageReachability> images;
    std::vector<DemandSummary> demands;
};

// Runtime iterations should not rebuild the static closure/call graph. This state
// keeps the stable summary and only propagates facts whose dependencies changed.
struct IncrementalDemandState {
    CombinedSummaryIndex index;
    std::unordered_map<std::string, std::size_t> symbolIndex;
    std::unordered_map<std::string, std::vector<std::size_t>> familyMembers;
};

struct RefinementOptions {
    std::size_t maximumDepth = 4;
    std::size_t maximumSymbols = 4096;
    bool includeCallers = true;
    bool includeCallees = true;
    bool includeFamily = true;
};

struct RefinementNode {
    std::string symbol;
    std::size_t distance = static_cast<std::size_t>(-1);
    bool blocker = false;
    bool upstream = false;
    bool downstream = false;
    bool familyRelated = false;
    bool actionable = false;
    double priority = 0.0;
};

struct RefinementPlan {
    std::vector<RefinementNode> nodes;
    std::vector<std::string> frontier;
    std::size_t traversedEdges = 0;
    bool truncated = false;
};

core::Status buildCombinedSummaryIndex(const InspectionReport& report,
                                       std::span<const RuntimeEvidence> runtimeEvidence,
                                       CombinedSummaryIndex& out);
core::Status buildCombinedSummaryIndex(const InspectionReport& report,
                                       std::span<const RuntimeEvidence> runtimeEvidence,
                                       std::span<const std::string> entryPoints,
                                       CombinedSummaryIndex& out);
core::Status buildCombinedSummaryIndex(const InspectionReport& report,
                                       std::span<const RuntimeEvidence> runtimeEvidence,
                                       std::span<const std::string> entryPoints,
                                       std::span<const std::string> supportedSymbols,
                                       CombinedSummaryIndex& out);
core::Status buildCombinedSummaryIndex(const InspectionReport& report,
                                       std::span<const RuntimeEvidence> runtimeEvidence,
                                       std::span<const std::string> entryPoints,
                                       std::span<const std::string> supportedSymbols,
                                       bool rapidTypeAnalysis,
                                       CombinedSummaryIndex& out);

core::Status initializeIncrementalDemandState(const InspectionReport& report,
                                              std::span<const std::string> entryPoints,
                                              std::span<const std::string> supportedSymbols,
                                              bool rapidTypeAnalysis,
                                              IncrementalDemandState& out);
std::vector<std::string> applyRuntimeEvidence(IncrementalDemandState& state,
                                              std::span<const RuntimeEvidence> evidence);
core::Status buildRefinementPlan(const InspectionReport& report,
                                 const CombinedSummaryIndex& summary,
                                 std::span<const std::string> blockers,
                                 RefinementOptions options,
                                 RefinementPlan& out);

}  // namespace mosaic::dependency
