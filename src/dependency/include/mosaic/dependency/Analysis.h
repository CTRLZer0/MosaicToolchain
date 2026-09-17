#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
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
    // Provider names declared by the artifact (for example an LC_LOAD_DYLIB
    // ordinal). These are resolution hints, not proof that the provider is
    // present in the inspected closure.
    std::vector<std::string> declaredProviders;
    // Providers actually observed in the inspected closure exporting the
    // demanded symbol. Only these make a demand statically resolved.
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
struct CompactReferenceIndex {
    using SymbolID = std::uint32_t;
    static constexpr SymbolID invalidSymbol = static_cast<SymbolID>(-1);

    // Cold-built states keep the vector form for cheap construction. Persisted
    // warm states use one contiguous byte blob plus offsets, avoiding one heap
    // allocation per symbol while preserving the same stable numeric IDs.
    std::vector<std::string> symbols;
    std::string symbolStorage;
    std::vector<std::uint32_t> symbolOffsets;
    std::unordered_map<std::string, SymbolID> symbolToID;
    std::vector<std::uint32_t> forwardOffsets;
    std::vector<SymbolID> forwardTargets;
    std::vector<std::uint32_t> reverseOffsets;
    std::vector<SymbolID> reverseTargets;

    [[nodiscard]] std::size_t symbolCount() const noexcept {
        if (!symbols.empty()) return symbols.size();
        return symbolOffsets.empty() ? 0U : symbolOffsets.size() - 1U;
    }
    [[nodiscard]] std::string_view symbol(SymbolID id) const noexcept {
        if (!symbols.empty()) return symbols[id];
        const auto begin = symbolOffsets[id];
        const auto end = symbolOffsets[id + 1U];
        return std::string_view(symbolStorage.data() + begin, end - begin);
    }
    [[nodiscard]] std::optional<SymbolID> findSymbol(std::string_view value) const {
        if (!symbolToID.empty()) {
            const auto found = symbolToID.find(std::string(value));
            if (found != symbolToID.end()) return found->second;
            return std::nullopt;
        }
        std::size_t first = 0U, last = symbolCount();
        while (first < last) {
            const auto middle = first + (last - first) / 2U;
            if (symbol(static_cast<SymbolID>(middle)) < value) first = middle + 1U;
            else last = middle;
        }
        if (first == symbolCount() || symbol(static_cast<SymbolID>(first)) != value)
            return std::nullopt;
        return static_cast<SymbolID>(first);
    }
};

struct IncrementalDemandState {
    CombinedSummaryIndex index;
    std::unordered_map<std::string, std::size_t> symbolIndex;
    std::unordered_map<std::string, std::vector<std::size_t>> familyMembers;
    std::unordered_map<std::string, std::vector<std::string>> forwardReferences;
    std::unordered_map<std::string, std::vector<std::string>> reverseReferences;
    CompactReferenceIndex referenceIndex;
    std::vector<std::uint32_t> referenceDemandIndex;
    std::size_t referenceEdges = 0;
    bool priorityOrderDirty = false;
};

struct RefinementOptions {
    std::size_t maximumDepth = 4;
    std::size_t maximumSymbols = 4096;
    bool includeCallers = true;
    bool includeCallees = true;
    bool includeContextPeers = true;
    bool includeFamily = true;
};

struct RefinementNode {
    std::string symbol;
    std::size_t distance = static_cast<std::size_t>(-1);
    bool blocker = false;
    bool upstream = false;
    bool downstream = false;
    bool contextPeer = false;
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

struct ImpactOptions {
    std::size_t maximumDepth = 8;
    std::size_t maximumSymbols = 16384;
};

struct ImpactNode {
    std::string symbol;
    std::size_t distance = static_cast<std::size_t>(-1);
    std::uint64_t staticReferences = 0;
    bool actionable = false;
    double priority = 0.0;
};

struct ImpactPlan {
    std::vector<ImpactNode> nodes;
    std::vector<std::string> consumers;
    std::size_t actionableSymbols = 0;
    std::size_t traversedEdges = 0;
    bool truncated = false;
};


struct WhyOptions {
    std::size_t maximumDepth = 64;
    std::size_t maximumEdges = 65536;
};

struct WhyPlan {
    std::string target;
    std::vector<std::string> path;
    std::vector<std::string> consumers;
    std::uint64_t staticReferences = 0;
    std::size_t traversedEdges = 0;
    bool actionable = false;
    bool found = false;
    bool truncated = false;
};

// A differential update records only facts that changed in this iteration, then
// propagates that delta through the reverse reference graph. Consumers can use
// this to invalidate UI/query results without recomputing the full plan.
struct IncrementalDelta {
    std::vector<std::string> changedSymbols;
    std::vector<std::string> changedFamilies;
    ImpactPlan impact;
};

struct PrewarmOptions {
    std::size_t maximumImages = 8;
    std::size_t maximumSymbols = 128;
    double hitCoverage = 0.95;
};

struct PrewarmImage {
    std::filesystem::path path;
    std::string identity;
    Architecture architecture = Architecture::Unknown;
    std::vector<std::string> symbols;
    std::uint64_t runtimeHits = 0;
    std::uint64_t staticReferences = 0;
    std::uint64_t estimatedBytes = 0;
    double score = 0.0;
};

struct PrewarmPlan {
    std::vector<std::string> hotSymbols;
    std::vector<PrewarmImage> images;
    std::uint64_t totalRuntimeHits = 0;
    std::uint64_t selectedRuntimeHits = 0;
};

struct LeverageOptions {
    std::size_t maximumCandidates = 20;
    std::size_t rerankCandidates = 128;
    std::size_t maximumDepth = 6;
    std::size_t impactBudget = 16384;
};

struct LeverageCandidate {
    std::string symbol;
    std::string family;
    std::size_t componentSize = 1;
    std::size_t directCallers = 0;
    std::size_t affectedSymbols = 0;
    std::size_t actionableAffected = 0;
    std::size_t consumerImages = 0;
    std::size_t traversedEdges = 0;
    std::uint64_t staticReferences = 0;
    std::uint64_t runtimeHits = 0;
    double priority = 0.0;
    double score = 0.0;
    bool truncated = false;
};

struct LeveragePlan {
    std::vector<LeverageCandidate> candidates;
    std::size_t graphSymbols = 0;
    std::size_t graphEdges = 0;
    std::size_t components = 0;
    std::size_t rerankedCandidates = 0;
};


struct CriticalOptions {
    std::size_t maximumCandidates = 20;
    std::size_t maximumReachableSymbols = 1000000;
};

struct CriticalCandidate {
    std::string symbol;
    std::string immediateDominator;
    std::size_t dominatedSymbols = 0;
    std::size_t actionableDominated = 0;
    std::uint64_t staticReferences = 0;
    std::uint64_t runtimeHits = 0;
    double priority = 0.0;
    double score = 0.0;
    bool actionable = false;
};

struct CriticalPlan {
    std::vector<CriticalCandidate> candidates;
    std::size_t reachableSymbols = 0;
    std::size_t graphEdges = 0;
    std::size_t iterations = 0;
};

struct DonorOptions {
    std::size_t maximumCandidates = 20;
    std::size_t maximumMatchedSymbols = 16;
};

struct DonorCandidate {
    std::string artifact;
    std::string image;
    std::filesystem::path path;
    std::vector<std::string> matchedSymbols;
    std::size_t sharedAPI = 0;
    std::size_t candidateAPI = 0;
    double weightedOverlap = 0.0;
    double jaccard = 0.0;
    double score = 0.0;
    bool exactSymbol = false;
    bool normalizedSymbol = false;
};

struct DonorPlan {
    std::string symbol;
    std::vector<std::string> consumers;
    std::vector<std::string> queryAPI;
    std::vector<DonorCandidate> candidates;
    std::size_t corpusImages = 0;
    std::size_t postingsVisited = 0;
};

struct DonorIndexedImage {
    std::string artifact;
    std::string image;
    std::filesystem::path path;
    std::uint64_t artifactBytes = 0;
    std::vector<std::string> api;
    std::vector<std::string> exactSymbols;
};

struct DonorIndex {
    std::vector<DonorIndexedImage> images;
    std::unordered_map<std::string, std::vector<std::uint32_t>> postings;
    std::size_t postingEntries = 0;
};

enum class DonorCoverageCostModel { Uniform, ApiSurface, BinarySize };

struct DonorCoverageOptions {
    std::size_t maximumDonors = 8;
    std::size_t maximumReportedSymbols = 64;
    double targetCoverage = 1.0;
    DonorCoverageCostModel costModel = DonorCoverageCostModel::Uniform;
    // Zero means unlimited. The unit follows costModel: exported API count for
    // ApiSurface, MiB for BinarySize.
    double maximumCost = 0.0;
};

struct DonorCoverageSelection {
    std::string artifact;
    std::string image;
    std::filesystem::path path;
    std::vector<std::string> newlyCoveredSymbols;
    std::size_t newlyCovered = 0;
    double newlyCoveredWeight = 0.0;
    double estimatedCost = 1.0;
    double efficiency = 0.0;
    double cumulativeCost = 0.0;
    double cumulativeCoverage = 0.0;
};

struct DonorCoveragePlan {
    DonorCoverageCostModel costModel = DonorCoverageCostModel::Uniform;
    std::vector<DonorCoverageSelection> selections;
    std::vector<std::string> uncoveredSymbols;
    std::size_t demandSymbols = 0;
    std::size_t coveredSymbols = 0;
    std::size_t corpusImages = 0;
    double totalWeight = 0.0;
    double coveredWeight = 0.0;
    double totalCost = 0.0;
    bool costBudgetExhausted = false;
};

struct DonorContractCoveragePlan {
    DonorCoverageCostModel costModel = DonorCoverageCostModel::Uniform;
    std::vector<DonorCoverageSelection> selections;
    std::vector<std::string> uncoveredContracts;
    std::size_t demandContracts = 0;
    std::size_t coveredContracts = 0;
    std::size_t corpusImages = 0;
    double totalWeight = 0.0;
    double coveredWeight = 0.0;
    double totalCost = 0.0;
    bool costBudgetExhausted = false;
};

struct GapClusterOptions {
    std::size_t maximumClusters = 32;
    std::size_t maximumReportedSymbols = 12;
};

struct GapCluster {
    std::string contract;
    std::vector<std::string> sampleSymbols;
    std::vector<std::string> consumers;
    std::size_t symbolCount = 0;
    std::size_t weakSymbols = 0;
    std::size_t donorImages = 0;
    std::uint64_t staticReferences = 0;
    std::uint64_t runtimeHits = 0;
    double weight = 0.0;
    bool providerKnown = false;
    bool unresolved = false;
};

struct GapClusterPlan {
    std::vector<GapCluster> clusters;
    std::size_t totalSymbols = 0;
    std::size_t totalClusters = 0;
    std::size_t unresolvedClusters = 0;
    std::size_t donorBackedClusters = 0;
    double totalWeight = 0.0;
};

struct CorpusMember {
    std::string identity;
    CombinedSummaryIndex summary;
    double weight = 1.0;
};

struct CorpusDemandSummary {
    std::string symbol;
    std::string family;
    std::vector<std::string> artifacts;
    std::size_t runtimeObservedArtifacts = 0;
    std::size_t directlyReachableArtifacts = 0;
    std::uint64_t staticReferences = 0;
    std::uint64_t runtimeHits = 0;
    double aggregatePriority = 0.0;
};

struct CorpusFamilySummary {
    std::string family;
    std::vector<std::string> symbols;
    std::vector<std::string> artifacts;
    std::size_t runtimeObservedArtifacts = 0;
    std::size_t directlyReachableArtifacts = 0;
    std::uint64_t staticReferences = 0;
    std::uint64_t runtimeHits = 0;
    double score = 0.0;
};

struct CorpusPlan {
    std::vector<CorpusDemandSummary> demands;
    std::vector<CorpusFamilySummary> families;
    std::vector<std::string> minimizedArtifacts;
    std::size_t actionableSymbols = 0;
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
core::Status initializeIncrementalDemandState(const CombinedSummaryIndex& base,
                                              IncrementalDemandState& out);
std::vector<std::string> applySupportedSymbolsDeferred(IncrementalDemandState& state,
                                                       std::span<const std::string> supportedSymbols);
std::vector<std::string> applyRuntimeEvidenceDeferred(IncrementalDemandState& state,
                                                      std::span<const RuntimeEvidence> evidence);
std::vector<std::string> applySupportedSymbols(IncrementalDemandState& state,
                                               std::span<const std::string> supportedSymbols);
std::vector<std::string> applyRuntimeEvidence(IncrementalDemandState& state,
                                              std::span<const RuntimeEvidence> evidence);
void rebuildIncrementalIndexes(IncrementalDemandState& state, bool rebuildReferences = true);
void materializeIncrementalDemandOrder(IncrementalDemandState& state);
core::Status buildRefinementPlan(const InspectionReport& report,
                                 const CombinedSummaryIndex& summary,
                                 std::span<const std::string> blockers,
                                 RefinementOptions options,
                                 RefinementPlan& out);
core::Status buildRefinementPlan(const IncrementalDemandState& state,
                                 std::span<const std::string> blockers,
                                 RefinementOptions options,
                                 RefinementPlan& out);
core::Status buildImpactPlan(const IncrementalDemandState& state,
                             std::span<const std::string> symbols,
                             ImpactOptions options,
                             ImpactPlan& out);
core::Status buildWhyPlan(const IncrementalDemandState& state,
                          std::span<const std::string> entryPoints,
                          std::string_view target,
                          WhyOptions options,
                          WhyPlan& out);
core::Status buildIncrementalDelta(const IncrementalDemandState& state,
                                  std::span<const std::string> changedSymbols,
                                  ImpactOptions options,
                                  IncrementalDelta& out);
core::Status applySupportedSymbolsDifferential(IncrementalDemandState& state,
                                               std::span<const std::string> supportedSymbols,
                                               ImpactOptions options,
                                               IncrementalDelta& out);
core::Status applyRuntimeEvidenceDifferential(IncrementalDemandState& state,
                                              std::span<const RuntimeEvidence> evidence,
                                              ImpactOptions options,
                                              IncrementalDelta& out);
core::Status buildPrewarmPlan(const InspectionReport& report,
                              std::span<const RuntimeEvidence> evidence,
                              PrewarmOptions options,
                              PrewarmPlan& out);
core::Status buildLeveragePlan(const IncrementalDemandState& state,
                               LeverageOptions options,
                               LeveragePlan& out);
core::Status buildCriticalPlan(const IncrementalDemandState& state,
                              std::span<const std::string> entryPoints,
                              CriticalOptions options,
                              CriticalPlan& out);
core::Status buildDonorIndex(std::span<const InspectionReport> corpus, DonorIndex& out);
core::Status mergeDonorIndexes(std::span<const DonorIndex> shards, DonorIndex& out);
core::Status queryDonorIndex(const InspectionReport& subject,
                            const DonorIndex& index,
                            std::string_view symbol,
                            DonorOptions options,
                            DonorPlan& out);
core::Status buildDonorCoveragePlan(const InspectionReport& subject,
                                   const DonorIndex& index,
                                   DonorCoverageOptions options,
                                   DonorCoveragePlan& out);
core::Status buildDonorContractCoveragePlan(const InspectionReport& subject,
                                           const DonorIndex& index,
                                           DonorCoverageOptions options,
                                           DonorContractCoveragePlan& out);
core::Status buildDonorPlan(const InspectionReport& subject,
                           std::span<const InspectionReport> corpus,
                           std::string_view symbol,
                           DonorOptions options,
                           DonorPlan& out);
core::Status buildGapClusterPlan(const InspectionReport& subject,
                                 const DonorIndex& index,
                                 GapClusterOptions options,
                                 GapClusterPlan& out);
core::Status buildCorpusPlan(std::span<const CorpusMember> members, CorpusPlan& out);

}  // namespace mosaic::dependency
