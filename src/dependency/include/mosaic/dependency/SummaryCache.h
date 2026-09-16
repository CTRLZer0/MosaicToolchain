#pragma once

#include <algorithm>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>

#include <mosaic/core/Status.h>
#include <mosaic/dependency/Analysis.h>
#include <mosaic/dependency/Model.h>

namespace mosaic::dependency {

struct ArtifactWitness {
    std::uint64_t size = 0;
    std::int64_t writeTime = 0;

    bool operator==(const ArtifactWitness&) const = default;
};

struct SummaryCachePolicy {
    std::uint64_t maximumBytes = 1024ULL * 1024ULL * 1024ULL;
    std::size_t maximumEntries = 4096;
    std::uint64_t maximumAgeSeconds = 7ULL * 24ULL * 60ULL * 60ULL;
};

struct SummaryCacheStats {
    std::size_t hits = 0;
    std::size_t misses = 0;
    std::size_t stores = 0;
    std::size_t analysisHits = 0;
    std::size_t analysisMisses = 0;
    std::size_t analysisStores = 0;
    std::size_t stateHits = 0;
    std::size_t stateMisses = 0;
    std::size_t stateStores = 0;
    std::size_t semanticStateHits = 0;
    std::size_t semanticStateMisses = 0;
    std::size_t semanticStateStores = 0;
    std::size_t graphHits = 0;
    std::size_t graphMisses = 0;
    std::size_t graphStores = 0;
    std::size_t imageHits = 0;
    std::size_t imageMisses = 0;
    std::size_t imageStores = 0;
    std::size_t donorIndexHits = 0;
    std::size_t donorIndexMisses = 0;
    std::size_t donorIndexStores = 0;
    std::size_t donorShardHits = 0;
    std::size_t donorShardMisses = 0;
    std::size_t donorShardStores = 0;
    std::size_t fingerprintMetadataHits = 0;
    std::size_t fingerprintHintHits = 0;
    std::size_t fingerprintHintMisses = 0;
    std::size_t fingerprintHashes = 0;
    std::uint64_t fingerprintBytes = 0;
    std::size_t inputValidationHits = 0;
    std::size_t inputValidationMisses = 0;
    std::size_t workingSetWaits = 0;
    std::uint64_t peakWorkingSetBytes = 0;
    std::size_t prunedEntries = 0;
    std::uint64_t prunedBytes = 0;

    void merge(const SummaryCacheStats& other) noexcept {
        hits += other.hits; misses += other.misses; stores += other.stores;
        analysisHits += other.analysisHits; analysisMisses += other.analysisMisses; analysisStores += other.analysisStores;
        stateHits += other.stateHits; stateMisses += other.stateMisses; stateStores += other.stateStores;
        semanticStateHits += other.semanticStateHits; semanticStateMisses += other.semanticStateMisses; semanticStateStores += other.semanticStateStores;
        graphHits += other.graphHits; graphMisses += other.graphMisses; graphStores += other.graphStores;
        imageHits += other.imageHits; imageMisses += other.imageMisses; imageStores += other.imageStores;
        donorIndexHits += other.donorIndexHits; donorIndexMisses += other.donorIndexMisses; donorIndexStores += other.donorIndexStores;
        donorShardHits += other.donorShardHits; donorShardMisses += other.donorShardMisses; donorShardStores += other.donorShardStores;
        fingerprintMetadataHits += other.fingerprintMetadataHits;
        fingerprintHintHits += other.fingerprintHintHits; fingerprintHintMisses += other.fingerprintHintMisses;
        fingerprintHashes += other.fingerprintHashes;
        fingerprintBytes += other.fingerprintBytes; inputValidationHits += other.inputValidationHits; inputValidationMisses += other.inputValidationMisses;
        workingSetWaits += other.workingSetWaits; peakWorkingSetBytes = std::max(peakWorkingSetBytes, other.peakWorkingSetBytes);
        prunedEntries += other.prunedEntries; prunedBytes += other.prunedBytes;
    }
};

class SummaryCache {
public:
    explicit SummaryCache(std::filesystem::path directory);

    const std::filesystem::path& directory() const noexcept { return directory_; }
    core::Status load(const std::filesystem::path& artifact, InspectionReport& report,
                      bool& hit, SummaryCacheStats* stats = nullptr) const;
    core::Status store(const std::filesystem::path& artifact, const InspectionReport& report,
                       SummaryCacheStats* stats = nullptr) const;
    core::Status loadByKey(std::string_view artifactKey, InspectionReport& report,
                           bool& hit, SummaryCacheStats* stats = nullptr) const;
    core::Status storeByKey(std::string_view artifactKey, const InspectionReport& report,
                            SummaryCacheStats* stats = nullptr) const;
    core::Status storeInputsByKey(std::string_view artifactKey, const InspectionReport& report,
                                  SummaryCacheStats* stats = nullptr) const;
    core::Status loadImage(const std::filesystem::path& artifact, std::string_view queryKey,
                           Image& image, bool& hit, SummaryCacheStats* stats = nullptr,
                           bool materializeReferenceStrings = true) const;
    core::Status storeImage(const std::filesystem::path& artifact, std::string_view queryKey,
                            const Image& image, SummaryCacheStats* stats = nullptr) const;
    core::Status loadImageByKey(std::string_view artifactKey, std::string_view queryKey,
                                Image& image, bool& hit, SummaryCacheStats* stats = nullptr,
                                bool materializeReferenceStrings = true) const;
    core::Status storeImageByKey(std::string_view artifactKey, std::string_view queryKey,
                                 const Image& image, SummaryCacheStats* stats = nullptr) const;
    core::Status loadDonorIndexByKey(std::string_view corpusKey, DonorIndex& index, bool& hit,
                                      SummaryCacheStats* stats = nullptr) const;
    core::Status storeDonorIndexByKey(std::string_view corpusKey, const DonorIndex& index,
                                       SummaryCacheStats* stats = nullptr) const;
    core::Status loadDonorShardByKey(std::string_view artifactKey, DonorIndex& index, bool& hit,
                                      SummaryCacheStats* stats = nullptr) const;
    core::Status storeDonorShardByKey(std::string_view artifactKey, const DonorIndex& index,
                                       SummaryCacheStats* stats = nullptr) const;
    static std::string donorCorpusKey(std::span<const std::string> artifactKeys);
    core::Status loadAnalysis(const std::filesystem::path& artifact, std::string_view queryKey,
                              CombinedSummaryIndex& index, bool& hit,
                              SummaryCacheStats* stats = nullptr) const;
    core::Status storeAnalysis(const std::filesystem::path& artifact, std::string_view queryKey,
                               const CombinedSummaryIndex& index,
                               SummaryCacheStats* stats = nullptr) const;
    core::Status loadAnalysisByKey(std::string_view artifactKey, std::string_view queryKey,
                                   CombinedSummaryIndex& index, bool& hit,
                                   SummaryCacheStats* stats = nullptr) const;
    core::Status storeAnalysisByKey(std::string_view artifactKey, std::string_view queryKey,
                                    const CombinedSummaryIndex& index,
                                    SummaryCacheStats* stats = nullptr) const;
    core::Status loadState(const std::filesystem::path& artifact, std::string_view queryKey,
                           IncrementalDemandState& state, bool& hit,
                           SummaryCacheStats* stats = nullptr) const;
    core::Status storeState(const std::filesystem::path& artifact, std::string_view queryKey,
                            const IncrementalDemandState& state,
                            SummaryCacheStats* stats = nullptr) const;
    core::Status loadStateByKey(std::string_view artifactKey, std::string_view queryKey,
                                IncrementalDemandState& state, bool& hit,
                                SummaryCacheStats* stats = nullptr) const;
    core::Status storeStateByKey(std::string_view artifactKey, std::string_view queryKey,
                                 const IncrementalDemandState& state,
                                 SummaryCacheStats* stats = nullptr) const;
    // Semantic state is detached from filesystem manifests. Callers may only
    // query it with a key freshly derived from a normalized InspectionReport.
    core::Status loadSemanticState(std::string_view semanticKey, std::string_view queryKey,
                                   IncrementalDemandState& state, bool& hit,
                                   SummaryCacheStats* stats = nullptr) const;
    core::Status storeSemanticState(std::string_view semanticKey, std::string_view queryKey,
                                    const IncrementalDemandState& state,
                                    SummaryCacheStats* stats = nullptr) const;
    // Artifact and semantic states serialize the same immutable payload. These
    // helpers publish an alias from an already-written state, preferring a
    // hard link and falling back to a file copy when links are unavailable.
    core::Status linkSemanticStateFromArtifact(std::string_view artifactKey,
                                               std::string_view semanticKey,
                                               std::string_view queryKey,
                                               SummaryCacheStats* stats = nullptr) const;
    core::Status linkStateFromSemantic(std::string_view semanticKey,
                                       std::string_view artifactKey,
                                       std::string_view queryKey,
                                       SummaryCacheStats* stats = nullptr) const;
    core::Status prune(const SummaryCachePolicy& policy,
                       SummaryCacheStats* stats = nullptr) const;
    core::Status pruneIfNeeded(const SummaryCachePolicy& policy, std::uint64_t intervalSeconds,
                               SummaryCacheStats* stats = nullptr) const;

    // Fast persistent fingerprint lookup. Unchanged files are validated from a
    // stat witness; changed or racily-clean files fall back to a full content
    // fingerprint and refresh the witness.
    core::Status resolveContentKey(const std::filesystem::path& artifact, std::string& out,
                                   bool& metadataHit, SummaryCacheStats* stats = nullptr,
                                   ArtifactWitness* provenWitness = nullptr) const;

    // Snapshot-oriented fingerprint API. It lets a backend reuse bytes it has
    // already read for parsing while preserving the same racy-file checks as
    // resolveContentKey().
    core::Status witnessArtifact(const std::filesystem::path& artifact,
                                 ArtifactWitness& out) const;
    core::Status lookupContentKey(const std::filesystem::path& artifact,
                                  const ArtifactWitness& witness,
                                  std::string& out, bool& hit,
                                  SummaryCacheStats* stats = nullptr) const;
    core::Status resolveContentKeyFromBytes(const std::filesystem::path& artifact,
                                            const ArtifactWitness& witness,
                                            std::span<const std::byte> bytes,
                                            std::string& out,
                                            SummaryCacheStats* stats = nullptr) const;

    static core::Status contentKey(const std::filesystem::path& artifact, std::string& out);
    static core::Status contentKey(const std::filesystem::path& artifact,
                                   std::span<const std::byte> bytes, std::string& out);

private:
    std::filesystem::path directory_;
};

}  // namespace mosaic::dependency
