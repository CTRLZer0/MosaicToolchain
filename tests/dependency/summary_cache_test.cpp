#include <mosaic/dependency/SummaryCache.h>

#include <cassert>
#include <filesystem>
#include <fstream>
#include <span>
#include <string>
#include <vector>

namespace md = mosaic::dependency;

int main() {
    const auto base = std::filesystem::temp_directory_path() / "mosaic-dependency-summary-cache-test";
    std::error_code ec;
    std::filesystem::remove_all(base, ec);
    std::filesystem::create_directories(base);
    const auto artifact = base / "fixture.bin";
    const auto child = base / "child.bin";
    const auto missing = base / "optional.bin";
    { std::ofstream out(artifact, std::ios::binary); out << "mosaic-cache-fixture-v1"; }
    { std::ofstream out(child, std::ios::binary); out << "child-v1"; }

    md::InspectionReport source;
    source.backend = "cache-test";
    source.root = artifact;
    md::Image image;
    image.path = artifact;
    image.identity = "fixture";
    image.target = {md::BinaryFormat::DEX, md::Platform::Android, md::Architecture::Arm64};
    image.dependencies.push_back({"provider", false});
    image.dependencySearchPaths = {"@loader_path/Frameworks", "$ORIGIN/lib"};
    image.imports.push_back({"Lapi/Foo;->call()V", "provider", false, 7, 3});
    image.exports.push_back({"Lapp/Main;"});
    image.references.push_back({"Lapp/Main;->start()V", "Lapi/Foo;->call()V",
                                md::ReferenceKind::Call, 5, true});
    image.typeRelations.push_back({"Lapp/Main;", "Landroid/app/Activity;", false});
    image.instantiatedTypes.push_back("Lapp/Main;");
    image.build.platformIdentifier = 1U;
    image.build.minimumOS = md::Version{14, 0, 0};
    image.build.sdk = md::Version{15, 0, 0};
    image.build.variants = {
        {1U, md::Version{14, 0, 0}, md::Version{15, 0, 0}, {{1U, md::Version{16, 0, 0}}}},
        {6U, md::Version{17, 0, 0}, md::Version{18, 0, 0}, {{3U, md::Version{19, 0, 0}}}},
    };
    image.importsComplete = false;
    image.importDiagnostic = "synthetic partial imports";
    source.images.push_back(image);
    source.failures.push_back({artifact, "synthetic"});
    source.inputs.push_back({artifact, md::InputObservationKind::File});
    source.inputs.push_back({child, md::InputObservationKind::File});
    source.inputs.push_back({missing, md::InputObservationKind::MissingFile});

    md::SummaryCache cache(base / "cache");
    md::SummaryCacheStats stats;
    assert(cache.store(artifact, source, &stats));
    assert(stats.stores == 1);
    md::InspectionReport loaded;
    bool hit = false;
    assert(cache.load(artifact, loaded, hit, &stats));
    assert(hit && stats.hits == 1);
    assert(loaded.backend == source.backend && loaded.images.size() == 1);
    const auto& restored = loaded.images.front();
    assert(restored.imports.size() == 1 && restored.imports[0].referenceCount == 7);
    assert(restored.references.size() == 1 && restored.references[0].dynamicDispatch);
    assert(restored.referencesComplete);
    assert(restored.typeRelations.size() == 1 && restored.instantiatedTypes.size() == 1);
    assert(restored.build.minimumOS && restored.build.minimumOS->major == 14);
    assert(restored.build.variants.size() == 2U);
    assert(restored.build.variants[1].platformIdentifier == 6U);
    assert(restored.build.variants[1].minimumOS.major == 17U);
    assert(restored.build.variants[1].tools.size() == 1U &&
           restored.build.variants[1].tools[0].identifier == 3U);
    assert(restored.dependencySearchPaths == image.dependencySearchPaths);
    assert(!restored.importsComplete && restored.importDiagnostic == image.importDiagnostic);

    md::Image imageSummary;
    bool imageHit = false;
    assert(cache.storeImage(artifact, "macho-image-summary-v1;arch=arm64", image, &stats));
    assert(cache.loadImage(artifact, "macho-image-summary-v1;arch=arm64",
                           imageSummary, imageHit, &stats));
    assert(imageHit && stats.imageHits == 1 && stats.imageStores == 1);
    assert(imageSummary.identity == image.identity);
    assert(imageSummary.dependencySearchPaths == image.dependencySearchPaths);
    assert(imageSummary.build.variants.size() == 2U);
    assert(imageSummary.build.variants[0].sdk.major == 15U);
    assert(!imageSummary.importsComplete && imageSummary.importDiagnostic == image.importDiagnostic);

    md::Image compactImageSummary;
    bool compactImageHit = false;
    assert(cache.loadImage(artifact, "macho-image-summary-v1;arch=arm64",
                           compactImageSummary, compactImageHit, &stats, false));
    assert(compactImageHit);
    assert(compactImageSummary.references.empty());
    assert(md::imageReferenceCount(compactImageSummary) == 1U);
    const auto compactEdge = md::imageReferenceAt(compactImageSummary, 0U);
    assert(compactEdge.from == image.references[0].from && compactEdge.to == image.references[0].to);
    assert(compactEdge.dynamicDispatch == image.references[0].dynamicDispatch);

    // Donor indexes are immutable corpus objects keyed independently of donor
    // argument order. A corrupted persisted index must become a safe miss.
    md::DonorIndex donorIndex;
    md::DonorIndexedImage donorImage;
    donorImage.artifact = "/tmp/provider";
    donorImage.image = "libProvider";
    donorImage.path = "/tmp/libProvider.dylib";
    donorImage.artifactBytes = 1234567U;
    donorImage.api = {"bar", "foo"};
    donorImage.exactSymbols = {"_bar", "_foo"};
    donorIndex.images.push_back(donorImage);
    donorIndex.postings["bar"] = {0U};
    donorIndex.postings["foo"] = {0U};
    donorIndex.postingEntries = 2U;
    const std::vector<std::string> donorKeysA{"key-b", "key-a"};
    const std::vector<std::string> donorKeysB{"key-a", "key-b"};
    const auto donorCorpusKey = md::SummaryCache::donorCorpusKey(donorKeysA);
    assert(donorCorpusKey == md::SummaryCache::donorCorpusKey(donorKeysB));
    assert(cache.storeDonorIndexByKey(donorCorpusKey, donorIndex, &stats));
    md::DonorIndex restoredDonorIndex;
    bool donorHit = false;
    assert(cache.loadDonorIndexByKey(donorCorpusKey, restoredDonorIndex, donorHit, &stats));
    assert(donorHit && stats.donorIndexHits == 1U && stats.donorIndexStores == 1U);
    assert(restoredDonorIndex.images.size() == 1U);
    assert(restoredDonorIndex.images[0].artifactBytes == donorImage.artifactBytes);
    assert(restoredDonorIndex.images[0].api == donorImage.api);
    assert(restoredDonorIndex.images[0].exactSymbols == donorImage.exactSymbols);
    assert(restoredDonorIndex.postings.at("foo") == std::vector<std::uint32_t>{0U});
    assert(restoredDonorIndex.postingEntries == 2U);
    const auto donorPath = cache.directory() / "donors" / (donorCorpusKey + ".mdonor");
    {
        std::fstream donorFile(donorPath, std::ios::binary | std::ios::in | std::ios::out);
        assert(donorFile);
        donorFile.seekg(0, std::ios::end);
        const auto donorSize = donorFile.tellg();
        assert(donorSize > 16);
        donorFile.seekg(donorSize / 2);
        char byte = 0; donorFile.read(&byte, 1); assert(donorFile);
        byte ^= 0x5a; donorFile.seekp(donorSize / 2); donorFile.write(&byte, 1); assert(donorFile);
    }
    restoredDonorIndex = {}; donorHit = true;
    assert(cache.loadDonorIndexByKey(donorCorpusKey, restoredDonorIndex, donorHit, &stats));
    assert(!donorHit && stats.donorIndexMisses >= 1U);
    assert(!std::filesystem::exists(donorPath));

    const std::string donorArtifactKey = "donor-artifact-key";
    assert(cache.storeDonorShardByKey(donorArtifactKey, donorIndex, &stats));
    md::DonorIndex restoredDonorShard;
    bool donorShardHit = false;
    assert(cache.loadDonorShardByKey(donorArtifactKey, restoredDonorShard, donorShardHit, &stats));
    assert(donorShardHit && stats.donorShardHits == 1U && stats.donorShardStores == 1U);
    assert(restoredDonorShard.images.size() == 1U);
    assert(restoredDonorShard.postings.at("bar") == std::vector<std::uint32_t>{0U});

    std::string artifactKey;
    assert(md::SummaryCache::contentKey(artifact, artifactKey));
    const std::string fixtureBytes = "mosaic-cache-fixture-v1";
    const auto byteView = std::as_bytes(std::span<const char>(fixtureBytes.data(), fixtureBytes.size()));
    std::string snapshotKey;
    assert(md::SummaryCache::contentKey(artifact, byteView, snapshotKey));
    assert(snapshotKey == artifactKey);

    // A freshly captured snapshot can publish the same witness used by the
    // metadata-only warm path without rereading the artifact.
    const auto snapshotArtifact = base / "snapshot.bin";
    { std::ofstream out(snapshotArtifact, std::ios::binary); out << fixtureBytes; }
    md::ArtifactWitness snapshotWitness;
    assert(cache.witnessArtifact(snapshotArtifact, snapshotWitness));
    std::string snapshotArtifactKey;
    md::SummaryCacheStats snapshotStats;
    assert(cache.resolveContentKeyFromBytes(snapshotArtifact, snapshotWitness, byteView,
                                            snapshotArtifactKey, &snapshotStats));
    assert(snapshotStats.fingerprintHashes == 1 &&
           snapshotStats.fingerprintBytes == fixtureBytes.size());
    bool snapshotMetadataHit = false;
    std::string recoveredSnapshotKey;
    assert(cache.lookupContentKey(snapshotArtifact, snapshotWitness, recoveredSnapshotKey,
                                  snapshotMetadataHit, &snapshotStats));
    assert(snapshotMetadataHit && recoveredSnapshotKey == snapshotArtifactKey);
    md::SummaryCacheStats keyStats;
    md::InspectionReport keyedReport;
    bool keyedHit = false;
    assert(cache.loadByKey(artifactKey, keyedReport, keyedHit, &keyStats));
    assert(keyedHit && keyStats.hits == 1);
    assert(keyedReport.images.size() == 1 && keyedReport.images[0].references.size() == 1);

    md::CombinedSummaryIndex analysis;
    analysis.images.push_back({"fixture", 0, true});
    md::DemandSummary summary;
    summary.symbol = "Lapi/Foo;->call()V";
    summary.consumers = {"fixture"};
    summary.staticReferences = 7;
    summary.unresolved = true;
    summary.actionable = true;
    summary.directlyReachableFromEntry = true;
    summary.directEntryDepth = 2;
    summary.reachableFromEntry = true;
    summary.entryDepth = 3;
    summary.family = "Lapi/Foo;";
    summary.priority = 1234.5;
    analysis.demands.push_back(summary);
    assert(cache.storeAnalysis(artifact, "entry=main;rta=0", analysis, &stats));
    md::CombinedSummaryIndex restoredAnalysis;
    bool analysisHit = false;
    assert(cache.loadAnalysis(artifact, "entry=main;rta=0", restoredAnalysis, analysisHit, &stats));
    assert(analysisHit && stats.analysisHits == 1);
    assert(restoredAnalysis.demands.size() == 1);
    assert(restoredAnalysis.demands[0].priority == 1234.5);
    assert(restoredAnalysis.demands[0].directEntryDepth == 2);
    assert(restoredAnalysis.demands[0].entryDepth == 3);

    md::CombinedSummaryIndex keyedAnalysis;
    bool keyedAnalysisHit = false;
    assert(cache.loadAnalysisByKey(artifactKey, "entry=main;rta=0", keyedAnalysis,
                                   keyedAnalysisHit, &keyStats));
    assert(keyedAnalysisHit && keyStats.analysisHits == 1);
    assert(keyedAnalysis.demands.size() == 1 && keyedAnalysis.demands[0].symbol == summary.symbol);

    md::IncrementalDemandState state;
    state.index = analysis;
    state.forwardReferences["Lapp/Main;->start()V"] = {"Lapi/Foo;->call()V"};
    state.referenceEdges = 1;
    assert(cache.storeStateByKey(artifactKey, "entry=main;rta=0", state, &stats));
    md::IncrementalDemandState restoredState;
    bool stateHit = false;
    assert(cache.loadStateByKey(artifactKey, "entry=main;rta=0", restoredState, stateHit, &stats));
    assert(stateHit && stats.stateHits == 1);
    assert(restoredState.referenceEdges == 1);
    assert(restoredState.forwardReferences.empty() && restoredState.reverseReferences.empty());
    assert(restoredState.referenceIndex.symbolCount() == 2U);
    assert(restoredState.referenceIndex.symbols.empty());
    assert(!restoredState.referenceIndex.symbolStorage.empty());
    assert(restoredState.referenceIndex.symbolOffsets.size() == 3U);
    assert(restoredState.referenceIndex.findSymbol("Lapi/Foo;->call()V").has_value());
    assert(restoredState.referenceIndex.symbol(0U) == "Lapi/Foo;->call()V" ||
           restoredState.referenceIndex.symbol(1U) == "Lapi/Foo;->call()V");
    assert(restoredState.referenceIndex.forwardTargets.size() == 1U);
    assert(restoredState.referenceIndex.reverseTargets.size() == 1U);
    assert(restoredState.symbolIndex.contains("Lapi/Foo;->call()V"));

    assert(cache.storeSemanticState("semantic-fixture", "entry=main;rta=0", state, &stats));
    md::IncrementalDemandState semanticState;
    bool semanticHit = false;
    assert(cache.loadSemanticState("semantic-fixture", "entry=main;rta=0", semanticState, semanticHit, &stats));
    assert(semanticHit && stats.semanticStateHits == 1);
    assert(semanticState.referenceEdges == 1);

    // Artifact and semantic state entries contain the same immutable payload.
    // Publishing aliases must preserve round-trip behavior in both directions;
    // filesystems without hard-link support transparently use a copy fallback.
    const std::string aliasQuery = "entry=alias;rta=0";
    assert(cache.storeStateByKey(artifactKey, aliasQuery, state, &stats));
    assert(cache.linkSemanticStateFromArtifact(artifactKey, "semantic-linked", aliasQuery, &stats));
    md::IncrementalDemandState linkedSemantic; bool linkedSemanticHit = false;
    assert(cache.loadSemanticState("semantic-linked", aliasQuery, linkedSemantic, linkedSemanticHit, &stats));
    assert(linkedSemanticHit && linkedSemantic.referenceEdges == state.referenceEdges);
    assert(cache.linkStateFromSemantic("semantic-linked", artifactKey, aliasQuery, &stats));
    md::IncrementalDemandState linkedArtifact; bool linkedArtifactHit = false;
    assert(cache.loadStateByKey(artifactKey, aliasQuery, linkedArtifact, linkedArtifactHit, &stats));
    assert(linkedArtifactHit && linkedArtifact.referenceEdges == state.referenceEdges);

    // Shared graph sidecars are immutable content-addressed objects. Corrupting
    // one must invalidate every state that references it rather than exposing a
    // partially decoded or stale graph.
    std::filesystem::path graphPath;
    for (const auto& entry : std::filesystem::directory_iterator(cache.directory() / "graphs")) {
        if (entry.is_regular_file() && entry.path().extension() == ".mdgraph") {
            graphPath = entry.path();
            break;
        }
    }
    assert(!graphPath.empty());
    {
        std::fstream graphFile(graphPath, std::ios::binary | std::ios::in | std::ios::out);
        assert(graphFile);
        graphFile.seekg(0, std::ios::end);
        const auto size = graphFile.tellg();
        assert(size > 16);
        const auto offset = size / 2;
        graphFile.seekg(offset);
        char byte = 0;
        graphFile.read(&byte, 1);
        assert(graphFile);
        byte ^= 0x5a;
        graphFile.seekp(offset);
        graphFile.write(&byte, 1);
        assert(graphFile);
    }
    md::IncrementalDemandState corruptedState;
    bool corruptedHit = true;
    assert(cache.loadStateByKey(artifactKey, "entry=main;rta=0", corruptedState, corruptedHit, &stats));
    assert(!corruptedHit && stats.graphMisses >= 1);

    // A child-only closure change invalidates the warm report even when the
    // root artifact key is unchanged. Restoring identical content cuts off
    // propagation and makes the old cache entry valid again.
    { std::ofstream out(child, std::ios::binary | std::ios::trunc); out << "child-v2"; }
    keyedReport = {}; keyedHit = true;
    assert(cache.loadByKey(artifactKey, keyedReport, keyedHit, &keyStats));
    assert(!keyedHit && keyStats.inputValidationMisses >= 1);
    { std::ofstream out(child, std::ios::binary | std::ios::trunc); out << "child-v1"; }
    keyedReport = {}; keyedHit = false;
    assert(cache.loadByKey(artifactKey, keyedReport, keyedHit, &keyStats));
    assert(keyedHit);

    // Missing probes are dependencies too: a newly appearing candidate must
    // invalidate a cached closure resolution.
    { std::ofstream out(missing, std::ios::binary | std::ios::trunc); out << "appeared"; }
    keyedReport = {}; keyedHit = true;
    assert(cache.loadByKey(artifactKey, keyedReport, keyedHit, &keyStats));
    assert(!keyedHit);
    std::filesystem::remove(missing, ec);
    keyedReport = {}; keyedHit = false;
    assert(cache.loadByKey(artifactKey, keyedReport, keyedHit, &keyStats));
    assert(keyedHit);

    { std::ofstream out(artifact, std::ios::binary | std::ios::trunc); out << "changed"; }
    loaded = {}; hit = true;
    assert(cache.load(artifact, loaded, hit, &stats));
    assert(!hit && stats.misses == 1);

    keyedReport = {}; keyedHit = false;
    assert(cache.loadByKey(artifactKey, keyedReport, keyedHit, &keyStats));
    assert(keyedHit);  // The caller already proved this exact artifact fingerprint.

    assert(cache.store(artifact, source, &stats));
    md::SummaryCachePolicy policy;
    policy.maximumEntries = 0;
    policy.maximumBytes = 1;
    policy.maximumAgeSeconds = 0;
    assert(cache.prune(policy, &stats));
    assert(stats.prunedEntries >= 1 && stats.prunedBytes > 0);
    std::filesystem::remove_all(base, ec);
    return 0;
}
