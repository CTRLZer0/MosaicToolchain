#include <mosaic/dependency/Analysis.h>
#include <mosaic/dependency/Projection.h>

#include <algorithm>
#include <cassert>
#include <string>
#include <vector>

namespace md = mosaic::dependency;

md::DemandSummary demand(std::string symbol, std::string family, double priority,
                         std::uint64_t refs, bool direct = false, std::uint64_t hits = 0) {
    md::DemandSummary value;
    value.symbol = std::move(symbol);
    value.family = std::move(family);
    value.priority = priority;
    value.staticReferences = refs;
    value.runtimeHits = hits;
    value.actionable = true;
    value.unresolved = true;
    value.directlyReachableFromEntry = direct;
    return value;
}

int main() {
    md::CorpusMember a;
    a.identity = "app-a";
    a.summary.demands = {demand("api.x", "family-x", 100, 10, true, 2),
                         demand("api.y", "family-y", 40, 3)};
    md::CorpusMember b;
    b.identity = "app-b";
    b.summary.demands = {demand("api.x", "family-x", 80, 8),
                         demand("api.z", "family-z", 30, 2)};
    md::CorpusMember c;
    c.identity = "app-c";
    c.summary.demands = {demand("api.y", "family-y", 60, 4),
                         demand("api.z", "family-z", 70, 5, true)};

    const std::vector<md::CorpusMember> members{a, b, c};
    md::CorpusPlan plan;
    assert(md::buildCorpusPlan(members, plan));
    assert(plan.actionableSymbols == 3);
    assert(plan.minimizedArtifacts.size() == 2);

    const auto x = std::find_if(plan.demands.begin(), plan.demands.end(),
        [](const auto& item) { return item.symbol == "api.x"; });
    assert(x != plan.demands.end());
    assert(x->artifacts.size() == 2 && x->runtimeObservedArtifacts == 1);
    assert(x->directlyReachableArtifacts == 1 && x->staticReferences == 18);

    const auto family = std::find_if(plan.families.begin(), plan.families.end(),
        [](const auto& item) { return item.family == "family-x"; });
    assert(family != plan.families.end());
    assert(family->artifacts.size() == 2 && family->symbols.size() == 1);
    assert(family->runtimeObservedArtifacts == 1 && family->directlyReachableArtifacts == 1);

    auto invalid = a;
    invalid.identity = "invalid";
    invalid.weight = 0.0;
    const std::vector<md::CorpusMember> invalidMembers{invalid};
    assert(!md::buildCorpusPlan(invalidMembers, plan));

    {
        md::InspectionReport report;
        report.backend = "projection-test";
        md::Image root;
        root.path = "/tmp/root-a";
        root.identity = "root";
        root.dependencies = {{"child", false}, {"aux", true}};
        root.imports = {{"api.z", "child", false, 2, 0}, {"api.a", {}, true, 1, 0}};
        root.exports = {{"root.export"}, {"root.other"}};
        root.references = {{"entry", "api.z", md::ReferenceKind::Call, 2, false},
                           {"entry", "api.a", md::ReferenceKind::Call, 1, true}};
        root.typeRelations = {{"LRoot;", "LBase;", false}, {"LBase;", "LObject;", false}};
        root.instantiatedTypes = {"LRoot;", "LBase;"};
        root.build.minimumOS = md::Version{1, 0, 0};
        md::Image child;
        child.identity = "child";
        child.exports = {{"api.z"}};
        report.images = {root, child};

        md::ProjectionKeys base;
        assert(md::buildProjectionKeys(report, base));
        auto metadataOnly = report;
        metadataOnly.images[0].path = "/different/path";
        metadataOnly.images[0].build.minimumOS = md::Version{99, 0, 0};
        metadataOnly.failures.push_back({"/tmp/x", "diagnostic changed"});
        metadataOnly.inputs.push_back({"/tmp/input", md::InputObservationKind::MissingFile});
        std::reverse(metadataOnly.images[0].dependencies.begin(), metadataOnly.images[0].dependencies.end());
        std::reverse(metadataOnly.images[0].imports.begin(), metadataOnly.images[0].imports.end());
        std::reverse(metadataOnly.images[0].exports.begin(), metadataOnly.images[0].exports.end());
        std::reverse(metadataOnly.images[0].references.begin(), metadataOnly.images[0].references.end());
        std::reverse(metadataOnly.images[0].typeRelations.begin(), metadataOnly.images[0].typeRelations.end());
        std::reverse(metadataOnly.images[0].instantiatedTypes.begin(), metadataOnly.images[0].instantiatedTypes.end());
        md::ProjectionKeys metadataKeys;
        assert(md::buildProjectionKeys(metadataOnly, metadataKeys));
        assert(metadataKeys.planning == base.planning);

        auto symbolChange = report;
        symbolChange.images[0].imports[0].referenceCount += 1;
        md::ProjectionKeys symbolKeys;
        assert(md::buildProjectionKeys(symbolChange, symbolKeys));
        assert(symbolKeys.symbols != base.symbols && symbolKeys.planning != base.planning);
        assert(symbolKeys.closure == base.closure);
        assert(symbolKeys.references == base.references);
        assert(symbolKeys.types == base.types);

        auto referenceChange = report;
        referenceChange.images[0].references[0].dynamicDispatch = true;
        md::ProjectionKeys referenceKeys;
        assert(md::buildProjectionKeys(referenceChange, referenceKeys));
        assert(referenceKeys.references != base.references && referenceKeys.planning != base.planning);
        assert(referenceKeys.closure == base.closure);
        assert(referenceKeys.symbols == base.symbols);
        assert(referenceKeys.types == base.types);

        auto typeChange = report;
        typeChange.images[0].instantiatedTypes.push_back("LOther;");
        md::ProjectionKeys typeKeys;
        assert(md::buildProjectionKeys(typeChange, typeKeys));
        assert(typeKeys.types != base.types && typeKeys.planning != base.planning);

        auto closureChange = report;
        closureChange.images[0].dependencies.push_back({"other", true});
        md::ProjectionKeys closureKeys;
        assert(md::buildProjectionKeys(closureChange, closureKeys));
        assert(closureKeys.closure != base.closure && closureKeys.planning != base.planning);
    }

    {
        md::InspectionReport report;
        report.backend = "prewarm-test";
        md::Image root;
        root.path = "/tmp/root";
        root.identity = "root";
        root.target = {md::BinaryFormat::MachO, md::Platform::MacOS, md::Architecture::Arm64};
        root.imports = {{"hot.a", {}, false, 2, 0}, {"cold", {}, false, 100, 0}};
        md::Image child;
        child.path = "/tmp/child";
        child.identity = "child";
        child.target = root.target;
        child.imports = {{"hot.a", {}, false, 10, 0}, {"hot.b", {}, false, 5, 0}};
        report.images = {root, child};
        const std::vector<md::RuntimeEvidence> evidence{
            {"hot.a", 100}, {"hot.b", 20}, {"cold", 1}};
        md::PrewarmOptions options;
        options.maximumImages = 1;
        options.maximumSymbols = 2;
        options.hitCoverage = 0.99;
        md::PrewarmPlan prewarm;
        assert(md::buildPrewarmPlan(report, evidence, options, prewarm));
        assert(prewarm.totalRuntimeHits == 121U);
        assert((prewarm.hotSymbols == std::vector<std::string>{"hot.a", "hot.b"}));
        assert(prewarm.images.size() == 1U && prewarm.images[0].identity == "child");
        assert(prewarm.images[0].architecture == md::Architecture::Arm64);
        assert(prewarm.images[0].runtimeHits == 120U);
        assert(prewarm.images[0].staticReferences == 15U);
        assert(prewarm.selectedRuntimeHits == 120U);
    }

    {
        md::InspectionReport report;
        report.backend = "numeric-cha-test";
        md::Image image;
        image.identity = "root";
        image.imports = {
            {"LBase;->foo()V", {}, false, 1, 0},
            {"LChild;->foo()V", {}, false, 1, 0},
            {"LOther;->foo()V", {}, false, 1, 0},
        };
        image.exports = {{"LBase;->foo()V"}, {"LChild;->foo()V"}, {"LOther;->foo()V"}};
        image.references = {{"entry", "LBase;->foo()V", md::ReferenceKind::Call, 1, true}};
        image.typeRelations = {{"LChild;", "LBase;", false}, {"LOther;", "LBase;", false}};
        image.instantiatedTypes = {"LChild;"};
        report.images.push_back(std::move(image));
        const std::vector<std::string> entries{"entry"};

        auto findDemand = [](const md::CombinedSummaryIndex& index, std::string_view symbol) -> const md::DemandSummary* {
            for (const auto& demand : index.demands) if (demand.symbol == symbol) return &demand;
            return nullptr;
        };

        md::CombinedSummaryIndex cha;
        assert(md::buildCombinedSummaryIndex(report, {}, entries, {}, false, cha));
        for (const auto* symbol : {"LBase;->foo()V", "LChild;->foo()V", "LOther;->foo()V"}) {
            const auto* demand = findDemand(cha, symbol);
            assert(demand && demand->reachableFromEntry && demand->entryDepth == 1U);
        }
        const auto* base = findDemand(cha, "LBase;->foo()V");
        const auto* child = findDemand(cha, "LChild;->foo()V");
        assert(base && base->directlyReachableFromEntry && base->directEntryDepth == 1U);
        assert(child && !child->directlyReachableFromEntry);

        md::CombinedSummaryIndex rta;
        assert(md::buildCombinedSummaryIndex(report, {}, entries, {}, true, rta));
        assert(findDemand(rta, "LBase;->foo()V")->reachableFromEntry);
        assert(findDemand(rta, "LChild;->foo()V")->reachableFromEntry);
        assert(!findDemand(rta, "LOther;->foo()V")->reachableFromEntry);
    }

    {
        md::InspectionReport report;
        report.backend = "compact-reference-index-test";
        md::Image image;
        image.identity = "root";
        image.references = {
            {"A", "B", md::ReferenceKind::Call, 1, false},
            {"A", "C", md::ReferenceKind::Call, 1, false},
            {"B", "C", md::ReferenceKind::Call, 1, false},
            {"D", "A", md::ReferenceKind::Call, 1, false},
            // Duplicate observations collapse to one relation in both the
            // cold-built CSR and the legacy adjacency fallback.
            {"A", "B", md::ReferenceKind::Call, 3, false},
            {"ignored", "target", md::ReferenceKind::Unknown, 1, false},
        };
        for (const auto* symbol : {"A", "B", "C", "D"})
            image.imports.push_back({symbol, {}, false, 1, 0});
        report.images.push_back(std::move(image));

        md::IncrementalDemandState indexed;
        assert(md::initializeIncrementalDemandState(report, {}, {}, false, indexed));
        assert(indexed.referenceIndex.symbolCount() == 4U);
        assert(indexed.referenceIndex.symbols.empty());
        assert(!indexed.referenceIndex.symbolStorage.empty());
        assert(indexed.referenceIndex.symbolOffsets.size() == 5U);
        assert(indexed.referenceIndex.forwardTargets.size() == 4U);
        assert(indexed.referenceEdges == 4U);
        assert(indexed.forwardReferences.empty() && indexed.reverseReferences.empty());

        const std::vector<std::string> blockers{"A"};
        md::RefinementOptions options;
        options.maximumDepth = 3;
        options.maximumSymbols = 32;
        md::RefinementPlan compactPlan;
        assert(md::buildRefinementPlan(indexed, blockers, options, compactPlan));

        auto legacy = indexed;
        legacy.referenceIndex = {};
        legacy.forwardReferences.clear();
        legacy.reverseReferences.clear();
        legacy.referenceEdges = 0U;
        for (const auto& edge : report.images[0].references) {
            if (edge.from.empty() || edge.to.empty() || edge.kind == md::ReferenceKind::Unknown) continue;
            legacy.forwardReferences[edge.from].push_back(edge.to);
            legacy.reverseReferences[edge.to].push_back(edge.from);
            ++legacy.referenceEdges;
        }
        for (auto* graph : {&legacy.forwardReferences, &legacy.reverseReferences}) {
            for (auto& [_, targets] : *graph) {
                std::sort(targets.begin(), targets.end());
                targets.erase(std::unique(targets.begin(), targets.end()), targets.end());
            }
        }
        md::RefinementPlan legacyPlan;
        assert(md::buildRefinementPlan(legacy, blockers, options, legacyPlan));
        assert(compactPlan.traversedEdges == legacyPlan.traversedEdges);
        assert(compactPlan.truncated == legacyPlan.truncated);
        assert(compactPlan.frontier == legacyPlan.frontier);
        assert(compactPlan.nodes.size() == legacyPlan.nodes.size());

        const std::vector<std::string> impactRoots{"C"};
        md::ImpactOptions impactOptions;
        impactOptions.maximumDepth = 3;
        impactOptions.maximumSymbols = 32;
        md::ImpactPlan compactImpact;
        md::ImpactPlan legacyImpact;
        assert(md::buildImpactPlan(indexed, impactRoots, impactOptions, compactImpact));
        assert(md::buildImpactPlan(legacy, impactRoots, impactOptions, legacyImpact));
        assert(compactImpact.traversedEdges == legacyImpact.traversedEdges);
        assert(compactImpact.actionableSymbols == legacyImpact.actionableSymbols);
        assert(compactImpact.consumers == legacyImpact.consumers);
        assert(compactImpact.nodes.size() == 4U);
        assert(compactImpact.nodes.size() == legacyImpact.nodes.size());

        const std::vector<std::string> whyEntries{"D"};
        md::WhyOptions whyOptions;
        whyOptions.maximumDepth = 4U;
        whyOptions.maximumEdges = 32U;
        md::WhyPlan compactWhy;
        md::WhyPlan legacyWhy;
        assert(md::buildWhyPlan(indexed, whyEntries, "C", whyOptions, compactWhy));
        assert(md::buildWhyPlan(legacy, whyEntries, "C", whyOptions, legacyWhy));
        assert(compactWhy.found && legacyWhy.found);
        assert(compactWhy.path == legacyWhy.path);
        assert((compactWhy.path == std::vector<std::string>{"D", "A", "C"}));
        assert(compactWhy.traversedEdges == legacyWhy.traversedEdges);

        whyOptions.maximumDepth = 1U;
        md::WhyPlan limitedWhy;
        assert(md::buildWhyPlan(indexed, whyEntries, "C", whyOptions, limitedWhy));
        assert(!limitedWhy.found && limitedWhy.truncated);
        for (std::size_t i = 0; i < compactImpact.nodes.size(); ++i) {
            assert(compactImpact.nodes[i].symbol == legacyImpact.nodes[i].symbol);
            assert(compactImpact.nodes[i].distance == legacyImpact.nodes[i].distance);
        }

        for (std::size_t i = 0; i < compactPlan.nodes.size(); ++i) {
            const auto& lhs = compactPlan.nodes[i];
            const auto& rhs = legacyPlan.nodes[i];
            assert(lhs.symbol == rhs.symbol && lhs.distance == rhs.distance);
            assert(lhs.blocker == rhs.blocker && lhs.upstream == rhs.upstream);
            assert(lhs.downstream == rhs.downstream && lhs.contextPeer == rhs.contextPeer);
            assert(lhs.familyRelated == rhs.familyRelated && lhs.actionable == rhs.actionable);
        }

        auto supportState = indexed;
        md::IncrementalDelta supportDelta;
        const std::vector<std::string> supportedC{"C"};
        assert(md::applySupportedSymbolsDifferential(
            supportState, supportedC, impactOptions, supportDelta));
        assert(supportDelta.changedSymbols == supportedC);
        assert(supportDelta.changedFamilies == supportedC);
        assert(supportDelta.impact.nodes.size() == 4U);
        assert(supportDelta.impact.actionableSymbols == 3U);
        assert(supportDelta.impact.consumers == std::vector<std::string>{"root"});
        assert(supportState.index.demands[supportState.symbolIndex.at("C")].runtimeSupported);
        assert(!supportState.index.demands[supportState.symbolIndex.at("C")].actionable);

        auto runtimeState = indexed;
        md::IncrementalDelta runtimeDelta;
        const std::vector<md::RuntimeEvidence> runtime{{"B", 7}};
        assert(md::applyRuntimeEvidenceDifferential(
            runtimeState, runtime, impactOptions, runtimeDelta));
        assert(runtimeDelta.changedSymbols == std::vector<std::string>{"B"});
        assert(runtimeDelta.changedFamilies == std::vector<std::string>{"B"});
        assert(runtimeDelta.impact.nodes.size() == 3U);
        assert(runtimeState.index.demands[runtimeState.symbolIndex.at("B")].runtimeHits == 7U);

        // Deferred runtime evidence can create a demand before priority materialization.
        // The dense graph-symbol join must become usable immediately.
        auto appendedRuntimeState = indexed;
        const auto bID = appendedRuntimeState.referenceIndex.findSymbol("B");
        assert(bID.has_value());
        appendedRuntimeState.symbolIndex.erase("B");
        appendedRuntimeState.familyMembers.erase("B");
        appendedRuntimeState.referenceDemandIndex[*bID] = std::numeric_limits<std::uint32_t>::max();
        md::IncrementalDelta appendedDelta;
        assert(md::applyRuntimeEvidenceDifferential(
            appendedRuntimeState, runtime, impactOptions, appendedDelta));
        const auto appendedIndex = appendedRuntimeState.symbolIndex.at("B");
        assert(appendedRuntimeState.referenceDemandIndex[*bID] == appendedIndex);
        assert(appendedRuntimeState.index.demands[appendedIndex].runtimeHits == 7U);

        md::LeverageOptions leverageOptions;
        leverageOptions.maximumCandidates = 2;
        leverageOptions.rerankCandidates = 4;
        leverageOptions.maximumDepth = 3;
        leverageOptions.impactBudget = 32;
        md::LeveragePlan leverage;
        assert(md::buildLeveragePlan(indexed, leverageOptions, leverage));
        assert(leverage.graphSymbols == 4U && leverage.graphEdges == 4U);
        assert(leverage.components == 4U);
        assert(leverage.rerankedCandidates == 4U);
        assert(leverage.candidates.size() == 2U);
        assert(leverage.candidates[0].symbol == "C");
        assert(leverage.candidates[0].affectedSymbols == 4U);
        assert(leverage.candidates[0].actionableAffected == 4U);
        assert(leverage.candidates[0].consumerImages == 1U);

        md::CriticalOptions criticalOptions;
        criticalOptions.maximumCandidates = 4U;
        criticalOptions.maximumReachableSymbols = 32U;
        const std::vector<std::string> criticalEntries{"D"};
        md::CriticalPlan critical;
        assert(md::buildCriticalPlan(indexed, criticalEntries, criticalOptions, critical));
        assert(critical.reachableSymbols == 4U);
        assert(critical.graphEdges == 4U);
        assert(critical.iterations > 0U);
        assert(!critical.candidates.empty());
        assert(critical.candidates[0].symbol == "A");
        assert(critical.candidates[0].immediateDominator == "D");
        assert(critical.candidates[0].dominatedSymbols == 3U);
        assert(critical.candidates[0].actionableDominated == 3U);
        assert(std::none_of(critical.candidates.begin(), critical.candidates.end(),
                            [](const auto& candidate) { return candidate.symbol == "D"; }));

        md::InspectionReport cyclicReport;
        cyclicReport.backend = "leverage-scc-test";
        md::Image cyclicImage;
        cyclicImage.identity = "cycle-root";
        cyclicImage.references = {
            {"X", "Y", md::ReferenceKind::Call, 1, false},
            {"Y", "X", md::ReferenceKind::Call, 1, false},
            {"Z", "X", md::ReferenceKind::Call, 1, false},
        };
        for (const auto* symbol : {"X", "Y", "Z"})
            cyclicImage.imports.push_back({symbol, {}, false, 1, 0});
        cyclicReport.images.push_back(std::move(cyclicImage));
        md::IncrementalDemandState cyclicState;
        assert(md::initializeIncrementalDemandState(cyclicReport, {}, {}, false, cyclicState));
        md::LeverageOptions cyclicOptions;
        cyclicOptions.maximumCandidates = 3;
        cyclicOptions.rerankCandidates = 3;
        cyclicOptions.maximumDepth = 3;
        cyclicOptions.impactBudget = 16;
        md::LeveragePlan cyclicLeverage;
        assert(md::buildLeveragePlan(cyclicState, cyclicOptions, cyclicLeverage));
        assert(cyclicLeverage.components == 2U);
        assert(std::any_of(cyclicLeverage.candidates.begin(), cyclicLeverage.candidates.end(),
                           [](const auto& candidate) { return candidate.componentSize == 2U; }));
    }

    {
        md::InspectionReport subject;
        subject.root = "/tmp/subject";
        md::Image consumer;
        consumer.identity = "consumer";
        consumer.imports = {{"_foo", {}, false, 8, 0},
                            {"_bar", {}, false, 4, 0},
                            {"_baz", {}, false, 2, 0}};
        subject.images.push_back(std::move(consumer));

        md::InspectionReport exactDonor;
        exactDonor.root = "/tmp/exact";
        md::Image exactImage;
        exactImage.identity = "exact";
        exactImage.path = "/tmp/exact.dylib";
        exactImage.exports = {{"_foo"}, {"_bar"}, {"_baz"}, {"_extra"}};
        exactDonor.images.push_back(std::move(exactImage));

        md::InspectionReport weakDonor;
        weakDonor.root = "/tmp/weak";
        md::Image weakImage;
        weakImage.identity = "weak";
        weakImage.path = "/tmp/weak.dylib";
        weakImage.exports = {{"_foo"}, {"_unrelated"}};
        weakDonor.images.push_back(std::move(weakImage));

        md::InspectionReport normalizedDonor;
        normalizedDonor.root = "/tmp/normalized";
        md::Image normalizedImage;
        normalizedImage.identity = "normalized";
        normalizedImage.path = "/tmp/libnormalized.so";
        normalizedImage.exports = {{"foo"}, {"bar"}, {"baz"}};
        normalizedDonor.images.push_back(std::move(normalizedImage));

        const std::vector<md::InspectionReport> corpus{exactDonor, weakDonor, normalizedDonor};
        md::DonorOptions options;
        options.maximumCandidates = 3;
        md::DonorIndex donorIndex;
        assert(md::buildDonorIndex(corpus, donorIndex));
        assert(donorIndex.images.size() == 3U);
        assert(donorIndex.postingEntries == 9U);
        md::DonorPlan indexedDonors;
        assert(md::queryDonorIndex(subject, donorIndex, "_foo", options, indexedDonors));

        md::DonorPlan donors;
        assert(md::buildDonorPlan(subject, corpus, "_foo", options, donors));
        assert(indexedDonors.symbol == donors.symbol);
        assert(indexedDonors.consumers == donors.consumers);
        assert(indexedDonors.queryAPI == donors.queryAPI);
        assert(indexedDonors.postingsVisited == donors.postingsVisited);
        assert(indexedDonors.candidates.size() == donors.candidates.size());
        for (std::size_t i = 0; i < donors.candidates.size(); ++i) {
            assert(indexedDonors.candidates[i].artifact == donors.candidates[i].artifact);
            assert(indexedDonors.candidates[i].image == donors.candidates[i].image);
            assert(indexedDonors.candidates[i].matchedSymbols == donors.candidates[i].matchedSymbols);
            assert(indexedDonors.candidates[i].exactSymbol == donors.candidates[i].exactSymbol);
            assert(indexedDonors.candidates[i].normalizedSymbol == donors.candidates[i].normalizedSymbol);
        }
        assert(donors.symbol == "_foo");
        assert(donors.consumers == std::vector<std::string>{"consumer"});
        assert(donors.corpusImages == 3U);
        assert(donors.candidates.size() == 3U);
        assert(donors.candidates[0].artifact == "/tmp/exact");
        assert(donors.candidates[0].exactSymbol);
        assert(donors.candidates[0].sharedAPI == 3U);
        assert(donors.candidates[0].matchedSymbols ==
               std::vector<std::string>({"bar", "baz", "foo"}));
        assert(donors.candidates[1].artifact == "/tmp/weak");
        assert(donors.candidates[1].exactSymbol);
        assert(donors.candidates[1].sharedAPI == 1U);
        assert(donors.candidates[2].artifact == "/tmp/normalized");
        assert(!donors.candidates[2].exactSymbol && donors.candidates[2].normalizedSymbol);
        assert(donors.candidates[2].sharedAPI == 3U);

        std::vector<md::DonorIndex> donorShards;
        for (const auto& report : corpus) {
            md::DonorIndex shard;
            const std::span<const md::InspectionReport> one(&report, 1U);
            assert(md::buildDonorIndex(one, shard));
            donorShards.push_back(std::move(shard));
        }
        md::DonorIndex mergedDonors;
        assert(md::mergeDonorIndexes(donorShards, mergedDonors));
        md::DonorPlan mergedPlan;
        assert(md::queryDonorIndex(subject, mergedDonors, "_foo", options, mergedPlan));
        assert(mergedPlan.corpusImages == donors.corpusImages);
        assert(mergedPlan.candidates.size() == donors.candidates.size());
        for (std::size_t i = 0; i < donors.candidates.size(); ++i) {
            assert(mergedPlan.candidates[i].artifact == donors.candidates[i].artifact);
            assert(mergedPlan.candidates[i].image == donors.candidates[i].image);
            assert(mergedPlan.candidates[i].sharedAPI == donors.candidates[i].sharedAPI);
            assert(mergedPlan.candidates[i].exactSymbol == donors.candidates[i].exactSymbol);
            assert(mergedPlan.candidates[i].normalizedSymbol == donors.candidates[i].normalizedSymbol);
        }
        donorShards.push_back(donorShards.front());
        md::DonorIndex deduplicatedMerge;
        assert(md::mergeDonorIndexes(donorShards, deduplicatedMerge));
        assert(deduplicatedMerge.images.size() == 3U);
        assert(deduplicatedMerge.postingEntries == mergedDonors.postingEntries);

        md::InspectionReport coverageSubject;
        md::Image coverageConsumer;
        coverageConsumer.identity = "coverage-consumer";
        coverageConsumer.imports = {{"_hot", {}, false, 128, 0},
                                    {"_alpha", {}, false, 8, 0},
                                    {"_beta", {}, false, 1, 0},
                                    {"_gamma", {}, false, 1, 0}};
        coverageSubject.images.push_back(std::move(coverageConsumer));
        md::InspectionReport coverageA; coverageA.root = "/tmp/coverage-a";
        md::Image coverageAImage; coverageAImage.identity = "coverage-a";
        coverageAImage.exports = {{"_hot"}, {"_alpha"}};
        coverageA.images.push_back(std::move(coverageAImage));
        md::InspectionReport coverageB; coverageB.root = "/tmp/coverage-b";
        md::Image coverageBImage; coverageBImage.identity = "coverage-b";
        coverageBImage.exports = {{"_beta"}, {"_gamma"}};
        coverageB.images.push_back(std::move(coverageBImage));
        md::InspectionReport coverageC; coverageC.root = "/tmp/coverage-c";
        md::Image coverageCImage; coverageCImage.identity = "coverage-c";
        coverageCImage.exports = {{"_hot"}};
        coverageC.images.push_back(std::move(coverageCImage));
        const std::vector<md::InspectionReport> coverageCorpus{coverageA, coverageB, coverageC};
        md::DonorIndex coverageIndex;
        assert(md::buildDonorIndex(coverageCorpus, coverageIndex));
        md::DonorCoverageOptions coverageOptions; coverageOptions.maximumDonors = 2U;
        md::DonorCoveragePlan coveragePlan;
        assert(md::buildDonorCoveragePlan(coverageSubject, coverageIndex, coverageOptions, coveragePlan));
        assert(coveragePlan.demandSymbols == 4U);
        assert(coveragePlan.coveredSymbols == 4U);
        assert(coveragePlan.uncoveredSymbols.empty());
        assert(coveragePlan.selections.size() == 2U);
        assert(coveragePlan.selections[0].artifact == "/tmp/coverage-a");
        assert(coveragePlan.selections[0].newlyCovered == 2U);
        assert(coveragePlan.selections[1].artifact == "/tmp/coverage-b");
        assert(coveragePlan.selections[1].newlyCovered == 2U);
        assert(coveragePlan.selections[1].cumulativeCoverage > 0.999);

        md::DonorCoverageOptions targetCoverageOptions;
        targetCoverageOptions.maximumDonors = 2U;
        targetCoverageOptions.targetCoverage = 0.70;
        md::DonorCoveragePlan targetCoveragePlan;
        assert(md::buildDonorCoveragePlan(coverageSubject, coverageIndex,
                                          targetCoverageOptions, targetCoveragePlan));
        assert(targetCoveragePlan.selections.size() == 1U);
        assert(targetCoveragePlan.coveredSymbols == 2U);
        assert(targetCoveragePlan.selections[0].artifact == "/tmp/coverage-a");
        assert(targetCoveragePlan.selections[0].cumulativeCoverage >= 0.70);

        // Cost-aware coverage should prefer a compact donor even when a much
        // larger API surface has higher absolute marginal coverage.
        md::InspectionReport costSubject;
        md::Image costConsumer; costConsumer.identity = "cost-consumer";
        costConsumer.imports = {{"_costA", {}, false, 1, 0}, {"_costB", {}, false, 1, 0}};
        costSubject.images.push_back(std::move(costConsumer));
        md::InspectionReport costLarge; costLarge.root = "/tmp/cost-large";
        md::Image costLargeImage; costLargeImage.identity = "cost-large";
        costLargeImage.exports = {{"_costA"}, {"_costB"}};
        for (int i = 0; i < 98; ++i) costLargeImage.exports.push_back({"_filler" + std::to_string(i)});
        costLarge.images.push_back(std::move(costLargeImage));
        md::InspectionReport costSmall; costSmall.root = "/tmp/cost-small";
        md::Image costSmallImage; costSmallImage.identity = "cost-small";
        costSmallImage.exports = {{"_costA"}};
        costSmall.images.push_back(std::move(costSmallImage));
        const std::vector<md::InspectionReport> costCorpus{costLarge, costSmall};
        md::DonorIndex costIndex; assert(md::buildDonorIndex(costCorpus, costIndex));
        md::DonorCoverageOptions uniformCost; uniformCost.maximumDonors = 1U;
        md::DonorCoveragePlan uniformCostPlan;
        assert(md::buildDonorCoveragePlan(costSubject, costIndex, uniformCost, uniformCostPlan));
        assert(uniformCostPlan.selections.size() == 1U);
        assert(uniformCostPlan.selections[0].artifact == "/tmp/cost-large");
        md::DonorCoverageOptions apiCost = uniformCost;
        apiCost.costModel = md::DonorCoverageCostModel::ApiSurface;
        md::DonorCoveragePlan apiCostPlan;
        assert(md::buildDonorCoveragePlan(costSubject, costIndex, apiCost, apiCostPlan));
        assert(apiCostPlan.selections.size() == 1U);
        assert(apiCostPlan.selections[0].artifact == "/tmp/cost-small");
        assert(apiCostPlan.selections[0].estimatedCost == 1.0);
        assert(apiCostPlan.coveredSymbols == 1U);
        md::DonorCoverageOptions budgetCost = apiCost;
        budgetCost.maximumDonors = 2U;
        budgetCost.maximumCost = 1.0;
        md::DonorCoveragePlan budgetCostPlan;
        assert(md::buildDonorCoveragePlan(costSubject, costIndex, budgetCost, budgetCostPlan));
        assert(budgetCostPlan.selections.size() == 1U);
        assert(budgetCostPlan.selections[0].artifact == "/tmp/cost-small");
        assert(budgetCostPlan.totalCost == 1.0);
        assert(budgetCostPlan.selections[0].cumulativeCost == 1.0);
        assert(budgetCostPlan.coveredSymbols == 1U);
        assert(budgetCostPlan.costBudgetExhausted);
        md::DonorIndex sizeCostIndex = costIndex;
        for (auto& image : sizeCostIndex.images) {
            if (image.artifact == "/tmp/cost-large") image.artifactBytes = 100ULL * 1024ULL * 1024ULL;
            if (image.artifact == "/tmp/cost-small") image.artifactBytes = 1ULL * 1024ULL * 1024ULL;
        }
        md::DonorCoverageOptions sizeCost = uniformCost;
        sizeCost.costModel = md::DonorCoverageCostModel::BinarySize;
        md::DonorCoveragePlan sizeCostPlan;
        assert(md::buildDonorCoveragePlan(costSubject, sizeCostIndex, sizeCost, sizeCostPlan));
        assert(sizeCostPlan.selections.size() == 1U);
        assert(sizeCostPlan.selections[0].artifact == "/tmp/cost-small");
        assert(sizeCostPlan.selections[0].estimatedCost == 1.0);

        md::InspectionReport contractSubject;
        md::Image contractConsumer;
        contractConsumer.identity = "contract-consumer";
        contractConsumer.imports = {
            {"Lfoo/Bar;->first()V", {}, false, 8, 0},
            {"Lfoo/Bar;->second()V", {}, false, 4, 0},
            {"_OBJC_CLASS_$_Widget", {}, false, 2, 0},
            {"$s20_CompilerSwiftSyntax10ThingValueVN", "@rpath/lib_CompilerSwiftSyntax.dylib", false, 1, 0},
        };
        contractSubject.images.push_back(std::move(contractConsumer));
        md::InspectionReport contractA; contractA.root = "/tmp/contract-a";
        md::Image contractAImage; contractAImage.identity = "contract-a";
        contractAImage.exports = {{"Lfoo/Bar;->replacement()V"}, {"_OBJC_METACLASS_$_Widget"}};
        contractA.images.push_back(std::move(contractAImage));
        md::InspectionReport contractB; contractB.root = "/tmp/contract-b";
        md::Image contractBImage; contractBImage.identity = "@rpath/lib_CompilerSwiftSyntax.dylib";
        contractBImage.exports = {{"$s20_CompilerSwiftSyntax11OtherValueVN"}};
        contractB.images.push_back(std::move(contractBImage));
        const std::vector<md::InspectionReport> contractCorpus{contractA, contractB};
        md::DonorIndex contractIndex;
        assert(md::buildDonorIndex(contractCorpus, contractIndex));
        md::DonorCoverageOptions contractOptions; contractOptions.maximumDonors = 2U;
        md::DonorContractCoveragePlan contractPlan;
        assert(md::buildDonorContractCoveragePlan(contractSubject, contractIndex,
                                                   contractOptions, contractPlan));
        assert(contractPlan.demandContracts == 3U);
        assert(contractPlan.coveredContracts == 3U);
        assert(contractPlan.uncoveredContracts.empty());
        assert(contractPlan.selections.size() == 2U);
        assert(contractPlan.selections[0].artifact == "/tmp/contract-a");
        assert(contractPlan.selections[0].newlyCovered == 2U);
        assert(contractPlan.selections[1].artifact == "/tmp/contract-b");
        assert(contractPlan.selections[1].newlyCovered == 1U);

        md::InspectionReport gapSubject;
        md::Image gapConsumer; gapConsumer.identity = "gap-consumer";
        gapConsumer.imports = {
            {"_foo", "@rpath/libFoo.dylib", false, 16, 0},
            {"_bar", "@rpath/libFoo.dylib", false, 8, 0},
            {"Landroid/view/View;->draw()V", {}, false, 4, 0},
            {"_mystery", {}, false, 2, 0},
            {"_weakThing", "<weak-lookup>", true, 1, 0},
        };
        gapSubject.images.push_back(std::move(gapConsumer));
        md::InspectionReport gapDonorA; gapDonorA.root = "/tmp/gap-foo";
        md::Image gapDonorAImage; gapDonorAImage.identity = "@rpath/libFoo.dylib";
        gapDonorAImage.exports = {{"_foo"}, {"_bar"}};
        gapDonorA.images.push_back(std::move(gapDonorAImage));
        md::InspectionReport gapDonorB; gapDonorB.root = "/tmp/gap-android";
        md::Image gapDonorBImage; gapDonorBImage.identity = "classes.dex";
        gapDonorBImage.exports = {{"Landroid/view/View;->layout()V"}};
        gapDonorB.images.push_back(std::move(gapDonorBImage));
        const std::vector<md::InspectionReport> gapCorpus{gapDonorA, gapDonorB};
        md::DonorIndex gapIndex; assert(md::buildDonorIndex(gapCorpus, gapIndex));
        md::GapClusterOptions gapOptions; gapOptions.maximumClusters = 8U;
        md::GapClusterPlan gapPlan;
        assert(md::buildGapClusterPlan(gapSubject, gapIndex, gapOptions, gapPlan));
        assert(gapPlan.totalSymbols == 5U);
        assert(gapPlan.totalClusters == 4U);
        assert(gapPlan.unresolvedClusters == 3U);
        assert(gapPlan.donorBackedClusters == 2U);
        assert(!gapPlan.clusters.empty());
        assert(gapPlan.clusters[0].contract == "provider:libFoo.dylib");
        assert(gapPlan.clusters[0].symbolCount == 2U);
        assert(gapPlan.clusters[0].donorImages == 1U);
        assert(gapPlan.clusters[0].providerKnown);
        assert(!gapPlan.clusters[0].unresolved);
    }

    return 0;
}
