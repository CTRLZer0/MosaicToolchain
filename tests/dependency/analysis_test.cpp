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
        root.dependencies = {{"child", false}};
        root.imports = {{"api.z", "child", false, 2, 0}, {"api.a", {}, true, 1, 0}};
        root.exports = {{"root.export"}};
        root.references = {{"entry", "api.z", md::ReferenceKind::Call, 2, false}};
        root.typeRelations = {{"LRoot;", "LBase;", false}};
        root.instantiatedTypes = {"LRoot;"};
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
        std::reverse(metadataOnly.images[0].imports.begin(), metadataOnly.images[0].imports.end());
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

    return 0;
}
