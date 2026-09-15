#include <mosaic/dependency/Analysis.h>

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
    return 0;
}
