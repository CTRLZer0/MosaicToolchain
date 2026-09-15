#include <mosaic/dependency/Analysis.h>

#include <algorithm>
#include <cmath>
#include <limits>
#include <queue>
#include <unordered_map>
#include <unordered_set>

namespace mosaic::dependency {
namespace {
constexpr std::size_t kUnreachable = std::numeric_limits<std::size_t>::max();

std::string_view ownerOf(std::string_view symbol) {
    const auto arrow = symbol.find("->");
    return arrow == std::string_view::npos ? symbol : symbol.substr(0, arrow);
}

std::string familyOf(std::string_view symbol) {
    if (const auto arrow = symbol.find("->"); arrow != std::string_view::npos)
        return std::string(symbol.substr(0, arrow));
    constexpr std::string_view objcClass = "_OBJC_CLASS_$_";
    constexpr std::string_view objcMeta = "_OBJC_METACLASS_$_";
    constexpr std::string_view objcIvar = "_OBJC_IVAR_$_";
    if (symbol.starts_with(objcClass)) return "objc:" + std::string(symbol.substr(objcClass.size()));
    if (symbol.starts_with(objcMeta)) return "objc:" + std::string(symbol.substr(objcMeta.size()));
    if (symbol.starts_with(objcIvar)) {
        auto rest = symbol.substr(objcIvar.size());
        const auto dot = rest.find('.');
        if (dot != std::string_view::npos) rest = rest.substr(0, dot);
        return "objc:" + std::string(rest);
    }
    return std::string(symbol);
}

double priorityFor(const DemandSummary& demand) {
    double score = demand.unresolved ? 500.0 : 0.0;
    score += demand.weakOnly ? 10.0 : 100.0;
    if (demand.minimumDepth != kUnreachable)
        score += 1000.0 / static_cast<double>(demand.minimumDepth + 1U);
    score += 30.0 * std::log2(static_cast<double>(demand.staticReferences) + 1.0);
    if (demand.directlyReachableFromEntry)
        score += 20000.0 / static_cast<double>(demand.directEntryDepth + 1U);
    else if (demand.reachableFromEntry)
        score += 8000.0 / static_cast<double>(demand.entryDepth + 1U);
    if (demand.familyRuntimeHits != 0)
        score += 1500.0 * std::log2(static_cast<double>(demand.familyRuntimeHits) + 1.0);
    if (demand.runtimeHits != 0)
        score += 100000.0 + 2500.0 * std::log2(static_cast<double>(demand.runtimeHits) + 1.0);
    if (demand.ambiguousProvider) score += 250.0;
    if (!demand.actionable) score -= 200000.0;
    return score;
}
}  // namespace

core::Status buildCombinedSummaryIndex(const InspectionReport& report,
                                       std::span<const RuntimeEvidence> runtimeEvidence,
                                       std::span<const std::string> entryPoints,
                                       std::span<const std::string> supportedSymbols,
                                       bool rapidTypeAnalysis,
                                       CombinedSummaryIndex& out) {
    out = {};
    if (report.images.empty()) return core::Status::ok();

    std::unordered_set<std::string> supported;
    supported.reserve(supportedSymbols.size());
    for (const auto& symbol : supportedSymbols) if (!symbol.empty()) supported.insert(symbol);

    std::unordered_map<std::string, std::size_t> imageByIdentity;
    imageByIdentity.reserve(report.images.size());
    for (std::size_t i = 0; i < report.images.size(); ++i)
        imageByIdentity.try_emplace(report.images[i].identity, i);

    std::vector<std::size_t> depth(report.images.size(), kUnreachable);
    std::queue<std::size_t> pending;
    depth[0] = 0;
    pending.push(0);
    while (!pending.empty()) {
        const auto index = pending.front(); pending.pop();
        for (const auto& dependency : report.images[index].dependencies) {
            const auto found = imageByIdentity.find(dependency.name);
            if (found == imageByIdentity.end()) continue;
            const auto next = found->second;
            if (depth[next] <= depth[index] + 1U) continue;
            depth[next] = depth[index] + 1U;
            pending.push(next);
        }
    }
    out.images.reserve(report.images.size());
    for (std::size_t i = 0; i < report.images.size(); ++i)
        out.images.push_back({report.images[i].identity, depth[i], depth[i] != kUnreachable});

    std::unordered_map<std::string, std::unordered_set<std::string>> exactProviders;
    for (const auto& image : report.images)
        for (const auto& symbol : image.exports)
            exactProviders[symbol.name].insert(image.identity);

    std::unordered_map<std::string, std::vector<std::string>> typeParents;
    for (const auto& image : report.images)
        for (const auto& relation : image.typeRelations)
            if (!relation.type.empty() && !relation.supertype.empty())
                typeParents[relation.type].push_back(relation.supertype);

    std::unordered_map<std::string, std::vector<std::string>> methodsByTail;
    for (const auto& image : report.images) {
        for (const auto& symbol : image.exports) {
            const auto arrow = symbol.name.find("->");
            if (arrow == std::string::npos || symbol.name.find('(', arrow + 2U) == std::string::npos) continue;
            methodsByTail[symbol.name.substr(arrow + 2U)].push_back(symbol.name);
        }
    }
    std::unordered_map<std::string, bool> subtypeCache;
    auto isSubtype = [&](std::string_view candidate, std::string_view base) {
        const std::string cacheKey = std::string(candidate) + '\x1f' + std::string(base);
        if (const auto cached = subtypeCache.find(cacheKey); cached != subtypeCache.end())
            return cached->second;
        bool result = candidate == base;
        std::vector<std::string> pendingTypes;
        if (!result) pendingTypes.emplace_back(candidate);
        std::unordered_set<std::string> visited;
        while (!pendingTypes.empty() && !result) {
            auto current = std::move(pendingTypes.back()); pendingTypes.pop_back();
            if (!visited.insert(current).second) continue;
            const auto found = typeParents.find(current);
            if (found == typeParents.end()) continue;
            for (const auto& parent : found->second) {
                if (parent == base) { result = true; break; }
                pendingTypes.push_back(parent);
            }
        }
        subtypeCache.emplace(cacheKey, result);
        return result;
    };

    std::unordered_set<std::string> instantiatedTypes;
    for (const auto& image : report.images)
        for (const auto& type : image.instantiatedTypes)
            if (!type.empty()) instantiatedTypes.insert(type);
    for (const auto& entry : entryPoints) {
        const auto owner = ownerOf(entry);
        if (!owner.empty() && owner.front() == 'L' && owner.back() == ';')
            instantiatedTypes.emplace(owner);
    }

    std::unordered_map<std::string, std::unordered_set<std::string>> directAdjacency;
    std::unordered_map<std::string, std::unordered_set<std::string>> chaAdjacency;
    for (const auto& image : report.images) {
        for (const auto& edge : image.references) {
            if (edge.kind != ReferenceKind::Call || edge.from.empty() || edge.to.empty()) continue;
            directAdjacency[edge.from].insert(edge.to);
            auto& targets = chaAdjacency[edge.from];
            targets.insert(edge.to);
            if (!edge.dynamicDispatch) continue;
            const auto arrow = edge.to.find("->");
            if (arrow == std::string::npos) continue;
            const std::string_view base(edge.to.data(), arrow);
            const auto candidates = methodsByTail.find(edge.to.substr(arrow + 2U));
            if (candidates == methodsByTail.end()) continue;
            for (const auto& candidate : candidates->second) {
                const auto candidateArrow = candidate.find("->");
                if (candidateArrow == std::string::npos) continue;
                const std::string_view candidateOwner(candidate.data(), candidateArrow);
                if (rapidTypeAnalysis && candidateOwner != base &&
                    !instantiatedTypes.contains(std::string(candidateOwner))) continue;
                if (isSubtype(candidateOwner, base)) targets.insert(candidate);
            }
        }
    }
    auto reachableDepths = [&](const auto& adjacency) {
        std::unordered_map<std::string, std::size_t> depths;
        std::queue<std::string> queue;
        for (const auto& entry : entryPoints) {
            if (entry.empty() || depths.contains(entry)) continue;
            depths.emplace(entry, 0); queue.push(entry);
        }
        while (!queue.empty()) {
            auto current = std::move(queue.front()); queue.pop();
            const auto currentDepth = depths[current];
            const auto found = adjacency.find(current);
            if (found == adjacency.end()) continue;
            for (const auto& target : found->second) {
                if (depths.contains(target)) continue;
                depths.emplace(target, currentDepth + 1U);
                queue.push(target);
            }
        }
        return depths;
    };
    const auto directDepth = reachableDepths(directAdjacency);
    const auto entryDepth = reachableDepths(chaAdjacency);

    std::unordered_map<std::string, DemandSummary> demandBySymbol;
    for (std::size_t i = 0; i < report.images.size(); ++i) {
        const auto& image = report.images[i];
        for (const auto& imported : image.imports) {
            auto& demand = demandBySymbol[imported.name];
            demand.symbol = imported.name;
            demand.staticReferences += std::max<std::uint32_t>(1U, imported.referenceCount);
            demand.runtimeHits += imported.runtimeHits;
            demand.minimumDepth = std::min(demand.minimumDepth, depth[i]);
            demand.weakOnly = demand.weakOnly && imported.weak;
            if (std::find(demand.consumers.begin(), demand.consumers.end(), image.identity) == demand.consumers.end())
                demand.consumers.push_back(image.identity);
            if (!imported.provider.empty() &&
                std::find(demand.providers.begin(), demand.providers.end(), imported.provider) == demand.providers.end())
                demand.providers.push_back(imported.provider);
        }
    }

    for (const auto& evidence : runtimeEvidence) {
        if (evidence.symbol.empty() || evidence.hits == 0) continue;
        auto& demand = demandBySymbol[evidence.symbol];
        demand.symbol = evidence.symbol;
        demand.runtimeHits += evidence.hits;
    }

    for (auto& [symbol, demand] : demandBySymbol) {
        if (demand.providers.empty()) {
            auto found = exactProviders.find(symbol);
            if (found == exactProviders.end()) found = exactProviders.find(std::string(ownerOf(symbol)));
            if (found != exactProviders.end())
                demand.providers.assign(found->second.begin(), found->second.end());
        }
        std::sort(demand.consumers.begin(), demand.consumers.end());
        std::sort(demand.providers.begin(), demand.providers.end());
        demand.unresolved = demand.providers.empty();
        demand.ambiguousProvider = demand.providers.size() > 1;
        demand.runtimeSupported = supported.contains(symbol);
        demand.actionable = demand.unresolved && !demand.runtimeSupported;
        demand.family = familyOf(symbol);
        if (const auto reached = directDepth.find(symbol); reached != directDepth.end()) {
            demand.directlyReachableFromEntry = true;
            demand.directEntryDepth = reached->second;
        }
        if (const auto reached = entryDepth.find(symbol); reached != entryDepth.end()) {
            demand.reachableFromEntry = true;
            demand.entryDepth = reached->second;
        }
        out.demands.push_back(std::move(demand));
    }
    std::unordered_map<std::string, std::uint64_t> familyHits;
    for (const auto& evidence : runtimeEvidence)
        if (!evidence.symbol.empty()) familyHits[familyOf(evidence.symbol)] += evidence.hits;
    for (auto& demand : out.demands) {
        if (const auto found = familyHits.find(demand.family); found != familyHits.end())
            demand.familyRuntimeHits = found->second;
        demand.priority = priorityFor(demand);
    }
    std::sort(out.demands.begin(), out.demands.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.priority != rhs.priority) return lhs.priority > rhs.priority;
        return lhs.symbol < rhs.symbol;
    });
    return core::Status::ok();
}


namespace {
std::uint64_t saturatingAdd(std::uint64_t lhs, std::uint64_t rhs) {
    return lhs > std::numeric_limits<std::uint64_t>::max() - rhs
        ? std::numeric_limits<std::uint64_t>::max() : lhs + rhs;
}

void rebuildIncrementalLookup(IncrementalDemandState& state) {
    state.symbolIndex.clear();
    state.familyMembers.clear();
    state.symbolIndex.reserve(state.index.demands.size());
    for (std::size_t index = 0; index < state.index.demands.size(); ++index) {
        const auto& demand = state.index.demands[index];
        state.symbolIndex.emplace(demand.symbol, index);
        state.familyMembers[demand.family].push_back(index);
    }
}
}  // namespace

core::Status initializeIncrementalDemandState(const InspectionReport& report,
                                              std::span<const std::string> entryPoints,
                                              std::span<const std::string> supportedSymbols,
                                              bool rapidTypeAnalysis,
                                              IncrementalDemandState& out) {
    out = {};
    const std::span<const RuntimeEvidence> noEvidence;
    auto status = buildCombinedSummaryIndex(report, noEvidence, entryPoints, supportedSymbols,
                                            rapidTypeAnalysis, out.index);
    if (!status) return status;
    rebuildIncrementalLookup(out);
    return core::Status::ok();
}

std::vector<std::string> applyRuntimeEvidence(IncrementalDemandState& state,
                                              std::span<const RuntimeEvidence> evidence) {
    std::unordered_map<std::string, std::uint64_t> familyDelta;
    std::unordered_set<std::string> touched;
    bool inserted = false;
    for (const auto& observation : evidence) {
        if (observation.symbol.empty() || observation.hits == 0U) continue;
        auto found = state.symbolIndex.find(observation.symbol);
        if (found == state.symbolIndex.end()) {
            DemandSummary demand;
            demand.symbol = observation.symbol;
            demand.family = familyOf(observation.symbol);
            demand.weakOnly = false; // Runtime execution is stronger than a weak-only static import.
            demand.runtimeHits = observation.hits;
            state.index.demands.push_back(std::move(demand));
            inserted = true;
        } else {
            auto& demand = state.index.demands[found->second];
            demand.runtimeHits = saturatingAdd(demand.runtimeHits, observation.hits);
        }
        familyDelta[familyOf(observation.symbol)] =
            saturatingAdd(familyDelta[familyOf(observation.symbol)], observation.hits);
        touched.insert(observation.symbol);
    }
    if (inserted) rebuildIncrementalLookup(state);

    for (const auto& [family, delta] : familyDelta) {
        const auto members = state.familyMembers.find(family);
        if (members == state.familyMembers.end()) continue;
        for (const auto index : members->second) {
            auto& demand = state.index.demands[index];
            demand.familyRuntimeHits = saturatingAdd(demand.familyRuntimeHits, delta);
            demand.priority = priorityFor(demand);
            touched.insert(demand.symbol);
        }
    }
    for (const auto& symbol : touched) {
        const auto found = state.symbolIndex.find(symbol);
        if (found != state.symbolIndex.end())
            state.index.demands[found->second].priority = priorityFor(state.index.demands[found->second]);
    }
    std::sort(state.index.demands.begin(), state.index.demands.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.priority != rhs.priority) return lhs.priority > rhs.priority;
        return lhs.symbol < rhs.symbol;
    });
    rebuildIncrementalLookup(state);
    std::vector<std::string> changed(touched.begin(), touched.end());
    std::sort(changed.begin(), changed.end());
    return changed;
}

core::Status buildRefinementPlan(const InspectionReport& report,
                                 const CombinedSummaryIndex& summary,
                                 std::span<const std::string> blockers,
                                 RefinementOptions options,
                                 RefinementPlan& out) {
    out = {};
    if (options.maximumSymbols == 0U) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency refinement symbol budget must be non-zero");
    }

    std::unordered_map<std::string, const DemandSummary*> demandBySymbol;
    demandBySymbol.reserve(summary.demands.size());
    for (const auto& demand : summary.demands) demandBySymbol.emplace(demand.symbol, &demand);

    std::unordered_map<std::string, std::vector<std::string>> forward;
    std::unordered_map<std::string, std::vector<std::string>> reverse;
    for (const auto& image : report.images) {
        for (const auto& edge : image.references) {
            if (edge.from.empty() || edge.to.empty() || edge.kind == ReferenceKind::Unknown) continue;
            forward[edge.from].push_back(edge.to);
            reverse[edge.to].push_back(edge.from);
            ++out.traversedEdges;
        }
    }

    std::unordered_map<std::string, std::size_t> nodeIndex;
    auto addNode = [&](std::string_view symbol, std::size_t distance, bool blocker,
                       bool upstream, bool downstream, bool familyRelated) -> bool {
        if (symbol.empty()) return false;
        const std::string key(symbol);
        if (const auto found = nodeIndex.find(key); found != nodeIndex.end()) {
            auto& node = out.nodes[found->second];
            node.distance = std::min(node.distance, distance);
            node.blocker = node.blocker || blocker;
            node.upstream = node.upstream || upstream;
            node.downstream = node.downstream || downstream;
            node.familyRelated = node.familyRelated || familyRelated;
            return true;
        }
        if (out.nodes.size() >= options.maximumSymbols) {
            out.truncated = true;
            return false;
        }
        RefinementNode node;
        node.symbol = key;
        node.distance = distance;
        node.blocker = blocker;
        node.upstream = upstream;
        node.downstream = downstream;
        node.familyRelated = familyRelated;
        if (const auto demand = demandBySymbol.find(key); demand != demandBySymbol.end()) {
            node.actionable = demand->second->actionable;
            node.priority = demand->second->priority;
        }
        nodeIndex.emplace(node.symbol, out.nodes.size());
        out.nodes.push_back(std::move(node));
        return true;
    };

    std::vector<std::string> roots;
    for (const auto& blocker : blockers) {
        if (blocker.empty()) continue;
        if (addNode(blocker, 0U, true, false, false, false)) roots.push_back(blocker);
    }

    auto traverse = [&](const auto& graph, bool upstream) {
        std::queue<std::pair<std::string, std::size_t>> pending;
        std::unordered_map<std::string, std::size_t> best;
        for (const auto& root : roots) { pending.emplace(root, 0U); best.emplace(root, 0U); }
        while (!pending.empty()) {
            auto [current, depth] = std::move(pending.front()); pending.pop();
            if (depth >= options.maximumDepth) continue;
            const auto edges = graph.find(current);
            if (edges == graph.end()) continue;
            for (const auto& target : edges->second) {
                const std::size_t nextDepth = depth + 1U;
                const auto previous = best.find(target);
                if (previous != best.end() && previous->second <= nextDepth) continue;
                best[target] = nextDepth;
                if (!addNode(target, nextDepth, false, upstream, !upstream, false)) continue;
                pending.emplace(target, nextDepth);
            }
        }
    };
    if (options.includeCallers) traverse(reverse, true);
    if (options.includeCallees) traverse(forward, false);

    if (options.includeFamily) {
        std::unordered_set<std::string> blockerFamilies;
        for (const auto& root : roots) {
            if (const auto found = demandBySymbol.find(root); found != demandBySymbol.end())
                blockerFamilies.insert(found->second->family);
            else
                blockerFamilies.insert(familyOf(root));
        }
        for (const auto& demand : summary.demands) {
            if (!blockerFamilies.contains(demand.family)) continue;
            addNode(demand.symbol, 1U, false, false, false, true);
        }
    }

    std::sort(out.nodes.begin(), out.nodes.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.blocker != rhs.blocker) return lhs.blocker > rhs.blocker;
        if (lhs.distance != rhs.distance) return lhs.distance < rhs.distance;
        if (lhs.priority != rhs.priority) return lhs.priority > rhs.priority;
        return lhs.symbol < rhs.symbol;
    });
    for (const auto& node : out.nodes)
        if (!node.blocker && node.actionable) out.frontier.push_back(node.symbol);
    std::stable_sort(out.frontier.begin(), out.frontier.end(), [&](const auto& lhs, const auto& rhs) {
        const auto left = demandBySymbol.find(lhs), right = demandBySymbol.find(rhs);
        const double lp = left == demandBySymbol.end() ? 0.0 : left->second->priority;
        const double rp = right == demandBySymbol.end() ? 0.0 : right->second->priority;
        return lp == rp ? lhs < rhs : lp > rp;
    });
    return core::Status::ok();
}

core::Status buildCombinedSummaryIndex(const InspectionReport& report,
                                       std::span<const RuntimeEvidence> runtimeEvidence,
                                       std::span<const std::string> entryPoints,
                                       std::span<const std::string> supportedSymbols,
                                       CombinedSummaryIndex& out) {
    return buildCombinedSummaryIndex(report, runtimeEvidence, entryPoints,
                                     supportedSymbols, false, out);
}

core::Status buildCombinedSummaryIndex(const InspectionReport& report,
                                       std::span<const RuntimeEvidence> runtimeEvidence,
                                       std::span<const std::string> entryPoints,
                                       CombinedSummaryIndex& out) {
    return buildCombinedSummaryIndex(report, runtimeEvidence, entryPoints,
                                     std::span<const std::string>{}, out);
}

core::Status buildCombinedSummaryIndex(const InspectionReport& report,
                                       std::span<const RuntimeEvidence> runtimeEvidence,
                                       CombinedSummaryIndex& out) {
    return buildCombinedSummaryIndex(report, runtimeEvidence,
                                     std::span<const std::string>{},
                                     std::span<const std::string>{}, out);
}

}  // namespace mosaic::dependency
