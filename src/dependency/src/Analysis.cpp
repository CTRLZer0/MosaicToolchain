#include <mosaic/dependency/Analysis.h>

#include <algorithm>
#include <cmath>
#include <limits>
#include <numeric>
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

std::string normalizedAPIToken(std::string_view symbol) {
    if (const auto arrow = symbol.find("->"); arrow != std::string_view::npos)
        return std::string(symbol.substr(arrow + 2U));
    constexpr std::string_view objcClass = "_OBJC_CLASS_$_";
    constexpr std::string_view objcMeta = "_OBJC_METACLASS_$_";
    constexpr std::string_view objcIvar = "_OBJC_IVAR_$_";
    if (symbol.starts_with(objcClass)) return "objc-class:" + std::string(symbol.substr(objcClass.size()));
    if (symbol.starts_with(objcMeta)) return "objc-class:" + std::string(symbol.substr(objcMeta.size()));
    if (symbol.starts_with(objcIvar)) return "objc-ivar:" + std::string(symbol.substr(objcIvar.size()));
    if (symbol.size() > 1U && symbol.front() == '_') symbol.remove_prefix(1U);
    return std::string(symbol);
}

std::optional<std::string> contractToken(std::string_view symbol) {
    if (const auto arrow = symbol.find("->"); arrow != std::string_view::npos && arrow != 0U)
        return "owner:" + std::string(symbol.substr(0, arrow));
    const auto family = familyOf(symbol);
    if (family.starts_with("objc:")) return family;
    return std::nullopt;
}

std::optional<std::string> providerContractToken(std::string_view provider) {
    if (provider.empty() || provider.front() == '<') return std::nullopt;
    const auto slash = provider.find_last_of("/\\");
    if (slash != std::string_view::npos) provider.remove_prefix(slash + 1U);
    if (provider.starts_with("@rpath/")) provider.remove_prefix(7U);
    if (provider.empty()) return std::nullopt;
    return "provider:" + std::string(provider);
}

double donorCoverageCost(const DonorIndexedImage& image, DonorCoverageCostModel model) {
    if (model == DonorCoverageCostModel::ApiSurface)
        return static_cast<double>(std::max<std::size_t>(1U, image.api.size()));
    if (model == DonorCoverageCostModel::BinarySize) {
        constexpr double kMiB = 1024.0 * 1024.0;
        if (image.artifactBytes != 0U)
            return std::max(0.001, static_cast<double>(image.artifactBytes) / kMiB);
        // Virtual/archive members do not always have an independently stat-able
        // path. Keep the fallback neutral rather than fabricating a byte size.
        return 1.0;
    }
    return 1.0;
}

double donorCoverageScoreCost(const DonorIndexedImage& image, DonorCoverageCostModel model) {
    const double raw = donorCoverageCost(image, model);
    return model == DonorCoverageCostModel::ApiSurface ? std::sqrt(raw) : raw;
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

    std::unordered_map<std::string_view, std::uint32_t> reachabilitySymbolIds;
    std::vector<std::size_t> directDepthById;
    std::vector<std::size_t> entryDepthById;
    if (!entryPoints.empty()) {
        std::unordered_map<std::string_view, std::vector<std::string_view>> typeParents;
        for (const auto& image : report.images)
            for (const auto& relation : image.typeRelations)
                if (!relation.type.empty() && !relation.supertype.empty())
                    typeParents[relation.type].push_back(relation.supertype);

        std::unordered_map<std::string_view, std::vector<std::string_view>> methodsByTail;
        for (const auto& image : report.images) {
            for (const auto& symbol : image.exports) {
                const std::string_view name(symbol.name);
                const auto arrow = name.find("->");
                if (arrow == std::string_view::npos || name.find('(', arrow + 2U) == std::string_view::npos) continue;
                methodsByTail[name.substr(arrow + 2U)].push_back(name);
            }
        }

        struct TypePair {
            std::string_view candidate;
            std::string_view base;
            bool operator==(const TypePair&) const = default;
        };
        struct TypePairHash {
            std::size_t operator()(const TypePair& pair) const noexcept {
                const auto a = std::hash<std::string_view>{}(pair.candidate);
                const auto b = std::hash<std::string_view>{}(pair.base);
                return a ^ (b + 0x9e3779b97f4a7c15ULL + (a << 6U) + (a >> 2U));
            }
        };
        std::unordered_map<TypePair, bool, TypePairHash> subtypeCache;
        auto isSubtype = [&](std::string_view candidate, std::string_view base) {
            const TypePair cacheKey{candidate, base};
            if (const auto cached = subtypeCache.find(cacheKey); cached != subtypeCache.end())
                return cached->second;
            bool result = candidate == base;
            std::vector<std::string_view> pendingTypes;
            if (!result) pendingTypes.push_back(candidate);
            std::unordered_set<std::string_view> visited;
            while (!pendingTypes.empty() && !result) {
                const auto current = pendingTypes.back(); pendingTypes.pop_back();
                if (!visited.insert(current).second) continue;
                const auto found = typeParents.find(current);
                if (found == typeParents.end()) continue;
                for (const auto parent : found->second) {
                    if (parent == base) { result = true; break; }
                    pendingTypes.push_back(parent);
                }
            }
            subtypeCache.emplace(cacheKey, result);
            return result;
        };

        std::unordered_set<std::string_view> instantiatedTypes;
        for (const auto& image : report.images)
            for (const auto& type : image.instantiatedTypes)
                if (!type.empty()) instantiatedTypes.insert(type);
        for (const auto& entry : entryPoints) {
            const auto owner = ownerOf(entry);
            if (!owner.empty() && owner.front() == 'L' && owner.back() == ';')
                instantiatedTypes.insert(owner);
        }

        std::vector<std::string_view> reachabilitySymbols;
        reachabilitySymbolIds.reserve(4096U);
        auto intern = [&](std::string_view symbol) -> std::uint32_t {
            const auto found = reachabilitySymbolIds.find(symbol);
            if (found != reachabilitySymbolIds.end()) return found->second;
            const auto id = static_cast<std::uint32_t>(reachabilitySymbols.size());
            reachabilitySymbols.push_back(symbol);
            reachabilitySymbolIds.emplace(symbol, id);
            return id;
        };
        for (const auto& entry : entryPoints) if (!entry.empty()) (void)intern(entry);

        std::vector<std::uint64_t> directEdges;
        std::vector<std::uint64_t> chaEdges;
        std::size_t callEdges = 0U;
        for (const auto& image : report.images)
            forEachImageReference(image, [&](ReferenceView edge) {
                if (edge.kind == ReferenceKind::Call && !edge.from.empty() && !edge.to.empty()) ++callEdges;
            });
        directEdges.reserve(callEdges);
        chaEdges.reserve(callEdges);
        const auto encodeEdge = [](std::uint32_t from, std::uint32_t to) {
            return (static_cast<std::uint64_t>(from) << 32U) | to;
        };

        for (const auto& image : report.images) {
            forEachImageReference(image, [&](ReferenceView edge) {
                if (edge.kind != ReferenceKind::Call || edge.from.empty() || edge.to.empty()) return;
                const auto from = intern(edge.from);
                const auto to = intern(edge.to);
                directEdges.push_back(encodeEdge(from, to));
                chaEdges.push_back(encodeEdge(from, to));
                if (!edge.dynamicDispatch) return;
                const auto target = edge.to;
                const auto arrow = target.find("->");
                if (arrow == std::string_view::npos) return;
                const auto base = target.substr(0U, arrow);
                const auto candidates = methodsByTail.find(target.substr(arrow + 2U));
                if (candidates == methodsByTail.end()) return;
                for (const auto candidate : candidates->second) {
                    const auto candidateArrow = candidate.find("->");
                    if (candidateArrow == std::string_view::npos) continue;
                    const auto candidateOwner = candidate.substr(0U, candidateArrow);
                    if (rapidTypeAnalysis && candidateOwner != base && !instantiatedTypes.contains(candidateOwner))
                        continue;
                    if (isSubtype(candidateOwner, base))
                        chaEdges.push_back(encodeEdge(from, intern(candidate)));
                }
            });
        }

        auto reachableDepths = [&](std::vector<std::uint64_t> edges) {
            std::sort(edges.begin(), edges.end());
            edges.erase(std::unique(edges.begin(), edges.end()), edges.end());
            const auto count = reachabilitySymbols.size();
            std::vector<std::uint32_t> offsets(count + 1U, 0U);
            for (const auto encoded : edges) {
                const auto from = static_cast<std::uint32_t>(encoded >> 32U);
                ++offsets[from + 1U];
            }
            for (std::size_t i = 1; i < offsets.size(); ++i) offsets[i] += offsets[i - 1U];
            std::vector<std::uint32_t> targets;
            targets.reserve(edges.size());
            for (const auto encoded : edges) targets.push_back(static_cast<std::uint32_t>(encoded));

            std::vector<std::size_t> depths(count, kUnreachable);
            std::queue<std::uint32_t> queue;
            for (const auto& entry : entryPoints) {
                if (entry.empty()) continue;
                const auto found = reachabilitySymbolIds.find(entry);
                if (found == reachabilitySymbolIds.end() || depths[found->second] != kUnreachable) continue;
                depths[found->second] = 0U;
                queue.push(found->second);
            }
            while (!queue.empty()) {
                const auto current = queue.front(); queue.pop();
                const auto nextDepth = depths[current] + 1U;
                for (std::uint32_t i = offsets[current]; i < offsets[current + 1U]; ++i) {
                    const auto target = targets[i];
                    if (depths[target] != kUnreachable) continue;
                    depths[target] = nextDepth;
                    queue.push(target);
                }
            }
            return depths;
        };
        directDepthById = reachableDepths(directEdges);
        entryDepthById = reachableDepths(chaEdges);
    }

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
                std::find(demand.declaredProviders.begin(), demand.declaredProviders.end(), imported.provider) ==
                    demand.declaredProviders.end())
                demand.declaredProviders.push_back(imported.provider);
        }
    }

    for (const auto& evidence : runtimeEvidence) {
        if (evidence.symbol.empty() || evidence.hits == 0) continue;
        auto& demand = demandBySymbol[evidence.symbol];
        demand.symbol = evidence.symbol;
        demand.runtimeHits += evidence.hits;
    }

    for (auto& [symbol, demand] : demandBySymbol) {
        auto found = exactProviders.find(symbol);
        if (found == exactProviders.end()) found = exactProviders.find(std::string(ownerOf(symbol)));
        if (found != exactProviders.end()) {
            // A two-level namespace hint narrows candidates when it names a
            // provider that is actually present. If the declared provider is
            // absent from the closure, do not treat the declaration itself as
            // successful resolution. Flat/weak lookup intentionally keeps all
            // concrete exporters as candidates.
            const bool flatLookup = std::find(demand.declaredProviders.begin(), demand.declaredProviders.end(),
                                              "<flat-namespace>") != demand.declaredProviders.end() ||
                                    std::find(demand.declaredProviders.begin(), demand.declaredProviders.end(),
                                              "<weak-lookup>") != demand.declaredProviders.end();
            if (!demand.declaredProviders.empty() && !flatLookup) {
                for (const auto& provider : found->second)
                    if (std::find(demand.declaredProviders.begin(), demand.declaredProviders.end(), provider) !=
                        demand.declaredProviders.end())
                        demand.providers.push_back(provider);
            } else {
                demand.providers.assign(found->second.begin(), found->second.end());
            }
        }
        std::sort(demand.consumers.begin(), demand.consumers.end());
        std::sort(demand.declaredProviders.begin(), demand.declaredProviders.end());
        std::sort(demand.providers.begin(), demand.providers.end());
        demand.unresolved = demand.providers.empty();
        demand.ambiguousProvider = demand.providers.size() > 1;
        demand.runtimeSupported = supported.contains(symbol);
        demand.actionable = demand.unresolved && !demand.runtimeSupported;
        demand.family = familyOf(symbol);
        if (!entryPoints.empty()) {
            const auto reached = reachabilitySymbolIds.find(std::string_view(symbol));
            if (reached != reachabilitySymbolIds.end()) {
                const auto id = reached->second;
                if (id < directDepthById.size() && directDepthById[id] != kUnreachable) {
                    demand.directlyReachableFromEntry = true;
                    demand.directEntryDepth = directDepthById[id];
                }
                if (id < entryDepthById.size() && entryDepthById[id] != kUnreachable) {
                    demand.reachableFromEntry = true;
                    demand.entryDepth = entryDepthById[id];
                }
            }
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

void rebuildDemandLookup(IncrementalDemandState& state) {
    state.symbolIndex.clear();
    state.familyMembers.clear();
    state.symbolIndex.reserve(state.index.demands.size());
    for (std::size_t index = 0; index < state.index.demands.size(); ++index) {
        const auto& demand = state.index.demands[index];
        state.symbolIndex.emplace(demand.symbol, index);
        state.familyMembers[demand.family].push_back(index);
    }
}

void rebuildReferenceDemandLookup(IncrementalDemandState& state) {
    constexpr auto invalid = std::numeric_limits<std::uint32_t>::max();
    state.referenceDemandIndex.assign(state.referenceIndex.symbolCount(), invalid);
    for (std::size_t i = 0; i < state.index.demands.size() && i < invalid; ++i) {
        const auto id = state.referenceIndex.findSymbol(state.index.demands[i].symbol);
        if (id.has_value()) state.referenceDemandIndex[*id] = static_cast<std::uint32_t>(i);
    }
}

void rebuildCompactReferences(IncrementalDemandState& state) {
    auto& compact = state.referenceIndex;
    compact = {};
    if (state.forwardReferences.empty()) return;

    std::size_t symbolOccurrences = state.forwardReferences.size();
    for (const auto& [_, targets] : state.forwardReferences) symbolOccurrences += targets.size();
    compact.symbols.reserve(symbolOccurrences);
    for (const auto& [from, targets] : state.forwardReferences) {
        compact.symbols.push_back(from);
        compact.symbols.insert(compact.symbols.end(), targets.begin(), targets.end());
    }
    std::sort(compact.symbols.begin(), compact.symbols.end());
    compact.symbols.erase(std::unique(compact.symbols.begin(), compact.symbols.end()),
                          compact.symbols.end());
    compact.symbolToID.reserve(compact.symbols.size());
    for (std::size_t i = 0; i < compact.symbols.size(); ++i)
        compact.symbolToID.emplace(compact.symbols[i], static_cast<CompactReferenceIndex::SymbolID>(i));

    const auto count = compact.symbolCount();
    compact.forwardOffsets.assign(count + 1U, 0U);
    compact.reverseOffsets.assign(count + 1U, 0U);
    for (const auto& [from, targets] : state.forwardReferences) {
        const auto fromIt = compact.symbolToID.find(from);
        if (fromIt == compact.symbolToID.end()) continue;
        compact.forwardOffsets[fromIt->second + 1U] += static_cast<std::uint32_t>(targets.size());
        for (const auto& target : targets) {
            const auto targetIt = compact.symbolToID.find(target);
            if (targetIt != compact.symbolToID.end()) ++compact.reverseOffsets[targetIt->second + 1U];
        }
    }
    for (std::size_t i = 1; i < compact.forwardOffsets.size(); ++i) {
        compact.forwardOffsets[i] += compact.forwardOffsets[i - 1U];
        compact.reverseOffsets[i] += compact.reverseOffsets[i - 1U];
    }
    compact.forwardTargets.resize(compact.forwardOffsets.back());
    compact.reverseTargets.resize(compact.reverseOffsets.back());
    auto forwardCursor = compact.forwardOffsets;
    auto reverseCursor = compact.reverseOffsets;
    for (const auto& [from, targets] : state.forwardReferences) {
        const auto fromID = compact.symbolToID.at(from);
        for (const auto& target : targets) {
            const auto targetIt = compact.symbolToID.find(target);
            if (targetIt == compact.symbolToID.end()) continue;
            const auto targetID = targetIt->second;
            compact.forwardTargets[forwardCursor[fromID]++] = targetID;
            compact.reverseTargets[reverseCursor[targetID]++] = fromID;
        }
    }
    // Symbol IDs follow lexical symbol order. Sorting each adjacency slice therefore
    // preserves the canonical ordering of the legacy string graph exactly.
    for (std::size_t id = 0; id < count; ++id) {
        std::sort(compact.forwardTargets.begin() + compact.forwardOffsets[id],
                  compact.forwardTargets.begin() + compact.forwardOffsets[id + 1U]);
        std::sort(compact.reverseTargets.begin() + compact.reverseOffsets[id],
                  compact.reverseTargets.begin() + compact.reverseOffsets[id + 1U]);
    }
}


core::Status buildCompactReferencesFromReport(const InspectionReport& report,
                                              IncrementalDemandState& state) {
    auto& compact = state.referenceIndex;
    compact = {};
    state.forwardReferences.clear();
    state.reverseReferences.clear();
    state.referenceEdges = 0U;

    std::size_t rawEdges = 0U;
    for (const auto& image : report.images)
        forEachImageReference(image, [&](ReferenceView edge) {
            if (!edge.from.empty() && !edge.to.empty() && edge.kind != ReferenceKind::Unknown) ++rawEdges;
        });
    if (rawEdges == 0U) return core::Status::ok();

    std::unordered_set<std::string_view> uniqueSymbols;
    uniqueSymbols.reserve(std::min<std::size_t>(rawEdges * 2U, 1U << 20U));
    for (const auto& image : report.images) {
        forEachImageReference(image, [&](ReferenceView edge) {
            if (edge.from.empty() || edge.to.empty() || edge.kind == ReferenceKind::Unknown) return;
            uniqueSymbols.emplace(edge.from);
            uniqueSymbols.emplace(edge.to);
        });
    }
    if (uniqueSymbols.size() >= static_cast<std::size_t>(CompactReferenceIndex::invalidSymbol))
        return core::Status::error(core::StatusCode::InvalidFormat,
                                   "dependency reference graph has too many unique symbols");

    std::vector<std::string_view> orderedSymbols(uniqueSymbols.begin(), uniqueSymbols.end());
    std::sort(orderedSymbols.begin(), orderedSymbols.end());
    std::size_t symbolBytes = 0U;
    for (const auto symbol : orderedSymbols) symbolBytes += symbol.size();
    compact.symbolStorage.reserve(symbolBytes);
    compact.symbolOffsets.reserve(orderedSymbols.size() + 1U);
    compact.symbolOffsets.push_back(0U);
    for (const auto symbol : orderedSymbols) {
        compact.symbolStorage.append(symbol);
        compact.symbolOffsets.push_back(static_cast<std::uint32_t>(compact.symbolStorage.size()));
    }

    std::unordered_map<std::string_view, CompactReferenceIndex::SymbolID> ids;
    ids.reserve(compact.symbolCount());
    for (std::size_t i = 0; i < compact.symbolCount(); ++i)
        ids.emplace(compact.symbol(static_cast<CompactReferenceIndex::SymbolID>(i)),
                    static_cast<CompactReferenceIndex::SymbolID>(i));

    std::vector<std::uint64_t> edges;
    edges.reserve(rawEdges);
    for (const auto& image : report.images) {
        forEachImageReference(image, [&](ReferenceView edge) {
            if (edge.from.empty() || edge.to.empty() || edge.kind == ReferenceKind::Unknown) return;
            const auto from = ids.find(edge.from);
            const auto to = ids.find(edge.to);
            if (from == ids.end() || to == ids.end()) return;
            edges.push_back((static_cast<std::uint64_t>(from->second) << 32U) | to->second);
        });
    }
    std::sort(edges.begin(), edges.end());
    edges.erase(std::unique(edges.begin(), edges.end()), edges.end());

    const auto count = compact.symbolCount();
    compact.forwardOffsets.assign(count + 1U, 0U);
    compact.reverseOffsets.assign(count + 1U, 0U);
    for (const auto encoded : edges) {
        const auto from = static_cast<CompactReferenceIndex::SymbolID>(encoded >> 32U);
        const auto to = static_cast<CompactReferenceIndex::SymbolID>(encoded);
        ++compact.forwardOffsets[from + 1U];
        ++compact.reverseOffsets[to + 1U];
    }
    for (std::size_t i = 1; i <= count; ++i) {
        compact.forwardOffsets[i] += compact.forwardOffsets[i - 1U];
        compact.reverseOffsets[i] += compact.reverseOffsets[i - 1U];
    }

    compact.forwardTargets.reserve(edges.size());
    std::vector<std::uint64_t> reverseEdges;
    reverseEdges.reserve(edges.size());
    for (const auto encoded : edges) {
        const auto from = static_cast<CompactReferenceIndex::SymbolID>(encoded >> 32U);
        const auto to = static_cast<CompactReferenceIndex::SymbolID>(encoded);
        compact.forwardTargets.push_back(to);
        reverseEdges.push_back((static_cast<std::uint64_t>(to) << 32U) | from);
    }
    std::sort(reverseEdges.begin(), reverseEdges.end());
    compact.reverseTargets.reserve(reverseEdges.size());
    for (const auto encoded : reverseEdges)
        compact.reverseTargets.push_back(static_cast<CompactReferenceIndex::SymbolID>(encoded));

    state.referenceEdges = edges.size();
    return core::Status::ok();
}
}  // namespace

void rebuildIncrementalIndexes(IncrementalDemandState& state, bool rebuildReferences) {
    rebuildDemandLookup(state);
    if (rebuildReferences) rebuildCompactReferences(state);
    rebuildReferenceDemandLookup(state);
}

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
    rebuildIncrementalIndexes(out, false);
    status = buildCompactReferencesFromReport(report, out);
    if (!status) return status;
    rebuildReferenceDemandLookup(out);
    return core::Status::ok();
}

core::Status initializeIncrementalDemandState(const CombinedSummaryIndex& base,
                                              IncrementalDemandState& out) {
    out = {};
    out.index = base;
    rebuildIncrementalIndexes(out, false);
    return core::Status::ok();
}

std::vector<std::string> applySupportedSymbolsDeferred(IncrementalDemandState& state,
                                                       std::span<const std::string> supportedSymbols) {
    std::vector<std::string> changed;
    changed.reserve(supportedSymbols.size());
    for (const auto& symbol : supportedSymbols) {
        const auto found = state.symbolIndex.find(symbol);
        if (found == state.symbolIndex.end()) continue;
        auto& demand = state.index.demands[found->second];
        if (demand.runtimeSupported && !demand.actionable) continue;
        demand.runtimeSupported = true;
        demand.actionable = false;
        demand.priority = priorityFor(demand);
        changed.push_back(symbol);
    }
    if (!changed.empty()) {
        state.priorityOrderDirty = true;
        std::sort(changed.begin(), changed.end());
        changed.erase(std::unique(changed.begin(), changed.end()), changed.end());
    }
    return changed;
}

std::vector<std::string> applyRuntimeEvidenceDeferred(IncrementalDemandState& state,
                                                      std::span<const RuntimeEvidence> evidence) {
    std::unordered_map<std::string, std::uint64_t> familyDelta;
    std::unordered_set<std::string> touched;
    for (const auto& observation : evidence) {
        if (observation.symbol.empty() || observation.hits == 0U) continue;
        auto found = state.symbolIndex.find(observation.symbol);
        if (found == state.symbolIndex.end()) {
            DemandSummary demand;
            demand.symbol = observation.symbol;
            demand.family = familyOf(observation.symbol);
            demand.weakOnly = false; // Runtime execution is stronger than a weak-only static import.
            demand.runtimeHits = observation.hits;
            const auto index = state.index.demands.size();
            state.index.demands.push_back(std::move(demand));
            state.symbolIndex.emplace(observation.symbol, index);
            state.familyMembers[state.index.demands[index].family].push_back(index);
            if (index < static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max()) &&
                state.referenceDemandIndex.size() == state.referenceIndex.symbolCount()) {
                const auto graphID = state.referenceIndex.findSymbol(observation.symbol);
                if (graphID.has_value())
                    state.referenceDemandIndex[*graphID] = static_cast<std::uint32_t>(index);
            }
        } else {
            auto& demand = state.index.demands[found->second];
            demand.runtimeHits = saturatingAdd(demand.runtimeHits, observation.hits);
        }
        familyDelta[familyOf(observation.symbol)] =
            saturatingAdd(familyDelta[familyOf(observation.symbol)], observation.hits);
        touched.insert(observation.symbol);
    }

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
    if (!touched.empty()) state.priorityOrderDirty = true;
    std::vector<std::string> changed(touched.begin(), touched.end());
    std::sort(changed.begin(), changed.end());
    return changed;
}

void materializeIncrementalDemandOrder(IncrementalDemandState& state) {
    if (!state.priorityOrderDirty) return;
    std::sort(state.index.demands.begin(), state.index.demands.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.priority != rhs.priority) return lhs.priority > rhs.priority;
        return lhs.symbol < rhs.symbol;
    });
    rebuildIncrementalIndexes(state, false);
    state.priorityOrderDirty = false;
}

std::vector<std::string> applySupportedSymbols(IncrementalDemandState& state,
                                               std::span<const std::string> supportedSymbols) {
    auto changed = applySupportedSymbolsDeferred(state, supportedSymbols);
    materializeIncrementalDemandOrder(state);
    return changed;
}

std::vector<std::string> applyRuntimeEvidence(IncrementalDemandState& state,
                                              std::span<const RuntimeEvidence> evidence) {
    auto changed = applyRuntimeEvidenceDeferred(state, evidence);
    materializeIncrementalDemandOrder(state);
    return changed;
}

core::Status buildRefinementPlan(const IncrementalDemandState& state,
                                 std::span<const std::string> blockers,
                                 RefinementOptions options,
                                 RefinementPlan& out) {
    out = {};
    if (options.maximumSymbols == 0U) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency refinement symbol budget must be non-zero");
    }

    const auto demandFor = [&](const std::string& symbol) -> const DemandSummary* {
        const auto found = state.symbolIndex.find(symbol);
        return found == state.symbolIndex.end() ? nullptr : &state.index.demands[found->second];
    };

    std::unordered_map<std::string, std::size_t> nodeIndex;
    nodeIndex.reserve(std::min(options.maximumSymbols, state.index.demands.size()));
    std::vector<CompactReferenceIndex::SymbolID> nodeCompactIDs;
    nodeCompactIDs.reserve(options.maximumSymbols);
    auto addNode = [&](std::string_view symbol, std::size_t distance, bool blocker,
                       bool upstream, bool downstream, bool contextPeer,
                       bool familyRelated) -> bool {
        if (symbol.empty()) return false;
        const std::string key(symbol);
        if (const auto found = nodeIndex.find(key); found != nodeIndex.end()) {
            auto& node = out.nodes[found->second];
            node.distance = std::min(node.distance, distance);
            node.blocker = node.blocker || blocker;
            node.upstream = node.upstream || upstream;
            node.downstream = node.downstream || downstream;
            node.contextPeer = node.contextPeer || contextPeer;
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
        node.contextPeer = contextPeer;
        node.familyRelated = familyRelated;
        if (const auto* demand = demandFor(node.symbol); demand != nullptr) {
            node.actionable = demand->actionable;
            node.priority = demand->priority;
        }
        nodeIndex.emplace(node.symbol, out.nodes.size());
        out.nodes.push_back(std::move(node));
        nodeCompactIDs.push_back(CompactReferenceIndex::invalidSymbol);
        return true;
    };

    std::vector<std::string> roots;
    std::unordered_set<std::string> rootSet;
    for (const auto& blocker : blockers) {
        if (blocker.empty()) continue;
        if (addNode(blocker, 0U, true, false, false, false, false)) {
            roots.push_back(blocker);
            rootSet.insert(blocker);
        }
    }

    const auto& compact = state.referenceIndex;
    const bool compactReady = compact.forwardOffsets.size() == compact.symbolCount() + 1U &&
                              compact.reverseOffsets.size() == compact.symbolCount() + 1U;
    const auto compactID = [&](std::string_view symbol)
        -> std::optional<CompactReferenceIndex::SymbolID> {
        return compact.findSymbol(symbol);
    };

    const auto compactDemand = [&](CompactReferenceIndex::SymbolID id) -> const DemandSummary* {
        constexpr auto invalid = std::numeric_limits<std::uint32_t>::max();
        if (id >= state.referenceDemandIndex.size()) return nullptr;
        const auto di = state.referenceDemandIndex[id];
        return di == invalid || di >= state.index.demands.size() ? nullptr : &state.index.demands[di];
    };    constexpr std::size_t kNoNode = std::numeric_limits<std::size_t>::max();
    std::vector<std::size_t> compactNodeIndex(compactReady ? compact.symbolCount() : 0U, kNoNode);
    std::vector<unsigned char> compactRootMask(compactReady ? compact.symbolCount() : 0U, 0U);
    if (compactReady) {
        for (const auto& root : roots) {
            const auto id = compactID(root);
            const auto found = nodeIndex.find(root);
            if (id.has_value()) {
                compactRootMask[*id] = 1U;
                if (found != nodeIndex.end()) {
                    compactNodeIndex[*id] = found->second;
                    if (found->second < nodeCompactIDs.size()) nodeCompactIDs[found->second] = *id;
                }
            }
        }
    }
    auto addCompactNode = [&](CompactReferenceIndex::SymbolID id, std::size_t distance, bool blocker,
                              bool upstream, bool downstream, bool contextPeer,
                              bool familyRelated) -> bool {
        if (id >= compactNodeIndex.size()) return false;
        const auto existing = compactNodeIndex[id];
        if (existing != kNoNode) {
            auto& node = out.nodes[existing];
            node.distance = std::min(node.distance, distance);
            node.blocker = node.blocker || blocker;
            node.upstream = node.upstream || upstream;
            node.downstream = node.downstream || downstream;
            node.contextPeer = node.contextPeer || contextPeer;
            node.familyRelated = node.familyRelated || familyRelated;
            return true;
        }
        if (out.nodes.size() >= options.maximumSymbols) { out.truncated = true; return false; }
        RefinementNode node;
        node.symbol = compact.symbol(id);
        node.distance = distance; node.blocker = blocker; node.upstream = upstream;
        node.downstream = downstream; node.contextPeer = contextPeer; node.familyRelated = familyRelated;
        if (const auto* demand = compactDemand(id); demand != nullptr) {
            node.actionable = demand->actionable; node.priority = demand->priority;
        }
        compactNodeIndex[id] = out.nodes.size();
        out.nodes.push_back(std::move(node));
        nodeCompactIDs.push_back(id);
        return true;
    };
    auto traverseCompact = [&](bool upstream) {
        using SymbolID = CompactReferenceIndex::SymbolID;
        std::queue<std::pair<SymbolID, std::size_t>> pending;
        std::vector<unsigned char> visited(compact.symbolCount(), 0U);
        for (const auto& root : roots) {
            const auto found = compactID(root);
            if (!found.has_value() || visited[*found]) continue;
            visited[*found] = 1U;
            pending.emplace(*found, 0U);
        }
        const auto& offsets = upstream ? compact.reverseOffsets : compact.forwardOffsets;
        const auto& targets = upstream ? compact.reverseTargets : compact.forwardTargets;
        while (!pending.empty()) {
            const auto [current, depth] = pending.front(); pending.pop();
            if (depth >= options.maximumDepth) continue;
            for (std::uint32_t edge = offsets[current]; edge < offsets[current + 1U]; ++edge) {
                ++out.traversedEdges;
                const auto target = targets[edge];
                const std::size_t nextDepth = depth + 1U;
                if (visited[target]) continue;
                visited[target] = 1U;
                if (!addCompactNode(target, nextDepth, false, upstream, !upstream,
                                    false, false)) continue;
                pending.emplace(target, nextDepth);
            }
        }
    };
    auto traverseLegacy = [&](const auto& graph, bool upstream) {
        std::queue<std::pair<std::string, std::size_t>> pending;
        std::unordered_map<std::string, std::size_t> best;
        for (const auto& root : roots) { pending.emplace(root, 0U); best.emplace(root, 0U); }
        while (!pending.empty()) {
            auto [current, depth] = std::move(pending.front()); pending.pop();
            if (depth >= options.maximumDepth) continue;
            const auto edges = graph.find(current);
            if (edges == graph.end()) continue;
            for (const auto& target : edges->second) {
                ++out.traversedEdges;
                const std::size_t nextDepth = depth + 1U;
                const auto previous = best.find(target);
                if (previous != best.end() && previous->second <= nextDepth) continue;
                best[target] = nextDepth;
                if (!addNode(target, nextDepth, false, upstream, !upstream, false, false)) continue;
                pending.emplace(target, nextDepth);
            }
        }
    };
    if (options.includeCallers) {
        if (compactReady) traverseCompact(true);
        else traverseLegacy(state.reverseReferences, true);
    }
    if (options.includeCallees) {
        if (compactReady) traverseCompact(false);
        else traverseLegacy(state.forwardReferences, false);
    }

    if (options.includeContextPeers && options.includeCallers) {
        if (compactReady) {
            std::vector<std::pair<CompactReferenceIndex::SymbolID, std::size_t>> pivots;
            pivots.reserve(out.nodes.size());
            for (std::size_t index = 0; index < out.nodes.size(); ++index) {
                const auto& node = out.nodes[index];
                if (node.upstream && node.distance < options.maximumDepth &&
                    index < nodeCompactIDs.size() && nodeCompactIDs[index] != CompactReferenceIndex::invalidSymbol)
                    pivots.emplace_back(nodeCompactIDs[index], node.distance);
            }
            for (const auto& [id, distance] : pivots) {
                for (std::uint32_t edge = compact.forwardOffsets[id]; edge < compact.forwardOffsets[id + 1U]; ++edge) {
                    ++out.traversedEdges;
                    const auto targetID = compact.forwardTargets[edge];
                    if (targetID < compactRootMask.size() && compactRootMask[targetID]) continue;
                    addCompactNode(targetID, distance + 1U, false, false, true, true, false);
                }
            }
        } else {
            std::vector<std::pair<std::string, std::size_t>> pivots;
            pivots.reserve(out.nodes.size());
            for (const auto& node : out.nodes)
                if (node.upstream && node.distance < options.maximumDepth)
                    pivots.emplace_back(node.symbol, node.distance);
            for (const auto& [pivot, distance] : pivots) {
                const auto edges = state.forwardReferences.find(pivot);
                if (edges == state.forwardReferences.end()) continue;
                for (const auto& target : edges->second) {
                    ++out.traversedEdges;
                    if (rootSet.contains(std::string(target))) continue;
                    addNode(target, distance + 1U, false, false, true, true, false);
                }
            }
        }
    }

    if (options.includeFamily) {
        std::unordered_set<std::string> blockerFamilies;
        for (const auto& root : roots) {
            if (const auto* demand = demandFor(root); demand != nullptr)
                blockerFamilies.insert(demand->family);
            else
                blockerFamilies.insert(familyOf(root));
        }
        for (const auto& demand : state.index.demands) {
            if (!blockerFamilies.contains(demand.family)) continue;
            if (compactReady) {
                const auto id = compactID(demand.symbol);
                if (id.has_value()) {
                    addCompactNode(*id, 1U, false, false, false, false, true);
                    continue;
                }
            }
            addNode(demand.symbol, 1U, false, false, false, false, true);
        }
    }

    // Sort an indirection vector instead of moving string-heavy RefinementNode objects
    // O(N log N) times. Compact graph SymbolIDs are lexical, so they also avoid
    // repeated long Swift symbol comparisons when both nodes are graph-backed.
    std::vector<std::size_t> nodeOrder(out.nodes.size());
    std::iota(nodeOrder.begin(), nodeOrder.end(), 0U);
    std::sort(nodeOrder.begin(), nodeOrder.end(), [&](std::size_t left, std::size_t right) {
        const auto& lhs = out.nodes[left];
        const auto& rhs = out.nodes[right];
        if (lhs.blocker != rhs.blocker) return lhs.blocker > rhs.blocker;
        if (lhs.distance != rhs.distance) return lhs.distance < rhs.distance;
        if (lhs.contextPeer != rhs.contextPeer) return lhs.contextPeer > rhs.contextPeer;
        if (lhs.priority != rhs.priority) return lhs.priority > rhs.priority;
        const auto leftID = left < nodeCompactIDs.size() ? nodeCompactIDs[left] : CompactReferenceIndex::invalidSymbol;
        const auto rightID = right < nodeCompactIDs.size() ? nodeCompactIDs[right] : CompactReferenceIndex::invalidSymbol;
        if (leftID != CompactReferenceIndex::invalidSymbol &&
            rightID != CompactReferenceIndex::invalidSymbol)
            return leftID < rightID;
        return lhs.symbol < rhs.symbol;
    });
    std::vector<RefinementNode> orderedNodes;
    orderedNodes.reserve(out.nodes.size());
    for (const auto index : nodeOrder) orderedNodes.push_back(std::move(out.nodes[index]));
    out.nodes = std::move(orderedNodes);
    std::vector<const RefinementNode*> frontierNodes;
    frontierNodes.reserve(out.nodes.size());
    for (const auto& node : out.nodes)
        if (!node.blocker && node.actionable) frontierNodes.push_back(&node);
    std::stable_sort(frontierNodes.begin(), frontierNodes.end(), [](const auto* lhs, const auto* rhs) {
        const double lp = lhs->priority + (lhs->contextPeer ? 5000.0 : 0.0);
        const double rp = rhs->priority + (rhs->contextPeer ? 5000.0 : 0.0);
        return lp == rp ? lhs->symbol < rhs->symbol : lp > rp;
    });
    out.frontier.reserve(frontierNodes.size());
    for (const auto* node : frontierNodes) out.frontier.push_back(node->symbol);
    return core::Status::ok();
}

core::Status buildImpactPlan(const IncrementalDemandState& state,
                             std::span<const std::string> symbols,
                             ImpactOptions options,
                             ImpactPlan& out) {
    out = {};
    if (options.maximumSymbols == 0U) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency impact symbol budget must be non-zero");
    }

    const auto demandFor = [&](const std::string& symbol) -> const DemandSummary* {
        const auto found = state.symbolIndex.find(symbol);
        return found == state.symbolIndex.end() ? nullptr : &state.index.demands[found->second];
    };
    std::unordered_set<std::string> consumers;
    std::unordered_map<std::string, std::size_t> nodeIndex;
    nodeIndex.reserve(std::min(options.maximumSymbols, state.index.demands.size()));
    auto addNode = [&](std::string_view symbol, std::size_t distance) -> bool {
        if (symbol.empty()) return false;
        const std::string key(symbol);
        if (const auto found = nodeIndex.find(key); found != nodeIndex.end()) {
            out.nodes[found->second].distance = std::min(out.nodes[found->second].distance, distance);
            return true;
        }
        if (out.nodes.size() >= options.maximumSymbols) {
            out.truncated = true;
            return false;
        }
        ImpactNode node;
        node.symbol = key;
        node.distance = distance;
        if (const auto* demand = demandFor(node.symbol); demand != nullptr) {
            node.staticReferences = demand->staticReferences;
            node.actionable = demand->actionable;
            node.priority = demand->priority;
            for (const auto& consumer : demand->consumers) consumers.insert(consumer);
            if (node.actionable) ++out.actionableSymbols;
        }
        nodeIndex.emplace(node.symbol, out.nodes.size());
        out.nodes.push_back(std::move(node));
        return true;
    };

    const auto& compact = state.referenceIndex;
    const bool compactReady = compact.reverseOffsets.size() == compact.symbolCount() + 1U;
    const auto compactID = [&](std::string_view symbol)
        -> std::optional<CompactReferenceIndex::SymbolID> {
        return compact.findSymbol(symbol);
    };

    const auto compactDemand = [&](CompactReferenceIndex::SymbolID id) -> const DemandSummary* {
        constexpr auto invalid = std::numeric_limits<std::uint32_t>::max();
        if (id >= state.referenceDemandIndex.size()) return nullptr;
        const auto di = state.referenceDemandIndex[id];
        return di == invalid || di >= state.index.demands.size() ? nullptr : &state.index.demands[di];
    };    constexpr std::size_t kNoImpactNode = std::numeric_limits<std::size_t>::max();
    std::vector<std::size_t> compactNodeIndex(compactReady ? compact.symbolCount() : 0U, kNoImpactNode);
    auto addCompactNode = [&](CompactReferenceIndex::SymbolID id, std::size_t distance) -> bool {
        if (id >= compactNodeIndex.size()) return false;
        if (compactNodeIndex[id] != kNoImpactNode) {
            out.nodes[compactNodeIndex[id]].distance = std::min(out.nodes[compactNodeIndex[id]].distance, distance);
            return true;
        }
        if (out.nodes.size() >= options.maximumSymbols) { out.truncated = true; return false; }
        ImpactNode node; node.symbol = compact.symbol(id); node.distance = distance;
        if (const auto* demand = compactDemand(id); demand != nullptr) {
            node.staticReferences = demand->staticReferences; node.actionable = demand->actionable; node.priority = demand->priority;
            for (const auto& consumer : demand->consumers) consumers.insert(consumer);
            if (node.actionable) ++out.actionableSymbols;
        }
        compactNodeIndex[id] = out.nodes.size();
        out.nodes.push_back(std::move(node));
        return true;
    };

    if (compactReady) {
        using SymbolID = CompactReferenceIndex::SymbolID;
        std::queue<std::pair<SymbolID, std::size_t>> pending;
        std::vector<unsigned char> visited(compact.symbolCount(), 0U);
        for (const auto& symbol : symbols) {
            if (symbol.empty()) continue;
            const auto id = compactID(symbol);
            if (!id.has_value()) { addNode(symbol, 0U); continue; }
            addCompactNode(*id, 0U);
            if (visited[*id]) continue;
            visited[*id] = 1U;
            pending.emplace(*id, 0U);
        }
        while (!pending.empty()) {
            const auto [current, depth] = pending.front(); pending.pop();
            if (depth >= options.maximumDepth) continue;
            for (std::uint32_t edge = compact.reverseOffsets[current];
                 edge < compact.reverseOffsets[current + 1U]; ++edge) {
                ++out.traversedEdges;
                const auto caller = compact.reverseTargets[edge];
                const auto nextDepth = depth + 1U;
                if (visited[caller]) continue;
                visited[caller] = 1U;
                if (!addCompactNode(caller, nextDepth)) continue;
                pending.emplace(caller, nextDepth);
            }
        }
    } else {
        std::queue<std::pair<std::string, std::size_t>> pending;
        std::unordered_map<std::string, std::size_t> best;
        for (const auto& symbol : symbols) {
            if (symbol.empty()) continue;
            addNode(symbol, 0U);
            best.emplace(symbol, 0U);
            pending.emplace(symbol, 0U);
        }
        while (!pending.empty()) {
            auto [current, depth] = std::move(pending.front()); pending.pop();
            if (depth >= options.maximumDepth) continue;
            const auto found = state.reverseReferences.find(current);
            if (found == state.reverseReferences.end()) continue;
            for (const auto& caller : found->second) {
                ++out.traversedEdges;
                const auto nextDepth = depth + 1U;
                const auto previous = best.find(caller);
                if (previous != best.end() && previous->second <= nextDepth) continue;
                best[caller] = nextDepth;
                if (!addNode(caller, nextDepth)) continue;
                pending.emplace(caller, nextDepth);
            }
        }
    }

    std::sort(out.nodes.begin(), out.nodes.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.distance != rhs.distance) return lhs.distance < rhs.distance;
        if (lhs.actionable != rhs.actionable) return lhs.actionable > rhs.actionable;
        if (lhs.priority != rhs.priority) return lhs.priority > rhs.priority;
        return lhs.symbol < rhs.symbol;
    });
    out.consumers.assign(consumers.begin(), consumers.end());
    std::sort(out.consumers.begin(), out.consumers.end());
    return core::Status::ok();
}

core::Status buildWhyPlan(const IncrementalDemandState& state,
                          std::span<const std::string> entryPoints,
                          std::string_view target,
                          WhyOptions options,
                          WhyPlan& out) {
    out = {};
    out.target = std::string(target);
    if (target.empty()) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency why target must not be empty");
    }
    if (entryPoints.empty()) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency why requires at least one entry point");
    }
    if (options.maximumEdges == 0U) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency why edge budget must be non-zero");
    }

    if (const auto demand = state.symbolIndex.find(out.target); demand != state.symbolIndex.end()) {
        const auto& summary = state.index.demands[demand->second];
        out.staticReferences = summary.staticReferences;
        out.actionable = summary.actionable;
        out.consumers = summary.consumers;
    }

    std::unordered_set<std::string_view> entries;
    entries.reserve(entryPoints.size());
    for (const auto& entry : entryPoints) if (!entry.empty()) entries.insert(entry);
    if (entries.empty()) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency why requires a non-empty entry point");
    }
    if (entries.contains(target)) {
        out.path.push_back(out.target);
        out.found = true;
        return core::Status::ok();
    }

    const auto& compact = state.referenceIndex;
    const bool compactReady = compact.reverseOffsets.size() == compact.symbolCount() + 1U;
    if (compactReady) {
        using SymbolID = CompactReferenceIndex::SymbolID;
        const auto targetID = compact.findSymbol(target);
        if (!targetID.has_value()) return core::Status::ok();

        std::vector<unsigned char> entryMask(compact.symbolCount(), 0U);
        for (const auto entry : entries) {
            const auto id = compact.findSymbol(entry);
            if (id.has_value()) entryMask[*id] = 1U;
        }
        std::vector<std::size_t> depth(compact.symbolCount(), kUnreachable);
        std::vector<SymbolID> nextTowardTarget(compact.symbolCount(), CompactReferenceIndex::invalidSymbol);
        std::queue<SymbolID> pending;
        depth[*targetID] = 0U;
        pending.push(*targetID);
        SymbolID reachedEntry = CompactReferenceIndex::invalidSymbol;

        while (!pending.empty() && reachedEntry == CompactReferenceIndex::invalidSymbol) {
            const auto current = pending.front(); pending.pop();
            if (depth[current] >= options.maximumDepth) {
                if (compact.reverseOffsets[current] != compact.reverseOffsets[current + 1U]) out.truncated = true;
                continue;
            }
            for (std::uint32_t edge = compact.reverseOffsets[current];
                 edge < compact.reverseOffsets[current + 1U]; ++edge) {
                if (out.traversedEdges >= options.maximumEdges) {
                    out.truncated = true;
                    pending = {};
                    break;
                }
                ++out.traversedEdges;
                const auto caller = compact.reverseTargets[edge];
                if (depth[caller] != kUnreachable) continue;
                depth[caller] = depth[current] + 1U;
                nextTowardTarget[caller] = current;
                if (entryMask[caller]) {
                    reachedEntry = caller;
                    break;
                }
                pending.push(caller);
            }
        }
        if (reachedEntry == CompactReferenceIndex::invalidSymbol) return core::Status::ok();

        for (auto current = reachedEntry; current != CompactReferenceIndex::invalidSymbol;
             current = nextTowardTarget[current]) {
            out.path.emplace_back(compact.symbol(current));
            if (current == *targetID) break;
        }
        out.found = !out.path.empty() && out.path.back() == target;
        return core::Status::ok();
    }

    std::queue<std::pair<std::string, std::size_t>> pending;
    std::unordered_map<std::string, std::string> nextTowardTarget;
    std::unordered_map<std::string, std::size_t> depth;
    depth.emplace(out.target, 0U);
    pending.emplace(out.target, 0U);
    std::string reachedEntry;
    while (!pending.empty() && reachedEntry.empty()) {
        auto [current, currentDepth] = std::move(pending.front()); pending.pop();
        const auto callers = state.reverseReferences.find(current);
        if (currentDepth >= options.maximumDepth) {
            if (callers != state.reverseReferences.end() && !callers->second.empty()) out.truncated = true;
            continue;
        }
        if (callers == state.reverseReferences.end()) continue;
        for (const auto& caller : callers->second) {
            if (out.traversedEdges >= options.maximumEdges) {
                out.truncated = true;
                pending = {};
                break;
            }
            ++out.traversedEdges;
            if (depth.contains(caller)) continue;
            depth.emplace(caller, currentDepth + 1U);
            nextTowardTarget.emplace(caller, current);
            if (entries.contains(caller)) {
                reachedEntry = caller;
                break;
            }
            pending.emplace(caller, currentDepth + 1U);
        }
    }
    if (reachedEntry.empty()) return core::Status::ok();
    for (std::string current = reachedEntry; !current.empty();) {
        out.path.push_back(current);
        if (current == out.target) break;
        const auto next = nextTowardTarget.find(current);
        if (next == nextTowardTarget.end()) break;
        current = next->second;
    }
    out.found = !out.path.empty() && out.path.back() == out.target;
    return core::Status::ok();
}

core::Status buildIncrementalDelta(const IncrementalDemandState& state,
                                   std::span<const std::string> changedSymbols,
                                   ImpactOptions options,
                                   IncrementalDelta& out) {
    out = {};
    out.changedSymbols.assign(changedSymbols.begin(), changedSymbols.end());
    out.changedSymbols.erase(
        std::remove_if(out.changedSymbols.begin(), out.changedSymbols.end(),
                       [](const auto& symbol) { return symbol.empty(); }),
        out.changedSymbols.end());
    std::sort(out.changedSymbols.begin(), out.changedSymbols.end());
    out.changedSymbols.erase(std::unique(out.changedSymbols.begin(), out.changedSymbols.end()),
                             out.changedSymbols.end());

    std::unordered_set<std::string> families;
    for (const auto& symbol : out.changedSymbols) {
        const auto found = state.symbolIndex.find(symbol);
        if (found != state.symbolIndex.end())
            families.insert(state.index.demands[found->second].family);
        else
            families.insert(familyOf(symbol));
    }
    out.changedFamilies.assign(families.begin(), families.end());
    std::sort(out.changedFamilies.begin(), out.changedFamilies.end());
    if (out.changedSymbols.empty()) return core::Status::ok();
    return buildImpactPlan(state, out.changedSymbols, options, out.impact);
}

core::Status applySupportedSymbolsDifferential(
    IncrementalDemandState& state, std::span<const std::string> supportedSymbols,
    ImpactOptions options, IncrementalDelta& out) {
    const auto changed = applySupportedSymbolsDeferred(state, supportedSymbols);
    return buildIncrementalDelta(state, changed, options, out);
}

core::Status applyRuntimeEvidenceDifferential(
    IncrementalDemandState& state, std::span<const RuntimeEvidence> evidence,
    ImpactOptions options, IncrementalDelta& out) {
    const auto changed = applyRuntimeEvidenceDeferred(state, evidence);
    return buildIncrementalDelta(state, changed, options, out);
}

core::Status buildPrewarmPlan(const InspectionReport& report,
                              std::span<const RuntimeEvidence> evidence,
                              PrewarmOptions options,
                              PrewarmPlan& out) {
    out = {};
    if (options.maximumImages == 0U || options.maximumSymbols == 0U) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency prewarm budgets must be non-zero");
    }
    if (!(options.hitCoverage > 0.0 && options.hitCoverage <= 1.0)) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency prewarm hit coverage must be in (0, 1]");
    }

    std::unordered_map<std::string, std::uint64_t> hitsBySymbol;
    for (const auto& observation : evidence) {
        if (observation.symbol.empty() || observation.hits == 0U) continue;
        auto& hits = hitsBySymbol[observation.symbol];
        hits = saturatingAdd(hits, observation.hits);
    }
    std::vector<std::pair<std::string, std::uint64_t>> rankedHits(
        hitsBySymbol.begin(), hitsBySymbol.end());
    std::sort(rankedHits.begin(), rankedHits.end(), [](const auto& lhs, const auto& rhs) {
        return lhs.second == rhs.second ? lhs.first < rhs.first : lhs.second > rhs.second;
    });
    for (const auto& [_, hits] : rankedHits)
        out.totalRuntimeHits = saturatingAdd(out.totalRuntimeHits, hits);
    if (out.totalRuntimeHits == 0U) return core::Status::ok();

    const long double target = static_cast<long double>(out.totalRuntimeHits) *
                               static_cast<long double>(options.hitCoverage);
    std::uint64_t selectedHitMass = 0U;
    std::unordered_map<std::string, std::uint64_t> selectedHits;
    selectedHits.reserve(std::min(options.maximumSymbols, rankedHits.size()));
    for (const auto& [symbol, hits] : rankedHits) {
        if (out.hotSymbols.size() >= options.maximumSymbols) break;
        out.hotSymbols.push_back(symbol);
        selectedHits.emplace(symbol, hits);
        selectedHitMass = saturatingAdd(selectedHitMass, hits);
        if (static_cast<long double>(selectedHitMass) >= target) break;
    }

    std::vector<PrewarmImage> candidates;
    candidates.reserve(report.images.size());
    for (const auto& image : report.images) {
        std::unordered_map<std::string, std::uint64_t> referencesByHotSymbol;
        for (const auto& imported : image.imports) {
            if (!selectedHits.contains(imported.name)) continue;
            auto& refs = referencesByHotSymbol[imported.name];
            refs = saturatingAdd(refs, std::max<std::uint32_t>(1U, imported.referenceCount));
        }
        if (referencesByHotSymbol.empty()) continue;
        PrewarmImage candidate;
        candidate.path = image.path;
        candidate.identity = image.identity;
        candidate.architecture = image.target.architecture;
        candidate.symbols.reserve(referencesByHotSymbol.size());
        for (const auto& [symbol, refs] : referencesByHotSymbol) {
            const auto hits = selectedHits.at(symbol);
            candidate.symbols.push_back(symbol);
            candidate.runtimeHits = saturatingAdd(candidate.runtimeHits, hits);
            candidate.staticReferences = saturatingAdd(candidate.staticReferences, refs);
            candidate.score += static_cast<double>(hits) *
                               (1.0 + std::log2(static_cast<double>(refs) + 1.0));
        }
        std::sort(candidate.symbols.begin(), candidate.symbols.end());
        std::error_code sizeError;
        if (std::filesystem::is_regular_file(candidate.path, sizeError) && !sizeError) {
            const auto bytes = std::filesystem::file_size(candidate.path, sizeError);
            if (!sizeError) candidate.estimatedBytes = static_cast<std::uint64_t>(bytes);
        }
        // Prewarming only pays off when a hot image is also expensive to
        // materialize. File bytes are an operational cost hint and never enter
        // semantic projection keys. Log scaling avoids starving small hot images.
        const double mebibytes = static_cast<double>(candidate.estimatedBytes) /
                                 (1024.0 * 1024.0);
        candidate.score *= 1.0 + std::log2(mebibytes + 1.0);
        candidates.push_back(std::move(candidate));
    }
    std::sort(candidates.begin(), candidates.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.score != rhs.score) return lhs.score > rhs.score;
        if (lhs.runtimeHits != rhs.runtimeHits) return lhs.runtimeHits > rhs.runtimeHits;
        if (lhs.staticReferences != rhs.staticReferences)
            return lhs.staticReferences > rhs.staticReferences;
        return lhs.identity < rhs.identity;
    });
    if (candidates.size() > options.maximumImages) candidates.resize(options.maximumImages);
    out.images = std::move(candidates);

    std::unordered_set<std::string> coveredSymbols;
    for (const auto& image : out.images)
        coveredSymbols.insert(image.symbols.begin(), image.symbols.end());
    for (const auto& symbol : coveredSymbols) {
        const auto found = selectedHits.find(symbol);
        if (found != selectedHits.end())
            out.selectedRuntimeHits = saturatingAdd(out.selectedRuntimeHits, found->second);
    }
    return core::Status::ok();
}

core::Status buildLeveragePlan(const IncrementalDemandState& state,
                               LeverageOptions options,
                               LeveragePlan& out) {
    out = {};
    if (options.maximumCandidates == 0U || options.rerankCandidates == 0U ||
        options.impactBudget == 0U) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency leverage budgets must be non-zero");
    }
    options.rerankCandidates = std::max(options.rerankCandidates, options.maximumCandidates);

    IncrementalDemandState rebuilt;
    const CompactReferenceIndex* graph = &state.referenceIndex;
    const auto graphReady = [](const CompactReferenceIndex& index) {
        return index.forwardOffsets.size() == index.symbolCount() + 1U &&
               index.reverseOffsets.size() == index.symbolCount() + 1U;
    };
    if (!graphReady(*graph) && !state.forwardReferences.empty()) {
        rebuilt = state;
        rebuildIncrementalIndexes(rebuilt, true);
        graph = &rebuilt.referenceIndex;
    }
    const bool hasGraph = graphReady(*graph);
    out.graphSymbols = hasGraph ? graph->symbolCount() : 0U;
    out.graphEdges = hasGraph ? graph->forwardTargets.size() : 0U;

    using SymbolID = CompactReferenceIndex::SymbolID;
    const auto symbolID = [&](std::string_view symbol) -> std::optional<SymbolID> {
        return hasGraph ? graph->findSymbol(symbol) : std::nullopt;
    };

    std::vector<std::uint32_t> componentOf;
    std::vector<std::uint32_t> componentSizes;
    if (hasGraph && graph->symbolCount() != 0U) {
        const auto count = graph->symbolCount();
        std::vector<std::uint8_t> visited(count, 0U);
        std::vector<SymbolID> finish;
        finish.reserve(count);
        struct Frame { SymbolID node; std::uint32_t edge; };
        std::vector<Frame> stack;
        for (std::size_t rawStart = 0; rawStart < count; ++rawStart) {
            const auto startID = static_cast<SymbolID>(rawStart);
            if (visited[startID]) continue;
            visited[startID] = 1U;
            stack.push_back({startID, graph->forwardOffsets[startID]});
            while (!stack.empty()) {
                auto& frame = stack.back();
                const auto edgeEnd = graph->forwardOffsets[frame.node + 1U];
                if (frame.edge < edgeEnd) {
                    const auto target = graph->forwardTargets[frame.edge++];
                    if (!visited[target]) {
                        visited[target] = 1U;
                        stack.push_back({target, graph->forwardOffsets[target]});
                    }
                    continue;
                }
                finish.push_back(frame.node);
                stack.pop_back();
            }
        }

        constexpr std::uint32_t noComponent = std::numeric_limits<std::uint32_t>::max();
        componentOf.assign(count, noComponent);
        std::vector<SymbolID> pending;
        for (auto it = finish.rbegin(); it != finish.rend(); ++it) {
            if (componentOf[*it] != noComponent) continue;
            const auto component = static_cast<std::uint32_t>(componentSizes.size());
            std::uint32_t componentSize = 0U;
            pending.push_back(*it);
            componentOf[*it] = component;
            while (!pending.empty()) {
                const auto current = pending.back(); pending.pop_back();
                ++componentSize;
                for (std::uint32_t edge = graph->reverseOffsets[current];
                     edge < graph->reverseOffsets[current + 1U]; ++edge) {
                    const auto caller = graph->reverseTargets[edge];
                    if (componentOf[caller] != noComponent) continue;
                    componentOf[caller] = component;
                    pending.push_back(caller);
                }
            }
            componentSizes.push_back(componentSize);
        }
    }
    out.components = componentSizes.size();

    struct WorkCandidate {
        LeverageCandidate candidate;
        std::optional<SymbolID> graphID;
        std::size_t demandIndex = 0U;
        double coarseScore = 0.0;
    };
    std::vector<WorkCandidate> work;
    work.reserve(state.index.demands.size());
    for (std::size_t demandIndex = 0; demandIndex < state.index.demands.size(); ++demandIndex) {
        const auto& demand = state.index.demands[demandIndex];
        if (!demand.actionable || demand.symbol.empty()) continue;
        WorkCandidate item;
        item.demandIndex = demandIndex;
        item.graphID = symbolID(demand.symbol);
        auto& candidate = item.candidate;
        candidate.symbol = demand.symbol;
        candidate.family = demand.family;
        candidate.staticReferences = demand.staticReferences;
        candidate.runtimeHits = demand.runtimeHits;
        candidate.priority = demand.priority;
        candidate.consumerImages = demand.consumers.size();
        if (item.graphID.has_value()) {
            const auto id = *item.graphID;
            candidate.directCallers = graph->reverseOffsets[id + 1U] - graph->reverseOffsets[id];
            if (!componentOf.empty()) candidate.componentSize = componentSizes[componentOf[id]];
        }
        item.coarseScore = demand.priority +
            900.0 * std::log2(static_cast<double>(candidate.directCallers) + 1.0) +
            350.0 * std::log2(static_cast<double>(candidate.componentSize) + 1.0) +
            250.0 * std::log2(static_cast<double>(candidate.consumerImages) + 1.0) +
            100.0 * std::log2(static_cast<double>(candidate.staticReferences) + 1.0);
        work.push_back(std::move(item));
    }
    std::sort(work.begin(), work.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.coarseScore != rhs.coarseScore) return lhs.coarseScore > rhs.coarseScore;
        return lhs.candidate.symbol < rhs.candidate.symbol;
    });
    if (work.size() > options.rerankCandidates) work.resize(options.rerankCandidates);
    out.rerankedCandidates = work.size();

    if (hasGraph && !work.empty()) {
        const auto graphCount = graph->symbolCount();
        constexpr std::size_t noDemand = std::numeric_limits<std::size_t>::max();
        std::vector<std::size_t> demandByID(graphCount, noDemand);
        for (std::size_t i = 0; i < state.index.demands.size(); ++i) {
            const auto id = symbolID(state.index.demands[i].symbol);
            if (id.has_value()) demandByID[*id] = i;
        }
        std::unordered_map<std::string, std::uint32_t> consumerIDs;
        for (const auto& demand : state.index.demands) {
            for (const auto& consumer : demand.consumers) {
                if (!consumerIDs.contains(consumer))
                    consumerIDs.emplace(consumer, static_cast<std::uint32_t>(consumerIDs.size()));
            }
        }
        std::vector<std::uint32_t> seen(graphCount, 0U);
        std::vector<std::uint32_t> consumerSeen(consumerIDs.size(), 0U);
        std::vector<std::size_t> depths(graphCount, 0U);
        std::vector<SymbolID> queue;
        queue.reserve(std::min<std::size_t>(options.impactBudget, graphCount));
        std::uint32_t epoch = 0U;
        for (auto& item : work) {
            auto& candidate = item.candidate;
            if (!item.graphID.has_value()) {
                candidate.affectedSymbols = 1U;
                candidate.actionableAffected = 1U;
                continue;
            }
            if (++epoch == 0U) {
                std::fill(seen.begin(), seen.end(), 0U);
                std::fill(consumerSeen.begin(), consumerSeen.end(), 0U);
                epoch = 1U;
            }
            queue.clear();
            const auto root = *item.graphID;
            seen[root] = epoch;
            depths[root] = 0U;
            queue.push_back(root);
            std::size_t head = 0U;
            candidate.affectedSymbols = 0U;
            candidate.actionableAffected = 0U;
            candidate.consumerImages = 0U;
            while (head < queue.size()) {
                const auto current = queue[head++];
                ++candidate.affectedSymbols;
                const auto demandIndex = demandByID[current];
                if (demandIndex != noDemand) {
                    const auto& demand = state.index.demands[demandIndex];
                    if (demand.actionable) ++candidate.actionableAffected;
                    for (const auto& consumer : demand.consumers) {
                        const auto id = consumerIDs.find(consumer);
                        if (id == consumerIDs.end() || consumerSeen[id->second] == epoch) continue;
                        consumerSeen[id->second] = epoch;
                        ++candidate.consumerImages;
                    }
                }
                if (depths[current] >= options.maximumDepth) continue;
                for (std::uint32_t edge = graph->reverseOffsets[current];
                     edge < graph->reverseOffsets[current + 1U]; ++edge) {
                    ++candidate.traversedEdges;
                    const auto caller = graph->reverseTargets[edge];
                    if (seen[caller] == epoch) continue;
                    if (queue.size() >= options.impactBudget) {
                        candidate.truncated = true;
                        continue;
                    }
                    seen[caller] = epoch;
                    depths[caller] = depths[current] + 1U;
                    queue.push_back(caller);
                }
            }
        }
    } else {
        for (auto& item : work) {
            item.candidate.affectedSymbols = 1U;
            item.candidate.actionableAffected = 1U;
        }
    }

    for (auto& item : work) {
        auto& candidate = item.candidate;
        candidate.score = candidate.priority +
            4000.0 * std::log2(static_cast<double>(candidate.affectedSymbols) + 1.0) +
            6000.0 * std::log2(static_cast<double>(candidate.actionableAffected) + 1.0) +
            2500.0 * std::log2(static_cast<double>(candidate.consumerImages) + 1.0) +
            500.0 * std::log2(static_cast<double>(candidate.componentSize) + 1.0);
    }
    std::sort(work.begin(), work.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.candidate.score != rhs.candidate.score)
            return lhs.candidate.score > rhs.candidate.score;
        return lhs.candidate.symbol < rhs.candidate.symbol;
    });
    if (work.size() > options.maximumCandidates) work.resize(options.maximumCandidates);
    out.candidates.reserve(work.size());
    for (auto& item : work) out.candidates.push_back(std::move(item.candidate));
    return core::Status::ok();
}

core::Status buildRefinementPlan(const InspectionReport& report,
                                 const CombinedSummaryIndex& summary,
                                 std::span<const std::string> blockers,
                                 RefinementOptions options,
                                 RefinementPlan& out) {
    IncrementalDemandState state;
    state.index = summary;
    rebuildIncrementalIndexes(state);
    for (const auto& image : report.images) {
        forEachImageReference(image, [&](ReferenceView edge) {
            if (edge.from.empty() || edge.to.empty() || edge.kind == ReferenceKind::Unknown) return;
            state.forwardReferences[std::string(edge.from)].push_back(std::string(edge.to));
            state.reverseReferences[std::string(edge.to)].push_back(std::string(edge.from));
            ++state.referenceEdges;
        });
    }
    return buildRefinementPlan(state, blockers, options, out);
}

core::Status buildCriticalPlan(const IncrementalDemandState& state,
                              std::span<const std::string> entryPoints,
                              CriticalOptions options,
                              CriticalPlan& out) {
    out = {};
    if (entryPoints.empty()) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency critical analysis requires at least one entry point");
    }
    if (options.maximumCandidates == 0U || options.maximumReachableSymbols == 0U) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency critical analysis budgets must be non-zero");
    }

    const CompactReferenceIndex* graph = &state.referenceIndex;
    IncrementalDemandState fallback;
    const auto graphReady = [](const CompactReferenceIndex& index) {
        return index.forwardOffsets.size() == index.symbolCount() + 1U &&
               index.reverseOffsets.size() == index.symbolCount() + 1U;
    };
    if (!graphReady(*graph) && !state.forwardReferences.empty()) {
        fallback = state;
        rebuildIncrementalIndexes(fallback, true);
        graph = &fallback.referenceIndex;
    }
    if (!graphReady(*graph) || graph->symbolCount() == 0U) return core::Status::ok();

    using SymbolID = CompactReferenceIndex::SymbolID;
    const auto count = graph->symbolCount();
    const auto virtualRoot = static_cast<SymbolID>(count);
    std::vector<SymbolID> entries;
    entries.reserve(entryPoints.size());
    for (const auto& entry : entryPoints) {
        if (entry.empty()) continue;
        const auto id = graph->findSymbol(entry);
        if (id.has_value()) entries.push_back(*id);
    }
    std::sort(entries.begin(), entries.end());
    entries.erase(std::unique(entries.begin(), entries.end()), entries.end());
    if (entries.empty()) return core::Status::ok();

    std::vector<unsigned char> visited(count, 0U);
    std::vector<SymbolID> postorder;
    postorder.reserve(std::min(count, options.maximumReachableSymbols));
    struct Frame { SymbolID node; std::uint32_t edge; };
    std::vector<Frame> stack;
    bool overBudget = false;
    for (const auto root : entries) {
        if (visited[root]) continue;
        if (postorder.size() + stack.size() >= options.maximumReachableSymbols) { overBudget = true; break; }
        visited[root] = 1U;
        stack.push_back({root, graph->forwardOffsets[root]});
        while (!stack.empty()) {
            auto& frame = stack.back();
            const auto end = graph->forwardOffsets[frame.node + 1U];
            if (frame.edge < end) {
                const auto target = graph->forwardTargets[frame.edge++];
                if (visited[target]) continue;
                if (postorder.size() + stack.size() >= options.maximumReachableSymbols) {
                    overBudget = true;
                    continue;
                }
                visited[target] = 1U;
                stack.push_back({target, graph->forwardOffsets[target]});
                continue;
            }
            postorder.push_back(frame.node);
            stack.pop_back();
        }
    }
    if (overBudget) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency critical reachable-symbol budget exceeded");
    }
    if (postorder.empty()) return core::Status::ok();

    std::vector<SymbolID> rpo;
    rpo.reserve(postorder.size() + 1U);
    rpo.push_back(virtualRoot);
    for (auto it = postorder.rbegin(); it != postorder.rend(); ++it) rpo.push_back(*it);
    out.reachableSymbols = postorder.size();
    out.graphEdges = graph->forwardTargets.size();

    constexpr std::size_t kNoOrder = std::numeric_limits<std::size_t>::max();
    std::vector<std::size_t> order(count + 1U, kNoOrder);
    for (std::size_t i = 0; i < rpo.size(); ++i) order[rpo[i]] = i;
    std::vector<unsigned char> entryMask(count, 0U);
    for (const auto entry : entries) entryMask[entry] = 1U;
    std::vector<SymbolID> idom(count + 1U, CompactReferenceIndex::invalidSymbol);
    idom[virtualRoot] = virtualRoot;

    const auto intersect = [&](SymbolID lhs, SymbolID rhs) {
        while (lhs != rhs) {
            while (order[lhs] > order[rhs]) lhs = idom[lhs];
            while (order[rhs] > order[lhs]) rhs = idom[rhs];
        }
        return lhs;
    };

    bool changed = true;
    while (changed) {
        changed = false;
        ++out.iterations;
        for (std::size_t rpoIndex = 1U; rpoIndex < rpo.size(); ++rpoIndex) {
            const auto node = rpo[rpoIndex];
            SymbolID next = entryMask[node] ? virtualRoot : CompactReferenceIndex::invalidSymbol;
            for (std::uint32_t edge = graph->reverseOffsets[node];
                 edge < graph->reverseOffsets[node + 1U]; ++edge) {
                const auto predecessor = graph->reverseTargets[edge];
                if (!visited[predecessor] || idom[predecessor] == CompactReferenceIndex::invalidSymbol) continue;
                next = next == CompactReferenceIndex::invalidSymbol ? predecessor : intersect(predecessor, next);
            }
            if (next != CompactReferenceIndex::invalidSymbol && idom[node] != next) {
                idom[node] = next;
                changed = true;
            }
        }
    }

    std::unordered_map<std::string_view, const DemandSummary*> demandBySymbol;
    demandBySymbol.reserve(state.index.demands.size());
    for (const auto& demand : state.index.demands) demandBySymbol.emplace(demand.symbol, &demand);

    std::vector<std::size_t> dominated(count + 1U, 0U);
    std::vector<std::size_t> actionable(count + 1U, 0U);
    for (std::size_t i = 1U; i < rpo.size(); ++i) {
        const auto node = rpo[i];
        dominated[node] = 1U;
        const auto demand = demandBySymbol.find(graph->symbol(node));
        if (demand != demandBySymbol.end() && demand->second->actionable) actionable[node] = 1U;
    }
    for (std::size_t i = rpo.size(); i-- > 1U;) {
        const auto node = rpo[i];
        const auto parent = idom[node];
        if (parent == CompactReferenceIndex::invalidSymbol) continue;
        dominated[parent] += dominated[node];
        actionable[parent] += actionable[node];
    }

    out.candidates.reserve(std::min(options.maximumCandidates, state.index.demands.size()));
    std::vector<CriticalCandidate> all;
    all.reserve(state.index.demands.size());
    for (std::size_t i = 1U; i < rpo.size(); ++i) {
        const auto node = rpo[i];
        if (entryMask[node] || actionable[node] == 0U) continue;
        const auto demand = demandBySymbol.find(graph->symbol(node));
        CriticalCandidate candidate;
        candidate.symbol = std::string(graph->symbol(node));
        const auto parent = idom[node];
        if (parent != CompactReferenceIndex::invalidSymbol && parent != virtualRoot)
            candidate.immediateDominator = std::string(graph->symbol(parent));
        candidate.dominatedSymbols = dominated[node];
        candidate.actionableDominated = actionable[node];
        if (demand != demandBySymbol.end()) {
            const auto& summary = *demand->second;
            candidate.staticReferences = summary.staticReferences;
            candidate.runtimeHits = summary.runtimeHits;
            candidate.priority = summary.priority;
            candidate.actionable = summary.actionable;
        }
        candidate.score = static_cast<double>(candidate.actionableDominated) * 1000.0 +
                          static_cast<double>(candidate.dominatedSymbols) +
                          25.0 * std::log2(static_cast<double>(candidate.staticReferences) + 1.0) +
                          0.01 * candidate.priority;
        all.push_back(std::move(candidate));
    }
    std::sort(all.begin(), all.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.actionableDominated != rhs.actionableDominated)
            return lhs.actionableDominated > rhs.actionableDominated;
        if (lhs.dominatedSymbols != rhs.dominatedSymbols)
            return lhs.dominatedSymbols > rhs.dominatedSymbols;
        if (lhs.priority != rhs.priority) return lhs.priority > rhs.priority;
        return lhs.symbol < rhs.symbol;
    });
    if (all.size() > options.maximumCandidates) all.resize(options.maximumCandidates);
    out.candidates = std::move(all);
    return core::Status::ok();
}

core::Status buildDonorIndex(std::span<const InspectionReport> corpus, DonorIndex& out) {
    out = {};
    std::unordered_set<std::string> seenImages;
    for (const auto& report : corpus) {
        const auto artifact = report.root.lexically_normal().string();
        for (const auto& image : report.images) {
            std::string uniqueKey = artifact;
            uniqueKey.push_back('\x1f');
            uniqueKey += image.identity;
            uniqueKey.push_back('\x1f');
            uniqueKey += image.path.lexically_normal().string();
            if (!seenImages.insert(std::move(uniqueKey)).second || image.exports.empty()) continue;

            DonorIndexedImage indexed;
            indexed.artifact = artifact;
            indexed.image = image.identity;
            indexed.path = image.path;
            std::error_code sizeError;
            if (std::filesystem::is_regular_file(image.path, sizeError) && !sizeError) {
                indexed.artifactBytes = std::filesystem::file_size(image.path, sizeError);
                if (sizeError) indexed.artifactBytes = 0U;
            } else {
                sizeError.clear();
                if (report.images.size() == 1U && std::filesystem::is_regular_file(report.root, sizeError) && !sizeError) {
                    indexed.artifactBytes = std::filesystem::file_size(report.root, sizeError);
                    if (sizeError) indexed.artifactBytes = 0U;
                }
            }
            indexed.api.reserve(image.exports.size());
            indexed.exactSymbols.reserve(image.exports.size());
            for (const auto& exported : image.exports) {
                if (exported.name.empty()) continue;
                indexed.exactSymbols.push_back(exported.name);
                indexed.api.push_back(normalizedAPIToken(exported.name));
            }
            std::sort(indexed.api.begin(), indexed.api.end());
            indexed.api.erase(std::unique(indexed.api.begin(), indexed.api.end()), indexed.api.end());
            std::sort(indexed.exactSymbols.begin(), indexed.exactSymbols.end());
            indexed.exactSymbols.erase(
                std::unique(indexed.exactSymbols.begin(), indexed.exactSymbols.end()),
                indexed.exactSymbols.end());
            if (!indexed.api.empty()) out.images.push_back(std::move(indexed));
        }
    }

    for (const auto& image : out.images) out.postingEntries += image.api.size();
    out.postings.reserve(std::min<std::size_t>(out.postingEntries, 1U << 20U));
    for (std::uint32_t id = 0; id < out.images.size(); ++id)
        for (const auto& token : out.images[id].api) out.postings[token].push_back(id);
    return core::Status::ok();
}

core::Status mergeDonorIndexes(std::span<const DonorIndex> shards, DonorIndex& out) {
    out = {};
    std::unordered_set<std::string> seenImages;
    for (const auto& shard : shards) {
        for (const auto& image : shard.images) {
            std::string uniqueKey = image.artifact;
            uniqueKey.push_back('\x1f');
            uniqueKey += image.image;
            uniqueKey.push_back('\x1f');
            uniqueKey += image.path.lexically_normal().string();
            if (!seenImages.insert(std::move(uniqueKey)).second) continue;
            out.images.push_back(image);
        }
    }
    for (const auto& image : out.images) out.postingEntries += image.api.size();
    out.postings.reserve(std::min<std::size_t>(out.postingEntries, 1U << 20U));
    for (std::uint32_t id = 0; id < out.images.size(); ++id)
        for (const auto& token : out.images[id].api) out.postings[token].push_back(id);
    return core::Status::ok();
}

core::Status queryDonorIndex(const InspectionReport& subject,
                            const DonorIndex& index,
                            std::string_view symbol,
                            DonorOptions options,
                            DonorPlan& out) {
    out = {};
    out.symbol = std::string(symbol);
    if (symbol.empty()) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency donor symbol must not be empty");
    }
    if (options.maximumCandidates == 0U || options.maximumMatchedSymbols == 0U) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency donor budgets must be non-zero");
    }
    const auto targetToken = normalizedAPIToken(symbol);

    std::vector<std::string> queryAPI;
    std::unordered_set<std::string> consumerSet;
    for (const auto& image : subject.images) {
        bool consumesTarget = false;
        for (const auto& imported : image.imports) {
            if (imported.name == symbol || normalizedAPIToken(imported.name) == targetToken) {
                consumesTarget = true;
                break;
            }
        }
        if (!consumesTarget) continue;
        consumerSet.insert(image.identity);
        for (const auto& imported : image.imports)
            if (!imported.name.empty()) queryAPI.push_back(normalizedAPIToken(imported.name));
    }
    if (queryAPI.empty() && !subject.images.empty()) {
        for (const auto& imported : subject.images.front().imports)
            if (!imported.name.empty()) queryAPI.push_back(normalizedAPIToken(imported.name));
    }
    queryAPI.push_back(targetToken);
    std::sort(queryAPI.begin(), queryAPI.end());
    queryAPI.erase(std::unique(queryAPI.begin(), queryAPI.end()), queryAPI.end());
    out.queryAPI = queryAPI;
    out.consumers.assign(consumerSet.begin(), consumerSet.end());
    std::sort(out.consumers.begin(), out.consumers.end());
    out.corpusImages = index.images.size();
    if (index.images.empty()) return core::Status::ok();

    std::vector<std::size_t> overlap(index.images.size(), 0U);
    std::vector<double> weighted(index.images.size(), 0.0);
    std::vector<unsigned char> touched(index.images.size(), 0U);
    std::vector<std::uint32_t> candidates;
    for (const auto& token : queryAPI) {
        const auto found = index.postings.find(token);
        if (found == index.postings.end()) continue;
        const auto df = found->second.size();
        const double idf = std::log((static_cast<double>(index.images.size()) + 1.0) /
                                    (static_cast<double>(df) + 1.0)) + 1.0;
        for (const auto id : found->second) {
            ++out.postingsVisited;
            ++overlap[id];
            weighted[id] += idf;
            if (!touched[id]) { touched[id] = 1U; candidates.push_back(id); }
        }
    }
    for (std::uint32_t id = 0; id < index.images.size(); ++id) {
        const auto& image = index.images[id];
        const bool exact = std::binary_search(image.exactSymbols.begin(), image.exactSymbols.end(), symbol);
        const bool normalized = std::binary_search(image.api.begin(), image.api.end(), targetToken);
        if ((exact || normalized) && !touched[id]) {
            touched[id] = 1U;
            candidates.push_back(id);
        }
    }

    std::vector<DonorCandidate> ranked;
    ranked.reserve(candidates.size());
    for (const auto id : candidates) {
        const auto& image = index.images[id];
        DonorCandidate candidate;
        candidate.artifact = image.artifact;
        candidate.image = image.image;
        candidate.path = image.path;
        candidate.exactSymbol = std::binary_search(
            image.exactSymbols.begin(), image.exactSymbols.end(), symbol);
        candidate.normalizedSymbol = std::binary_search(
            image.api.begin(), image.api.end(), targetToken);
        candidate.sharedAPI = overlap[id];
        candidate.candidateAPI = image.api.size();
        candidate.weightedOverlap = weighted[id];
        const auto unionSize = queryAPI.size() + image.api.size() - overlap[id];
        candidate.jaccard = unionSize == 0U ? 0.0 :
            static_cast<double>(overlap[id]) / static_cast<double>(unionSize);
        candidate.score = (candidate.exactSymbol ? 1000000.0 : 0.0) +
                          (candidate.normalizedSymbol ? 250000.0 : 0.0) +
                          100.0 * candidate.weightedOverlap +
                          1000.0 * candidate.jaccard;
        ranked.push_back(std::move(candidate));
    }
    std::sort(ranked.begin(), ranked.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.exactSymbol != rhs.exactSymbol) return lhs.exactSymbol > rhs.exactSymbol;
        if (lhs.normalizedSymbol != rhs.normalizedSymbol) return lhs.normalizedSymbol > rhs.normalizedSymbol;
        if (lhs.weightedOverlap != rhs.weightedOverlap) return lhs.weightedOverlap > rhs.weightedOverlap;
        if (lhs.jaccard != rhs.jaccard) return lhs.jaccard > rhs.jaccard;
        if (lhs.sharedAPI != rhs.sharedAPI) return lhs.sharedAPI > rhs.sharedAPI;
        if (lhs.artifact != rhs.artifact) return lhs.artifact < rhs.artifact;
        return lhs.image < rhs.image;
    });
    if (ranked.size() > options.maximumCandidates) ranked.resize(options.maximumCandidates);

    for (auto& candidate : ranked) {
        const auto foundImage = std::find_if(index.images.begin(), index.images.end(), [&](const auto& indexed) {
            return indexed.artifact == candidate.artifact && indexed.image == candidate.image &&
                   indexed.path == candidate.path;
        });
        if (foundImage == index.images.end()) continue;
        std::size_t qi = 0U, ci = 0U;
        while (qi < queryAPI.size() && ci < foundImage->api.size() &&
               candidate.matchedSymbols.size() < options.maximumMatchedSymbols) {
            if (queryAPI[qi] < foundImage->api[ci]) ++qi;
            else if (foundImage->api[ci] < queryAPI[qi]) ++ci;
            else {
                candidate.matchedSymbols.push_back(queryAPI[qi]);
                ++qi; ++ci;
            }
        }
    }
    out.candidates = std::move(ranked);
    return core::Status::ok();
}

core::Status buildDonorCoveragePlan(const InspectionReport& subject,
                                   const DonorIndex& index,
                                   DonorCoverageOptions options,
                                   DonorCoveragePlan& out) {
    out = {};
    out.costModel = options.costModel;
    out.corpusImages = index.images.size();
    if (options.maximumDonors == 0U || options.maximumReportedSymbols == 0U ||
        !(options.targetCoverage > 0.0 && options.targetCoverage <= 1.0) ||
        options.maximumCost < 0.0 || !std::isfinite(options.maximumCost))
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency donor coverage budgets/target are invalid");

    std::unordered_map<std::string, double> weights;
    for (const auto& image : subject.images) {
        for (const auto& imported : image.imports) {
            if (imported.name.empty()) continue;
            const auto token = normalizedAPIToken(imported.name);
            double weight = imported.weak ? 0.5 : 1.0;
            weight += std::log2(static_cast<double>(imported.referenceCount) + 1.0);
            if (imported.runtimeHits != 0U)
                weight += 4.0 * std::log2(static_cast<double>(imported.runtimeHits) + 1.0);
            weights[token] += weight;
        }
    }
    out.demandSymbols = weights.size();
    for (const auto& [_, weight] : weights) out.totalWeight += weight;
    if (weights.empty() || index.images.empty()) return core::Status::ok();

    std::vector<double> gain(index.images.size(), 0.0);
    std::vector<std::size_t> gainSymbols(index.images.size(), 0U);
    for (const auto& [token, weight] : weights) {
        const auto posting = index.postings.find(token);
        if (posting == index.postings.end()) continue;
        for (const auto id : posting->second) {
            if (id >= index.images.size()) continue;
            gain[id] += weight;
            ++gainSymbols[id];
        }
    }

    std::vector<unsigned char> selected(index.images.size(), 0U);
    std::unordered_set<std::string> covered;
    covered.reserve(weights.size());
    for (std::size_t step = 0; step < options.maximumDonors; ++step) {
        std::size_t best = index.images.size();
        bool skippedForBudget = false;
        for (std::size_t id = 0; id < index.images.size(); ++id) {
            if (selected[id] || gain[id] <= 0.0) continue;
            const double rawCost = donorCoverageCost(index.images[id], options.costModel);
            if (options.maximumCost > 0.0 && out.totalCost + rawCost > options.maximumCost) {
                skippedForBudget = true;
                continue;
            }
            const double efficiency = gain[id] / donorCoverageScoreCost(index.images[id], options.costModel);
            const double bestEfficiency = best == index.images.size()
                ? -1.0 : gain[best] / donorCoverageScoreCost(index.images[best], options.costModel);
            if (best == index.images.size() || efficiency > bestEfficiency ||
                (efficiency == bestEfficiency && gain[id] > gain[best]) ||
                (efficiency == bestEfficiency && gain[id] == gain[best] && gainSymbols[id] > gainSymbols[best]) ||
                (efficiency == bestEfficiency && gain[id] == gain[best] && gainSymbols[id] == gainSymbols[best] &&
                 std::tie(index.images[id].artifact, index.images[id].image) <
                 std::tie(index.images[best].artifact, index.images[best].image)))
                best = id;
        }
        if (best == index.images.size()) {
            if (skippedForBudget) out.costBudgetExhausted = true;
            break;
        }
        selected[best] = 1U;
        DonorCoverageSelection selection;
        selection.artifact = index.images[best].artifact;
        selection.image = index.images[best].image;
        selection.path = index.images[best].path;
        selection.estimatedCost = donorCoverageCost(index.images[best], options.costModel);
        selection.efficiency = gain[best] / donorCoverageScoreCost(index.images[best], options.costModel);
        out.totalCost += selection.estimatedCost;
        selection.cumulativeCost = out.totalCost;
        std::size_t newlyCoveredCount = 0U;
        for (const auto& token : index.images[best].api) {
            const auto weightIt = weights.find(token);
            if (weightIt == weights.end() || !covered.insert(token).second) continue;
            ++newlyCoveredCount;
            if (selection.newlyCoveredSymbols.size() < options.maximumReportedSymbols)
                selection.newlyCoveredSymbols.push_back(token);
            selection.newlyCoveredWeight += weightIt->second;
            const auto posting = index.postings.find(token);
            if (posting == index.postings.end()) continue;
            for (const auto id : posting->second) {
                if (id >= index.images.size()) continue;
                gain[id] = std::max(0.0, gain[id] - weightIt->second);
                if (gainSymbols[id] != 0U) --gainSymbols[id];
            }
        }
        std::sort(selection.newlyCoveredSymbols.begin(), selection.newlyCoveredSymbols.end());
        selection.newlyCovered = newlyCoveredCount;
        out.coveredWeight += selection.newlyCoveredWeight;
        selection.cumulativeCoverage = out.totalWeight == 0.0 ? 0.0 : out.coveredWeight / out.totalWeight;
        out.selections.push_back(std::move(selection));
        if (out.totalWeight != 0.0 && out.coveredWeight / out.totalWeight >= options.targetCoverage)
            break;
    }
    out.coveredSymbols = covered.size();
    for (const auto& [token, _] : weights)
        if (!covered.contains(token)) out.uncoveredSymbols.push_back(token);
    std::sort(out.uncoveredSymbols.begin(), out.uncoveredSymbols.end());
    if (out.uncoveredSymbols.size() > options.maximumReportedSymbols)
        out.uncoveredSymbols.resize(options.maximumReportedSymbols);
    return core::Status::ok();
}

core::Status buildDonorContractCoveragePlan(const InspectionReport& subject,
                                           const DonorIndex& index,
                                           DonorCoverageOptions options,
                                           DonorContractCoveragePlan& out) {
    out = {};
    out.costModel = options.costModel;
    out.corpusImages = index.images.size();
    if (options.maximumDonors == 0U || options.maximumReportedSymbols == 0U ||
        !(options.targetCoverage > 0.0 && options.targetCoverage <= 1.0))
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency donor contract coverage budgets/target are invalid");

    std::unordered_map<std::string, double> weights;
    for (const auto& image : subject.images) {
        for (const auto& imported : image.imports) {
            if (imported.name.empty()) continue;
            auto contract = providerContractToken(imported.provider);
            if (!contract) contract = contractToken(imported.name);
            if (!contract) continue;
            double weight = imported.weak ? 0.5 : 1.0;
            weight += std::log2(static_cast<double>(imported.referenceCount) + 1.0);
            if (imported.runtimeHits != 0U)
                weight += 4.0 * std::log2(static_cast<double>(imported.runtimeHits) + 1.0);
            weights[*contract] += weight;
        }
    }
    out.demandContracts = weights.size();
    for (const auto& [_, weight] : weights) out.totalWeight += weight;
    if (weights.empty() || index.images.empty()) return core::Status::ok();

    std::vector<std::vector<std::string>> imageContracts(index.images.size());
    std::unordered_map<std::string, std::vector<std::uint32_t>> postings;
    for (std::uint32_t id = 0; id < index.images.size(); ++id) {
        auto& contracts = imageContracts[id];
        contracts.reserve(index.images[id].exactSymbols.size() + 2U);
        if (auto provider = providerContractToken(index.images[id].image)) contracts.push_back(*provider);
        if (auto provider = providerContractToken(index.images[id].path.filename().string())) contracts.push_back(*provider);
        for (const auto& symbol : index.images[id].exactSymbols) {
            const auto contract = contractToken(symbol);
            if (contract) contracts.push_back(*contract);
        }
        std::sort(contracts.begin(), contracts.end());
        contracts.erase(std::unique(contracts.begin(), contracts.end()), contracts.end());
        for (const auto& contract : contracts) postings[contract].push_back(id);
    }

    std::vector<double> gain(index.images.size(), 0.0);
    std::vector<std::size_t> gainContracts(index.images.size(), 0U);
    for (const auto& [contract, weight] : weights) {
        const auto posting = postings.find(contract);
        if (posting == postings.end()) continue;
        for (const auto id : posting->second) {
            gain[id] += weight;
            ++gainContracts[id];
        }
    }

    std::vector<unsigned char> selected(index.images.size(), 0U);
    std::unordered_set<std::string> covered;
    covered.reserve(weights.size());
    for (std::size_t step = 0; step < options.maximumDonors; ++step) {
        std::size_t best = index.images.size();
        bool skippedForBudget = false;
        for (std::size_t id = 0; id < index.images.size(); ++id) {
            if (selected[id] || gain[id] <= 0.0) continue;
            const double rawCost = donorCoverageCost(index.images[id], options.costModel);
            if (options.maximumCost > 0.0 && out.totalCost + rawCost > options.maximumCost) {
                skippedForBudget = true;
                continue;
            }
            const double efficiency = gain[id] / donorCoverageScoreCost(index.images[id], options.costModel);
            const double bestEfficiency = best == index.images.size()
                ? -1.0 : gain[best] / donorCoverageScoreCost(index.images[best], options.costModel);
            if (best == index.images.size() || efficiency > bestEfficiency ||
                (efficiency == bestEfficiency && gain[id] > gain[best]) ||
                (efficiency == bestEfficiency && gain[id] == gain[best] && gainContracts[id] > gainContracts[best]) ||
                (efficiency == bestEfficiency && gain[id] == gain[best] && gainContracts[id] == gainContracts[best] &&
                 std::tie(index.images[id].artifact, index.images[id].image) <
                 std::tie(index.images[best].artifact, index.images[best].image)))
                best = id;
        }
        if (best == index.images.size()) {
            if (skippedForBudget) out.costBudgetExhausted = true;
            break;
        }
        selected[best] = 1U;
        DonorCoverageSelection selection;
        selection.artifact = index.images[best].artifact;
        selection.image = index.images[best].image;
        selection.path = index.images[best].path;
        selection.estimatedCost = donorCoverageCost(index.images[best], options.costModel);
        selection.efficiency = gain[best] / donorCoverageScoreCost(index.images[best], options.costModel);
        out.totalCost += selection.estimatedCost;
        selection.cumulativeCost = out.totalCost;
        std::size_t newlyCoveredCount = 0U;
        for (const auto& contract : imageContracts[best]) {
            const auto weightIt = weights.find(contract);
            if (weightIt == weights.end() || !covered.insert(contract).second) continue;
            ++newlyCoveredCount;
            if (selection.newlyCoveredSymbols.size() < options.maximumReportedSymbols)
                selection.newlyCoveredSymbols.push_back(contract);
            selection.newlyCoveredWeight += weightIt->second;
            const auto posting = postings.find(contract);
            if (posting == postings.end()) continue;
            for (const auto id : posting->second) {
                gain[id] = std::max(0.0, gain[id] - weightIt->second);
                if (gainContracts[id] != 0U) --gainContracts[id];
            }
        }
        std::sort(selection.newlyCoveredSymbols.begin(), selection.newlyCoveredSymbols.end());
        selection.newlyCovered = newlyCoveredCount;
        out.coveredWeight += selection.newlyCoveredWeight;
        selection.cumulativeCoverage = out.totalWeight == 0.0 ? 0.0 : out.coveredWeight / out.totalWeight;
        out.selections.push_back(std::move(selection));
        if (out.totalWeight != 0.0 && out.coveredWeight / out.totalWeight >= options.targetCoverage)
            break;
    }
    out.coveredContracts = covered.size();
    for (const auto& [contract, _] : weights)
        if (!covered.contains(contract)) out.uncoveredContracts.push_back(contract);
    std::sort(out.uncoveredContracts.begin(), out.uncoveredContracts.end());
    if (out.uncoveredContracts.size() > options.maximumReportedSymbols)
        out.uncoveredContracts.resize(options.maximumReportedSymbols);
    return core::Status::ok();
}

core::Status buildGapClusterPlan(const InspectionReport& subject,
                                 const DonorIndex& index,
                                 GapClusterOptions options,
                                 GapClusterPlan& out) {
    out = {};
    if (options.maximumClusters == 0U || options.maximumReportedSymbols == 0U)
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Dependency gap cluster budgets must be non-zero");

    std::unordered_map<std::string, std::size_t> donorContracts;
    for (const auto& image : index.images) {
        std::unordered_set<std::string> contracts;
        if (auto token = providerContractToken(image.image)) contracts.insert(*token);
        if (auto token = providerContractToken(image.path.filename().string())) contracts.insert(*token);
        for (const auto& symbol : image.exactSymbols)
            if (auto token = contractToken(symbol)) contracts.insert(*token);
        for (const auto& contract : contracts) ++donorContracts[contract];
    }

    struct MutableCluster {
        GapCluster summary;
        std::unordered_set<std::string> symbols;
        std::unordered_set<std::string> weakSymbols;
        std::unordered_set<std::string> consumers;
    };
    std::unordered_map<std::string, MutableCluster> clusters;
    std::unordered_set<std::string> totalSymbols;
    for (const auto& image : subject.images) {
        for (const auto& imported : image.imports) {
            if (imported.name.empty()) continue;
            totalSymbols.insert(imported.name);
            bool providerKnown = false;
            bool unresolved = false;
            std::string contract;
            if (auto provider = providerContractToken(imported.provider)) {
                contract = *provider;
                providerKnown = true;
            } else if (!imported.provider.empty() && imported.provider.front() == '<') {
                contract = "special:" + imported.provider.substr(1U, imported.provider.size() > 1U ? imported.provider.size() - 2U : 0U);
                unresolved = true;
            } else if (auto family = contractToken(imported.name)) {
                contract = *family;
                unresolved = true;
            } else {
                contract = "unresolved:native";
                unresolved = true;
            }

            auto& cluster = clusters[contract];
            cluster.summary.contract = contract;
            cluster.summary.providerKnown = cluster.summary.providerKnown || providerKnown;
            cluster.summary.unresolved = cluster.summary.unresolved || unresolved;
            cluster.symbols.insert(imported.name);
            if (imported.weak) cluster.weakSymbols.insert(imported.name);
            if (!image.identity.empty()) cluster.consumers.insert(image.identity);
            cluster.summary.staticReferences += imported.referenceCount;
            cluster.summary.runtimeHits += imported.runtimeHits;
            double weight = imported.weak ? 0.5 : 1.0;
            weight += std::log2(static_cast<double>(imported.referenceCount) + 1.0);
            if (imported.runtimeHits != 0U)
                weight += 4.0 * std::log2(static_cast<double>(imported.runtimeHits) + 1.0);
            cluster.summary.weight += weight;
        }
    }

    out.totalSymbols = totalSymbols.size();
    out.totalClusters = clusters.size();
    std::vector<GapCluster> ranked;
    ranked.reserve(clusters.size());
    for (auto& [contract, mutableCluster] : clusters) {
        auto& cluster = mutableCluster.summary;
        cluster.symbolCount = mutableCluster.symbols.size();
        cluster.weakSymbols = mutableCluster.weakSymbols.size();
        cluster.consumers.assign(mutableCluster.consumers.begin(), mutableCluster.consumers.end());
        std::sort(cluster.consumers.begin(), cluster.consumers.end());
        std::vector<std::string> symbols(mutableCluster.symbols.begin(), mutableCluster.symbols.end());
        std::sort(symbols.begin(), symbols.end());
        if (symbols.size() > options.maximumReportedSymbols) symbols.resize(options.maximumReportedSymbols);
        cluster.sampleSymbols = std::move(symbols);
        if (const auto found = donorContracts.find(contract); found != donorContracts.end())
            cluster.donorImages = found->second;
        if (cluster.unresolved) ++out.unresolvedClusters;
        if (cluster.donorImages != 0U) ++out.donorBackedClusters;
        out.totalWeight += cluster.weight;
        ranked.push_back(std::move(cluster));
    }
    std::sort(ranked.begin(), ranked.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.weight != rhs.weight) return lhs.weight > rhs.weight;
        if (lhs.runtimeHits != rhs.runtimeHits) return lhs.runtimeHits > rhs.runtimeHits;
        if (lhs.staticReferences != rhs.staticReferences) return lhs.staticReferences > rhs.staticReferences;
        return lhs.contract < rhs.contract;
    });
    if (ranked.size() > options.maximumClusters) ranked.resize(options.maximumClusters);
    out.clusters = std::move(ranked);
    return core::Status::ok();
}

core::Status buildDonorPlan(const InspectionReport& subject,
                           std::span<const InspectionReport> corpus,
                           std::string_view symbol,
                           DonorOptions options,
                           DonorPlan& out) {
    DonorIndex index;
    auto status = buildDonorIndex(corpus, index);
    if (!status) return status;
    return queryDonorIndex(subject, index, symbol, options, out);
}

core::Status buildCorpusPlan(std::span<const CorpusMember> members, CorpusPlan& out) {
    out = {};
    struct MutableDemand {
        CorpusDemandSummary summary;
        std::unordered_set<std::string> runtimeArtifacts;
        std::unordered_set<std::string> directArtifacts;
    };
    std::unordered_map<std::string, MutableDemand> demands;
    std::unordered_map<std::string, std::unordered_set<std::string>> memberSymbols;
    for (const auto& member : members) {
        if (member.identity.empty())
            return core::Status::error(core::StatusCode::InvalidArgument,
                                       "corpus member identity must not be empty");
        if (!(member.weight > 0.0) || !std::isfinite(member.weight))
            return core::Status::error(core::StatusCode::InvalidArgument,
                                       "corpus member weight must be finite and positive");
        auto& symbols = memberSymbols[member.identity];
        for (const auto& demand : member.summary.demands) {
            if (!demand.actionable) continue;
            symbols.insert(demand.symbol);
            auto& item = demands[demand.symbol];
            item.summary.symbol = demand.symbol;
            item.summary.family = demand.family;
            if (std::find(item.summary.artifacts.begin(), item.summary.artifacts.end(), member.identity) ==
                item.summary.artifacts.end()) item.summary.artifacts.push_back(member.identity);
            item.summary.staticReferences += demand.staticReferences;
            item.summary.runtimeHits += demand.runtimeHits;
            item.summary.aggregatePriority += demand.priority * member.weight;
            if (demand.runtimeHits != 0) item.runtimeArtifacts.insert(member.identity);
            if (demand.directlyReachableFromEntry) item.directArtifacts.insert(member.identity);
        }
    }
    out.actionableSymbols = demands.size();
    out.demands.reserve(demands.size());
    for (auto& [_, item] : demands) {
        std::sort(item.summary.artifacts.begin(), item.summary.artifacts.end());
        item.summary.runtimeObservedArtifacts = item.runtimeArtifacts.size();
        item.summary.directlyReachableArtifacts = item.directArtifacts.size();
        out.demands.push_back(std::move(item.summary));
    }
    std::sort(out.demands.begin(), out.demands.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.aggregatePriority != rhs.aggregatePriority) return lhs.aggregatePriority > rhs.aggregatePriority;
        if (lhs.artifacts.size() != rhs.artifacts.size()) return lhs.artifacts.size() > rhs.artifacts.size();
        return lhs.symbol < rhs.symbol;
    });

    struct MutableFamily {
        CorpusFamilySummary summary;
        std::unordered_set<std::string> artifacts;
        std::unordered_set<std::string> runtimeArtifacts;
        std::unordered_set<std::string> directArtifacts;
        double aggregatePriority = 0.0;
    };
    std::unordered_map<std::string, MutableFamily> families;
    for (const auto& demand : out.demands) {
        auto& family = families[demand.family];
        family.summary.family = demand.family;
        family.summary.symbols.push_back(demand.symbol);
        family.summary.staticReferences += demand.staticReferences;
        family.summary.runtimeHits += demand.runtimeHits;
        family.aggregatePriority += demand.aggregatePriority;
        for (const auto& artifact : demand.artifacts) family.artifacts.insert(artifact);
        if (const auto source = demands.find(demand.symbol); source != demands.end()) {
            family.runtimeArtifacts.insert(source->second.runtimeArtifacts.begin(), source->second.runtimeArtifacts.end());
            family.directArtifacts.insert(source->second.directArtifacts.begin(), source->second.directArtifacts.end());
        }
    }
    out.families.reserve(families.size());
    for (auto& [_, family] : families) {
        family.summary.artifacts.assign(family.artifacts.begin(), family.artifacts.end());
        std::sort(family.summary.artifacts.begin(), family.summary.artifacts.end());
        std::sort(family.summary.symbols.begin(), family.summary.symbols.end());
        family.summary.runtimeObservedArtifacts = family.runtimeArtifacts.size();
        family.summary.directlyReachableArtifacts = family.directArtifacts.size();
        family.summary.score = family.aggregatePriority +
            static_cast<double>(family.summary.artifacts.size()) * 5000.0 +
            static_cast<double>(family.summary.runtimeObservedArtifacts) * 15000.0 +
            static_cast<double>(family.summary.directlyReachableArtifacts) * 7500.0 +
            100.0 * std::log2(static_cast<double>(family.summary.staticReferences) + 1.0);
        out.families.push_back(std::move(family.summary));
    }
    std::sort(out.families.begin(), out.families.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.score != rhs.score) return lhs.score > rhs.score;
        if (lhs.artifacts.size() != rhs.artifacts.size()) return lhs.artifacts.size() > rhs.artifacts.size();
        return lhs.family < rhs.family;
    });

    std::unordered_set<std::string> uncovered;
    for (const auto& [_, symbols] : memberSymbols) uncovered.insert(symbols.begin(), symbols.end());
    std::unordered_set<std::string> selected;
    while (!uncovered.empty()) {
        const CorpusMember* best = nullptr;
        std::size_t bestGain = 0;
        double bestWeightedGain = 0.0;
        for (const auto& member : members) {
            if (selected.contains(member.identity)) continue;
            const auto found = memberSymbols.find(member.identity);
            if (found == memberSymbols.end()) continue;
            std::size_t gain = 0;
            double weightedGain = 0.0;
            for (const auto& symbol : found->second) {
                if (!uncovered.contains(symbol)) continue;
                ++gain;
                const auto demand = demands.find(symbol);
                if (demand != demands.end()) weightedGain += demand->second.summary.aggregatePriority;
            }
            if (gain > bestGain || (gain == bestGain && weightedGain > bestWeightedGain) ||
                (gain == bestGain && weightedGain == bestWeightedGain && best != nullptr && member.identity < best->identity)) {
                best = &member; bestGain = gain; bestWeightedGain = weightedGain;
            }
        }
        if (best == nullptr || bestGain == 0) break;
        selected.insert(best->identity);
        out.minimizedArtifacts.push_back(best->identity);
        const auto& symbols = memberSymbols[best->identity];
        for (const auto& symbol : symbols) uncovered.erase(symbol);
    }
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
