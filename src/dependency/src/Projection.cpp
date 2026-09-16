#include <mosaic/dependency/Projection.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string_view>
#include <tuple>
#include <vector>

namespace mosaic::dependency {
namespace {

class StableFingerprint {
public:
    explicit StableFingerprint(std::string_view domain) {
        add("mosaic-projection-v1");
        add(domain);
    }

    void add(std::string_view value) {
        addU64(value.size());
        for (const unsigned char byte : value) mix(byte);
    }
    void add(bool value) { mix(value ? 1U : 0U); }
    void add(std::uint64_t value) { addU64(value); }
    void add(ReferenceKind value) { add(static_cast<std::uint64_t>(value)); }

    std::string finish() const {
        std::ostringstream text;
        text << std::hex << std::setfill('0') << std::setw(16) << a_
             << std::setw(16) << b_;
        return text.str();
    }

private:
    void addU64(std::uint64_t value) {
        for (unsigned index = 0; index < 8; ++index)
            mix(static_cast<unsigned char>(value >> (index * 8U)));
    }
    void mix(unsigned char byte) {
        a_ ^= byte;
        a_ *= 1099511628211ULL;
        b_ ^= static_cast<std::uint64_t>(byte) + 0x9e3779b97f4a7c15ULL;
        b_ *= 14029467366897019727ULL;
    }

    std::uint64_t a_ = 1469598103934665603ULL;
    std::uint64_t b_ = 1099511628211ULL;
};

template <class T, class Key>
std::vector<const T*> canonical(const std::vector<T>& values, Key key) {
    std::vector<const T*> result;
    result.reserve(values.size());
    for (const auto& value : values) result.push_back(&value);
    std::sort(result.begin(), result.end(), [&](const T* lhs, const T* rhs) {
        return key(*lhs) < key(*rhs);
    });
    return result;
}

void addImageIdentity(StableFingerprint& fp, const Image& image) {
    fp.add(image.identity);
}

}  // namespace

core::Status buildProjectionKeys(const InspectionReport& report, ProjectionKeys& out) {
    out = {};
    StableFingerprint closure("closure");
    StableFingerprint symbols("symbols");
    StableFingerprint references("references");
    StableFingerprint types("types");

    closure.add(report.images.empty() ? std::string_view{} : std::string_view(report.images.front().identity));

    auto images = canonical(report.images, [](const Image& image) { return std::string_view(image.identity); });
    for (const Image* image : images) {
        addImageIdentity(closure, *image);
        addImageIdentity(symbols, *image);
        addImageIdentity(references, *image);
        addImageIdentity(types, *image);

        auto dependencies = canonical(image->dependencies, [](const Dependency& dependency) {
            return std::pair{std::string_view(dependency.name), dependency.weak};
        });
        closure.add(static_cast<std::uint64_t>(dependencies.size()));
        for (const auto* dependency : dependencies) {
            closure.add(dependency->name);
            closure.add(dependency->weak);
        }

        auto imports = canonical(image->imports, [](const SymbolImport& symbol) {
            return std::tuple{std::string_view(symbol.name), std::string_view(symbol.provider), symbol.weak,
                              symbol.referenceCount, symbol.runtimeHits};
        });
        symbols.add(static_cast<std::uint64_t>(imports.size()));
        for (const auto* symbol : imports) {
            symbols.add(symbol->name);
            symbols.add(symbol->provider);
            symbols.add(symbol->weak);
            symbols.add(static_cast<std::uint64_t>(symbol->referenceCount));
            symbols.add(symbol->runtimeHits);
        }
        auto exports = canonical(image->exports, [](const SymbolExport& symbol) { return std::string_view(symbol.name); });
        symbols.add(static_cast<std::uint64_t>(exports.size()));
        for (const auto* symbol : exports) symbols.add(symbol->name);

        references.add(image->referencesComplete);
        auto edges = canonical(image->references, [](const ReferenceEdge& edge) {
            return std::tuple{std::string_view(edge.from), std::string_view(edge.to),
                              static_cast<int>(edge.kind), edge.count, edge.dynamicDispatch};
        });
        references.add(static_cast<std::uint64_t>(edges.size()));
        for (const auto* edge : edges) {
            references.add(edge->from);
            references.add(edge->to);
            references.add(edge->kind);
            references.add(static_cast<std::uint64_t>(edge->count));
            references.add(edge->dynamicDispatch);
        }

        auto relations = canonical(image->typeRelations, [](const TypeRelation& relation) {
            return std::tuple{std::string_view(relation.type), std::string_view(relation.supertype),
                              relation.interfaceRelation};
        });
        types.add(static_cast<std::uint64_t>(relations.size()));
        for (const auto* relation : relations) {
            types.add(relation->type);
            types.add(relation->supertype);
            types.add(relation->interfaceRelation);
        }
        std::vector<std::string_view> instantiated;
        instantiated.reserve(image->instantiatedTypes.size());
        for (const auto& type : image->instantiatedTypes) instantiated.emplace_back(type);
        std::sort(instantiated.begin(), instantiated.end());
        instantiated.erase(std::unique(instantiated.begin(), instantiated.end()), instantiated.end());
        types.add(static_cast<std::uint64_t>(instantiated.size()));
        for (const auto type : instantiated) types.add(type);
    }

    out.closure = closure.finish();
    out.symbols = symbols.finish();
    out.references = references.finish();
    out.types = types.finish();
    StableFingerprint planning("planning");
    planning.add(out.closure);
    planning.add(out.symbols);
    planning.add(out.references);
    planning.add(out.types);
    out.planning = planning.finish();
    return core::Status::ok();
}

}  // namespace mosaic::dependency
