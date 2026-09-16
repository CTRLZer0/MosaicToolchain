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
        add("mosaic-projection-v2");
        add(domain);
    }

    void add(std::string_view value) {
        addU64(value.size());
        for (const unsigned char byte : value) {
            a_ ^= byte;
            a_ *= 1099511628211ULL;
            b_ ^= static_cast<std::uint64_t>(byte) + 0x9e3779b97f4a7c15ULL;
            b_ *= 14029467366897019727ULL;
        }
    }
    void add(bool value) { mix(value ? 1U : 0U); }
    void add(std::uint64_t value) { addU64(value); }
    void add(ReferenceKind value) { add(static_cast<std::uint64_t>(value)); }

    [[nodiscard]] std::array<std::uint64_t, 2> words() const noexcept { return {a_, b_}; }
    std::string finish() const {
        std::ostringstream text;
        text << std::hex << std::setfill('0') << std::setw(16) << a_
             << std::setw(16) << b_;
        return text.str();
    }

private:
    void addU64(std::uint64_t value) {
        for (unsigned index = 0; index < 8; ++index) {
            const auto byte = static_cast<unsigned char>(value >> (index * 8U));
            a_ ^= byte;
            a_ *= 1099511628211ULL;
            b_ ^= static_cast<std::uint64_t>(byte) + 0x9e3779b97f4a7c15ULL;
            b_ *= 14029467366897019727ULL;
        }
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

template <class T, class Encode>
void addCanonicalDigests(StableFingerprint& target, std::string_view domain,
                         const std::vector<T>& values, Encode encode) {
    std::vector<std::array<std::uint64_t, 2>> digests;
    digests.reserve(values.size());
    for (const auto& value : values) {
        StableFingerprint item(domain);
        encode(item, value);
        digests.push_back(item.words());
    }
    std::sort(digests.begin(), digests.end());
    target.add(static_cast<std::uint64_t>(digests.size()));
    for (const auto& digest : digests) {
        target.add(digest[0]);
        target.add(digest[1]);
    }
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

        addCanonicalDigests(closure, "dependency-record", image->dependencies,
                            [](StableFingerprint& fp, const Dependency& dependency) {
            fp.add(dependency.name);
            fp.add(dependency.weak);
        });

        addCanonicalDigests(symbols, "import-record", image->imports,
                            [](StableFingerprint& fp, const SymbolImport& symbol) {
            fp.add(symbol.name);
            fp.add(symbol.provider);
            fp.add(symbol.weak);
            fp.add(static_cast<std::uint64_t>(symbol.referenceCount));
            fp.add(symbol.runtimeHits);
        });
        addCanonicalDigests(symbols, "export-record", image->exports,
                            [](StableFingerprint& fp, const SymbolExport& symbol) {
            fp.add(symbol.name);
        });

        references.add(image->referencesComplete);
        std::vector<std::array<std::uint64_t, 2>> referenceDigests;
        referenceDigests.reserve(imageReferenceCount(*image));
        for (std::size_t referenceIndex = 0; referenceIndex < imageReferenceCount(*image); ++referenceIndex) {
            const auto edge = imageReferenceAt(*image, referenceIndex);
            StableFingerprint item("reference-record");
            item.add(edge.from);
            item.add(edge.to);
            item.add(edge.kind);
            item.add(static_cast<std::uint64_t>(edge.count));
            item.add(edge.dynamicDispatch);
            referenceDigests.push_back(item.words());
        }
        std::sort(referenceDigests.begin(), referenceDigests.end());
        references.add(static_cast<std::uint64_t>(referenceDigests.size()));
        for (const auto& digest : referenceDigests) { references.add(digest[0]); references.add(digest[1]); }

        addCanonicalDigests(types, "type-relation-record", image->typeRelations,
                            [](StableFingerprint& fp, const TypeRelation& relation) {
            fp.add(relation.type);
            fp.add(relation.supertype);
            fp.add(relation.interfaceRelation);
        });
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
