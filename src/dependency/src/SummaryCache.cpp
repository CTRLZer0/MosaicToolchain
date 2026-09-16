#include <mosaic/dependency/SummaryCache.h>

#include "ContentFingerprint.h"

#include <algorithm>
#include <bit>
#include <array>
#include <chrono>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <system_error>
#include <vector>
#include <zlib.h>

namespace mosaic::dependency {
namespace {
constexpr std::array<char, 8> kMagic{{'M','D','S','U','M','0','0','9'}};
constexpr std::array<char, 8> kImageMagic{{'M','D','I','M','G','0','0','4'}};
constexpr std::array<char, 8> kInputMagic{{'M','D','I','N','P','0','0','1'}};
constexpr std::array<char, 8> kFingerprintMagic{{'M','D','F','P','0','0','0','2'}};
constexpr std::array<char, 8> kAnalysisMagic{{'M','D','P','L','A','N','0','3'}};
constexpr std::array<char, 8> kStateMagic{{'M','D','S','T','A','T','0','5'}};
constexpr std::array<char, 8> kGraphMagic{{'M','D','G','R','A','F','0','1'}};
constexpr std::array<char, 8> kDonorMagic{{'M','D','O','N','R','0','0','2'}};
constexpr std::string_view kSalt = "mosaic-dependency-summary-v7-image-summaries-v1";
constexpr std::uint32_t kMaximumCollection = 16U * 1024U * 1024U;
constexpr std::uint32_t kMaximumString = 64U * 1024U * 1024U;
constexpr std::uint32_t kMaximumSymbolStorage = 1024U * 1024U * 1024U;

core::Status invalid(std::string message) {
    return core::Status::error(core::StatusCode::InvalidFormat, std::move(message));
}
core::Status ioError(std::string message) {
    return core::Status::error(core::StatusCode::InternalError, std::move(message));
}

class Writer {
public:
    explicit Writer(const std::filesystem::path& path) {
        output_ = gzopen(path.string().c_str(), "wb6");
        opened_ = output_ != nullptr;
        if (output_ != nullptr) (void)gzbuffer(output_, 256U * 1024U);
    }
    ~Writer() { (void)close(); }
    bool good() const { return opened_ && ok_; }
    bool close() {
        if (output_ != nullptr) {
            const int status = gzclose(output_);
            output_ = nullptr;
            if (status != Z_OK) ok_ = false;
        }
        return good();
    }
    void bytes(const char* data, std::size_t size) {
        while (ok_ && size != 0) {
            const unsigned chunk = static_cast<unsigned>(std::min<std::size_t>(size, 1U << 30U));
            const int written = gzwrite(output_, data, chunk);
            if (written != static_cast<int>(chunk)) { ok_ = false; break; }
            data += chunk; size -= chunk;
        }
    }
    void u8(std::uint8_t value) { const char byte = static_cast<char>(value); bytes(&byte, 1); }
    void u32(std::uint32_t value) {
        std::array<char, 4> raw{};
        for (unsigned i = 0; i < raw.size(); ++i)
            raw[i] = static_cast<char>(value >> (i * 8U));
        bytes(raw.data(), raw.size());
    }
    void u64(std::uint64_t value) {
        std::array<char, 8> raw{};
        for (unsigned i = 0; i < raw.size(); ++i)
            raw[i] = static_cast<char>(value >> (i * 8U));
        bytes(raw.data(), raw.size());
    }
    void boolean(bool value) { u8(value ? 1U : 0U); }
    void string(std::string_view value) { u32(static_cast<std::uint32_t>(value.size())); bytes(value.data(), value.size()); }
    template<class T> void count(const T& value) { u32(static_cast<std::uint32_t>(value.size())); }
private:
    gzFile output_ = nullptr;
    bool opened_ = false;
    bool ok_ = true;
};

class Reader {
public:
    explicit Reader(const std::filesystem::path& path) {
        input_ = gzopen(path.string().c_str(), "rb");
        opened_ = input_ != nullptr;
        if (input_ != nullptr) (void)gzbuffer(input_, 256U * 1024U);
    }
    ~Reader() { if (input_ != nullptr) (void)gzclose(input_); }
    bool good() const { return opened_ && ok_; }
    bool bytes(char* data, std::size_t size) {
        while (ok_ && size != 0) {
            const unsigned chunk = static_cast<unsigned>(std::min<std::size_t>(size, 1U << 30U));
            const int got = gzread(input_, data, chunk);
            if (got != static_cast<int>(chunk)) { ok_ = false; return false; }
            data += chunk; size -= chunk;
        }
        return ok_;
    }
    bool u8(std::uint8_t& value) { char c=0; if(!bytes(&c,1))return false; value=static_cast<std::uint8_t>(c);return true; }
    bool u32(std::uint32_t& value) {
        std::array<unsigned char, 4> raw{};
        if (!bytes(reinterpret_cast<char*>(raw.data()), raw.size())) return false;
        value = static_cast<std::uint32_t>(raw[0]) |
                (static_cast<std::uint32_t>(raw[1]) << 8U) |
                (static_cast<std::uint32_t>(raw[2]) << 16U) |
                (static_cast<std::uint32_t>(raw[3]) << 24U);
        return true;
    }
    bool u64(std::uint64_t& value) {
        std::array<unsigned char, 8> raw{};
        if (!bytes(reinterpret_cast<char*>(raw.data()), raw.size())) return false;
        value = 0;
        for (unsigned i = 0; i < raw.size(); ++i)
            value |= static_cast<std::uint64_t>(raw[i]) << (i * 8U);
        return true;
    }
    bool boolean(bool& value) { std::uint8_t b=0; if(!u8(b)||b>1)return false; value=b!=0; return true; }
    bool string(std::string& value, std::uint32_t maximum = kMaximumString) { std::uint32_t n=0;if(!u32(n)||n>maximum)return false; value.resize(n); return n==0 || bytes(value.data(),n); }
    bool count(std::uint32_t& value) { return u32(value) && value <= kMaximumCollection; }
private:
    gzFile input_ = nullptr;
    bool opened_ = false;
    bool ok_ = true;
};

void writeVersion(Writer& w, const Version& v) { w.u32(v.major); w.u32(v.minor); w.u32(v.patch); }
bool readVersion(Reader& r, Version& v) { return r.u32(v.major)&&r.u32(v.minor)&&r.u32(v.patch); }
void writeSourceVersion(Writer& w, const SourceVersion& v) { w.u32(v.major);w.u32(v.minor);w.u32(v.patch);w.u32(v.build);w.u32(v.revision); }
bool readSourceVersion(Reader& r, SourceVersion& v) { return r.u32(v.major)&&r.u32(v.minor)&&r.u32(v.patch)&&r.u32(v.build)&&r.u32(v.revision); }

template<class T, class Write> void writeOptional(Writer& w, const std::optional<T>& v, Write fn) { w.boolean(v.has_value()); if(v) fn(w,*v); }
template<class T, class Read> bool readOptional(Reader& r, std::optional<T>& v, Read fn) { bool present=false;if(!r.boolean(present))return false;if(!present){v.reset();return true;}T item{};if(!fn(r,item))return false;v=std::move(item);return true; }

void writeBuild(Writer& w, const BuildMetadata& b) {
    writeOptional<std::uint32_t>(w,b.platformIdentifier,[](Writer& x,const auto& v){x.u32(v);});
    writeOptional<Version>(w,b.minimumOS,writeVersion); writeOptional<Version>(w,b.sdk,writeVersion);
    writeOptional<SourceVersion>(w,b.source,writeSourceVersion); w.count(b.tools);
    for(const auto& t:b.tools){w.u32(t.identifier);writeVersion(w,t.version);}
    w.count(b.variants);
    for(const auto& v:b.variants){
        w.u32(v.platformIdentifier);writeVersion(w,v.minimumOS);writeVersion(w,v.sdk);w.count(v.tools);
        for(const auto& t:v.tools){w.u32(t.identifier);writeVersion(w,t.version);}
    }
}
bool readBuild(Reader& r, BuildMetadata& b) {
    if(!readOptional<std::uint32_t>(r,b.platformIdentifier,[](Reader& x,auto& v){return x.u32(v);})||
       !readOptional<Version>(r,b.minimumOS,readVersion)||!readOptional<Version>(r,b.sdk,readVersion)||
       !readOptional<SourceVersion>(r,b.source,readSourceVersion)) return false;
    std::uint32_t n=0;if(!r.count(n))return false;b.tools.resize(n);
    for(auto& t:b.tools)if(!r.u32(t.identifier)||!readVersion(r,t.version))return false;
    if(!r.count(n))return false;b.variants.resize(n);
    for(auto& v:b.variants){
        if(!r.u32(v.platformIdentifier)||!readVersion(r,v.minimumOS)||!readVersion(r,v.sdk)||!r.count(n))return false;
        v.tools.resize(n);
        for(auto& t:v.tools)if(!r.u32(t.identifier)||!readVersion(r,t.version))return false;
    }
    return true;
}

void writeImage(Writer& w, const Image& image, bool includeReferences = true) {
    w.string(image.path.string()); w.string(image.identity); w.u8(static_cast<std::uint8_t>(image.target.format));
    w.u8(static_cast<std::uint8_t>(image.target.platform)); w.u8(static_cast<std::uint8_t>(image.target.architecture));
    w.count(image.dependencies); for(const auto& d:image.dependencies){w.string(d.name);w.boolean(d.weak);}
    w.count(image.dependencySearchPaths); for(const auto& path:image.dependencySearchPaths)w.string(path);
    w.count(image.imports); for(const auto& s:image.imports){w.string(s.name);w.string(s.provider);w.boolean(s.weak);w.u32(s.referenceCount);w.u64(s.runtimeHits);}
    w.count(image.exports); for(const auto& s:image.exports)w.string(s.name);
    const auto referenceCount = includeReferences ? imageReferenceCount(image) : 0U;
    w.u32(static_cast<std::uint32_t>(referenceCount));
    if (includeReferences) {
        for (std::size_t index = 0; index < referenceCount; ++index) {
            const auto e = imageReferenceAt(image, index);
            w.string(e.from);w.string(e.to);w.u8(static_cast<std::uint8_t>(e.kind));w.u32(e.count);w.boolean(e.dynamicDispatch);
        }
    }
    w.boolean(image.referencesComplete);
    w.count(image.typeRelations); for(const auto& rel:image.typeRelations){w.string(rel.type);w.string(rel.supertype);w.boolean(rel.interfaceRelation);}
    w.count(image.instantiatedTypes); for(const auto& type:image.instantiatedTypes)w.string(type);
    writeBuild(w,image.build); w.boolean(image.importsComplete); w.string(image.importDiagnostic);
}

bool readImage(Reader& r, Image& image) {
    std::string path;std::uint8_t format=0,platform=0,arch=0;
    if(!r.string(path)||!r.string(image.identity)||!r.u8(format)||!r.u8(platform)||!r.u8(arch))return false;
    image.path=path; image.target={static_cast<BinaryFormat>(format),static_cast<Platform>(platform),static_cast<Architecture>(arch)};
    std::uint32_t n=0;if(!r.count(n))return false;image.dependencies.resize(n);for(auto& d:image.dependencies)if(!r.string(d.name)||!r.boolean(d.weak))return false;
    if(!r.count(n))return false;image.dependencySearchPaths.resize(n);for(auto& path:image.dependencySearchPaths)if(!r.string(path))return false;
    if(!r.count(n))return false;image.imports.resize(n);for(auto& s:image.imports)if(!r.string(s.name)||!r.string(s.provider)||!r.boolean(s.weak)||!r.u32(s.referenceCount)||!r.u64(s.runtimeHits))return false;
    if(!r.count(n))return false;image.exports.resize(n);for(auto& s:image.exports)if(!r.string(s.name))return false;
    if(!r.count(n))return false;image.references.resize(n);for(auto& e:image.references){std::uint8_t kind=0;if(!r.string(e.from)||!r.string(e.to)||!r.u8(kind)||!r.u32(e.count)||!r.boolean(e.dynamicDispatch))return false;e.kind=static_cast<ReferenceKind>(kind);}
    if(!r.boolean(image.referencesComplete))return false;
    if(!r.count(n))return false;image.typeRelations.resize(n);for(auto& rel:image.typeRelations)if(!r.string(rel.type)||!r.string(rel.supertype)||!r.boolean(rel.interfaceRelation))return false;
    if(!r.count(n))return false;image.instantiatedTypes.resize(n);for(auto& type:image.instantiatedTypes)if(!r.string(type))return false;
    return readBuild(r,image.build) && r.boolean(image.importsComplete) && r.string(image.importDiagnostic);
}

void writeU32Vector(Writer& w, const std::vector<std::uint32_t>& values);
bool readU32Vector(Reader& r, std::vector<std::uint32_t>& values);

void writeCompactImageReferences(Writer& w, const Image& image) {
    CompactImageReferences built;
    const CompactImageReferences* compact = &image.compactReferences;
    if (compact->edges.empty() && !image.references.empty()) {
        buildCompactImageReferences(image.references, built);
        compact = &built;
    }
    w.string(compact->symbolStorage);
    writeU32Vector(w, compact->symbolOffsets);
    w.count(compact->edges);
    constexpr std::size_t kPackedReferenceBytes = 16U;
    std::vector<char> raw(compact->edges.size() * kPackedReferenceBytes, 0);
    const auto putU32 = [&](std::size_t offset, std::uint32_t value) {
        for (unsigned byte = 0; byte < 4U; ++byte) raw[offset + byte] = static_cast<char>(value >> (byte * 8U));
    };
    for (std::size_t i = 0; i < compact->edges.size(); ++i) {
        const auto& edge = compact->edges[i];
        const auto base = i * kPackedReferenceBytes;
        putU32(base, edge.from); putU32(base + 4U, edge.to); putU32(base + 8U, edge.count);
        raw[base + 12U] = static_cast<char>(edge.kind);
        raw[base + 13U] = edge.dynamicDispatch ? 1 : 0;
    }
    if (!raw.empty()) w.bytes(raw.data(), raw.size());
}

bool readCompactImageReferences(Reader& r, CompactImageReferences& compact) {
    compact = {};
    if (!r.string(compact.symbolStorage, kMaximumSymbolStorage) || !readU32Vector(r, compact.symbolOffsets)) return false;
    std::uint32_t edgeCount = 0;
    if (!r.count(edgeCount)) return false;
    const auto symbolCount = compact.symbolCount();
    if (compact.symbolOffsets.empty()) {
        if (!compact.symbolStorage.empty() || edgeCount != 0U) return false;
    } else {
        if (compact.symbolOffsets.front() != 0U || compact.symbolOffsets.back() != compact.symbolStorage.size() ||
            !std::is_sorted(compact.symbolOffsets.begin(), compact.symbolOffsets.end())) return false;
    }
    constexpr std::size_t kPackedReferenceBytes = 16U;
    std::vector<unsigned char> raw(static_cast<std::size_t>(edgeCount) * kPackedReferenceBytes);
    if (!raw.empty() && !r.bytes(reinterpret_cast<char*>(raw.data()), raw.size())) return false;
    compact.edges.resize(edgeCount);
    const auto getU32 = [&](std::size_t offset) {
        return static_cast<std::uint32_t>(raw[offset]) |
               (static_cast<std::uint32_t>(raw[offset + 1U]) << 8U) |
               (static_cast<std::uint32_t>(raw[offset + 2U]) << 16U) |
               (static_cast<std::uint32_t>(raw[offset + 3U]) << 24U);
    };
    for (std::size_t i = 0; i < compact.edges.size(); ++i) {
        const auto base = i * kPackedReferenceBytes;
        auto& edge = compact.edges[i];
        edge.from = getU32(base); edge.to = getU32(base + 4U); edge.count = getU32(base + 8U);
        const auto kind = raw[base + 12U]; const auto dynamic = raw[base + 13U];
        if (kind > static_cast<std::uint8_t>(ReferenceKind::Resource) || dynamic > 1U ||
            raw[base + 14U] != 0U || raw[base + 15U] != 0U ||
            edge.from >= symbolCount || edge.to >= symbolCount) return false;
        edge.kind = static_cast<ReferenceKind>(kind); edge.dynamicDispatch = dynamic != 0U;
    }
    return true;
}

core::Status serializeImage(const std::filesystem::path& path, const Image& image) {
    Writer w(path);if(!w.good())return ioError("cannot create dependency image cache entry");
    w.bytes(kImageMagic.data(),kImageMagic.size());writeImage(w,image,false);writeCompactImageReferences(w,image);
    return w.close()?core::Status::ok():ioError("failed writing dependency image cache entry");
}
core::Status deserializeImage(const std::filesystem::path& path, Image& image, bool materializeReferenceStrings) {
    Reader r(path);if(!r.good())return core::Status::error(core::StatusCode::NotFound,"dependency image cache entry not found");
    std::array<char,8> magic{};if(!r.bytes(magic.data(),magic.size())||magic!=kImageMagic)return invalid("dependency image cache schema mismatch");
    image={};if(!readImage(r,image)||!readCompactImageReferences(r,image.compactReferences))return invalid("dependency image cache body is malformed");
    if (materializeReferenceStrings) materializeImageReferences(image);
    return core::Status::ok();
}

core::Status serialize(const std::filesystem::path& path, const InspectionReport& report) {
    Writer w(path); if(!w.good()) return ioError("cannot create dependency summary cache entry");
    w.bytes(kMagic.data(),kMagic.size());w.string(report.backend);w.string(report.root.string());w.count(report.images);
    for(const auto& image:report.images)writeImage(w,image);w.count(report.failures);
    for(const auto& f:report.failures){w.string(f.path.string());w.string(f.message);}
    w.count(report.inputs);
    for(const auto& input:report.inputs){w.string(input.path.string());w.u8(static_cast<std::uint8_t>(input.kind));}
    return w.close()?core::Status::ok():ioError("failed writing dependency summary cache entry");
}
core::Status deserialize(const std::filesystem::path& path, InspectionReport& report) {
    Reader r(path);if(!r.good())return core::Status::error(core::StatusCode::NotFound,"dependency summary cache entry not found");
    std::array<char,8> magic{};if(!r.bytes(magic.data(),magic.size())||magic!=kMagic)return invalid("dependency summary cache schema mismatch");
    report={};std::string root;if(!r.string(report.backend)||!r.string(root))return invalid("dependency summary cache header is truncated");report.root=root;
    std::uint32_t n=0;if(!r.count(n))return invalid("dependency summary cache image count is invalid");report.images.resize(n);for(auto& image:report.images)if(!readImage(r,image))return invalid("dependency summary cache image is malformed");
    if(!r.count(n))return invalid("dependency summary cache failure count is invalid");report.failures.resize(n);for(auto& f:report.failures){std::string p;if(!r.string(p)||!r.string(f.message))return invalid("dependency summary cache failure is malformed");f.path=p;}
    if(!r.count(n))return invalid("dependency summary cache input count is invalid");report.inputs.resize(n);for(auto& input:report.inputs){std::string p;std::uint8_t kind=0;if(!r.string(p)||!r.u8(kind)||kind>static_cast<std::uint8_t>(InputObservationKind::MissingFile))return invalid("dependency summary cache input is malformed");input.path=p;input.kind=static_cast<InputObservationKind>(kind);}
    return core::Status::ok();
}

void writeStrings(Writer& w, const std::vector<std::string>& values) {
    w.count(values); for (const auto& value : values) w.string(value);
}
bool readStrings(Reader& r, std::vector<std::string>& values) {
    std::uint32_t n=0; if(!r.count(n))return false; values.resize(n);
    for(auto& value:values) if(!r.string(value))return false; return true;
}

void writeU32Vector(Writer& w, const std::vector<std::uint32_t>& values) {
    w.count(values);
    if (values.empty()) return;
    if constexpr (std::endian::native == std::endian::little) {
        w.bytes(reinterpret_cast<const char*>(values.data()), values.size() * sizeof(std::uint32_t));
    } else {
        std::vector<char> raw(values.size() * sizeof(std::uint32_t));
        for (std::size_t i = 0; i < values.size(); ++i)
            for (unsigned byte = 0; byte < 4U; ++byte)
                raw[i * 4U + byte] = static_cast<char>(values[i] >> (byte * 8U));
        w.bytes(raw.data(), raw.size());
    }
}
bool readU32Vector(Reader& r, std::vector<std::uint32_t>& values) {
    std::uint32_t count = 0;
    if (!r.count(count)) return false;
    values.resize(count);
    if (values.empty()) return true;
    if constexpr (std::endian::native == std::endian::little) {
        return r.bytes(reinterpret_cast<char*>(values.data()), values.size() * sizeof(std::uint32_t));
    } else {
        std::vector<unsigned char> raw(values.size() * sizeof(std::uint32_t));
        if (!r.bytes(reinterpret_cast<char*>(raw.data()), raw.size())) return false;
        for (std::size_t i = 0; i < values.size(); ++i) {
            values[i] = static_cast<std::uint32_t>(raw[i * 4U]) |
                        (static_cast<std::uint32_t>(raw[i * 4U + 1U]) << 8U) |
                        (static_cast<std::uint32_t>(raw[i * 4U + 2U]) << 16U) |
                        (static_cast<std::uint32_t>(raw[i * 4U + 3U]) << 24U);
        }
        return true;
    }
}

void writeCombinedSummaryBody(Writer& w, const CombinedSummaryIndex& index) {
    w.count(index.images);
    for(const auto& image:index.images){w.string(image.identity);w.u64(static_cast<std::uint64_t>(image.depth));w.boolean(image.reachable);}
    w.count(index.demands);
    for(const auto& d:index.demands){
        w.string(d.symbol);writeStrings(w,d.consumers);writeStrings(w,d.declaredProviders);writeStrings(w,d.providers);w.u64(d.staticReferences);w.u64(d.runtimeHits);
        w.u64(static_cast<std::uint64_t>(d.minimumDepth));w.boolean(d.weakOnly);w.boolean(d.unresolved);w.boolean(d.ambiguousProvider);
        w.boolean(d.runtimeSupported);w.boolean(d.actionable);w.boolean(d.directlyReachableFromEntry);w.u64(static_cast<std::uint64_t>(d.directEntryDepth));
        w.boolean(d.reachableFromEntry);w.u64(static_cast<std::uint64_t>(d.entryDepth));w.string(d.family);w.u64(d.familyRuntimeHits);
        w.u64(std::bit_cast<std::uint64_t>(d.priority));
    }
}

bool readCombinedSummaryBody(Reader& r, CombinedSummaryIndex& index) {
    index={};std::uint32_t n=0;if(!r.count(n))return false;index.images.resize(n);
    for(auto& image:index.images){std::uint64_t depth=0;if(!r.string(image.identity)||!r.u64(depth)||!r.boolean(image.reachable))return false;image.depth=static_cast<std::size_t>(depth);}
    if(!r.count(n))return false;index.demands.resize(n);
    for(auto& d:index.demands){std::uint64_t minimumDepth=0,directDepth=0,entryDepth=0,priority=0;
        if(!r.string(d.symbol)||!readStrings(r,d.consumers)||!readStrings(r,d.declaredProviders)||!readStrings(r,d.providers)||!r.u64(d.staticReferences)||!r.u64(d.runtimeHits)||
           !r.u64(minimumDepth)||!r.boolean(d.weakOnly)||!r.boolean(d.unresolved)||!r.boolean(d.ambiguousProvider)||!r.boolean(d.runtimeSupported)||
           !r.boolean(d.actionable)||!r.boolean(d.directlyReachableFromEntry)||!r.u64(directDepth)||!r.boolean(d.reachableFromEntry)||!r.u64(entryDepth)||
           !r.string(d.family)||!r.u64(d.familyRuntimeHits)||!r.u64(priority))return false;
        d.minimumDepth=static_cast<std::size_t>(minimumDepth);d.directEntryDepth=static_cast<std::size_t>(directDepth);d.entryDepth=static_cast<std::size_t>(entryDepth);d.priority=std::bit_cast<double>(priority);
    }
    return true;
}

core::Status serializeAnalysis(const std::filesystem::path& path, const CombinedSummaryIndex& index) {
    Writer w(path); if(!w.good())return ioError("cannot create dependency analysis cache entry");
    w.bytes(kAnalysisMagic.data(),kAnalysisMagic.size());writeCombinedSummaryBody(w,index);
    return w.close()?core::Status::ok():ioError("failed writing dependency analysis cache entry");
}

core::Status deserializeAnalysis(const std::filesystem::path& path, CombinedSummaryIndex& index) {
    Reader r(path);if(!r.good())return core::Status::error(core::StatusCode::NotFound,"dependency analysis cache entry not found");
    std::array<char,8> magic{};if(!r.bytes(magic.data(),magic.size())||magic!=kAnalysisMagic)return invalid("dependency analysis cache schema mismatch");
    if(!readCombinedSummaryBody(r,index))return invalid("dependency analysis cache body is malformed");
    return core::Status::ok();
}

void writeCompactSymbols(Writer& w, const CompactReferenceIndex& index) {
    if (!index.symbols.empty()) {
        std::size_t bytes = 0U;
        for (const auto& symbol : index.symbols) bytes += symbol.size();
        std::string storage;
        storage.reserve(bytes);
        std::vector<std::uint32_t> offsets;
        offsets.reserve(index.symbols.size() + 1U);
        offsets.push_back(0U);
        for (const auto& symbol : index.symbols) {
            storage.append(symbol);
            offsets.push_back(static_cast<std::uint32_t>(storage.size()));
        }
        w.string(storage);
        writeU32Vector(w, offsets);
        return;
    }
    w.string(index.symbolStorage);
    writeU32Vector(w, index.symbolOffsets);
}

bool validCompactReferenceIndex(const CompactReferenceIndex& index) {
    const auto count = index.symbolCount();
    if (!index.symbols.empty()) {
        if (!index.symbolStorage.empty() || !index.symbolOffsets.empty()) return false;
        if (!std::is_sorted(index.symbols.begin(), index.symbols.end()) ||
            std::adjacent_find(index.symbols.begin(), index.symbols.end()) != index.symbols.end())
            return false;
    } else if (!index.symbolOffsets.empty()) {
        if (index.symbolOffsets.front() != 0U ||
            index.symbolOffsets.back() != index.symbolStorage.size() ||
            !std::is_sorted(index.symbolOffsets.begin(), index.symbolOffsets.end())) return false;
        for (std::size_t i = 1; i < count; ++i)
            if (!(index.symbol(static_cast<CompactReferenceIndex::SymbolID>(i - 1U)) <
                  index.symbol(static_cast<CompactReferenceIndex::SymbolID>(i)))) return false;
    } else if (!index.symbolStorage.empty()) {
        return false;
    }
    if (count == 0U)
        return index.forwardOffsets.empty() && index.forwardTargets.empty() &&
               index.reverseOffsets.empty() && index.reverseTargets.empty();
    if (index.forwardOffsets.size() != count + 1U ||
        index.reverseOffsets.size() != count + 1U ||
        index.forwardOffsets.front() != 0U || index.reverseOffsets.front() != 0U ||
        index.forwardOffsets.back() != index.forwardTargets.size() ||
        index.reverseOffsets.back() != index.reverseTargets.size()) return false;
    if (!std::is_sorted(index.forwardOffsets.begin(), index.forwardOffsets.end()) ||
        !std::is_sorted(index.reverseOffsets.begin(), index.reverseOffsets.end())) return false;
    for (const auto target : index.forwardTargets) if (target >= count) return false;
    for (const auto target : index.reverseTargets) if (target >= count) return false;
    return true;
}

void rebuildLoadedState(IncrementalDemandState& state) {
    state.referenceEdges = state.referenceIndex.forwardTargets.size();
    rebuildIncrementalIndexes(state, false);
}

std::filesystem::path graphCachePath(const std::filesystem::path& directory, std::string_view key) {
    return directory / "graphs" / (std::string(key) + ".mdgraph");
}

core::Status graphFingerprint(const CompactReferenceIndex& index, std::string& out) {
    if (!validCompactReferenceIndex(index))
        return invalid("dependency compact reference index cannot be fingerprinted");
    std::size_t symbolBytes = 0U;
    for (std::size_t i = 0; i < index.symbolCount(); ++i) symbolBytes += index.symbol(static_cast<CompactReferenceIndex::SymbolID>(i)).size();
    const std::size_t vectorWords = index.forwardOffsets.size() + index.forwardTargets.size() +
                                    index.reverseOffsets.size() + index.reverseTargets.size();
    std::vector<std::byte> bytes;
    bytes.reserve(symbolBytes + index.symbolCount() * 4U + vectorWords * 4U + 32U);
    const auto appendU32 = [&](std::uint32_t value) {
        for (unsigned shift = 0; shift < 32U; shift += 8U)
            bytes.push_back(static_cast<std::byte>((value >> shift) & 0xffU));
    };
    const auto appendVector = [&](const auto& values) {
        appendU32(static_cast<std::uint32_t>(values.size()));
        for (const auto value : values) appendU32(static_cast<std::uint32_t>(value));
    };
    appendU32(static_cast<std::uint32_t>(index.symbolCount()));
    for (std::size_t i = 0; i < index.symbolCount(); ++i) {
        const auto symbol = index.symbol(static_cast<CompactReferenceIndex::SymbolID>(i));
        appendU32(static_cast<std::uint32_t>(symbol.size()));
        for (const unsigned char byte : symbol) bytes.push_back(static_cast<std::byte>(byte));
    }
    appendVector(index.forwardOffsets);
    appendVector(index.forwardTargets);
    appendVector(index.reverseOffsets);
    appendVector(index.reverseTargets);
    return detail::fingerprintBytes({}, bytes, "mosaic-reference-graph-v1", false, out);
}

const CompactReferenceIndex* normalizedGraphForState(const IncrementalDemandState& state,
                                                     IncrementalDemandState& normalized) {
    const CompactReferenceIndex* compact = &state.referenceIndex;
    if (!state.forwardReferences.empty() &&
        (!validCompactReferenceIndex(*compact) || compact->forwardTargets.empty())) {
        normalized = state;
        rebuildIncrementalIndexes(normalized, true);
        compact = &normalized.referenceIndex;
    }
    return compact;
}

bool sameWitness(const ArtifactWitness& lhs, const ArtifactWitness& rhs);
core::Status fileWitness(const std::filesystem::path& path, ArtifactWitness& out);
std::filesystem::path normalizedAbsolutePath(const std::filesystem::path& path);
std::filesystem::path fingerprintRecordPath(const std::filesystem::path& directory,
                                            const std::filesystem::path& artifact);
core::Status writeFingerprintRecord(const std::filesystem::path& path,
                                    std::string_view artifactPath,
                                    const ArtifactWitness& witness, std::string_view key);
core::Status lookupContentKeyWitness(const std::filesystem::path& directory,
                                     const std::filesystem::path& artifact,
                                     const ArtifactWitness& current, std::string& out,
                                     bool& hit, SummaryCacheStats* stats);

core::Status serializeGraph(const std::filesystem::path& path,
                            const CompactReferenceIndex& graph,
                            std::string_view graphKey) {
    Writer w(path); if (!w.good()) return ioError("cannot create dependency graph cache entry");
    w.bytes(kGraphMagic.data(), kGraphMagic.size());
    w.string(graphKey);
    writeCompactSymbols(w, graph);
    writeU32Vector(w, graph.forwardOffsets);
    writeU32Vector(w, graph.forwardTargets);
    writeU32Vector(w, graph.reverseOffsets);
    writeU32Vector(w, graph.reverseTargets);
    return w.close() ? core::Status::ok() : ioError("failed writing dependency graph cache entry");
}

core::Status deserializeGraph(const std::filesystem::path& path,
                              std::string_view expectedKey,
                              CompactReferenceIndex& graph,
                              bool verifyFingerprint) {
    Reader r(path);
    if (!r.good()) return core::Status::error(core::StatusCode::NotFound, "dependency graph cache entry not found");
    std::array<char, 8> magic{};
    std::string storedKey;
    graph = {};
    if (!r.bytes(magic.data(), magic.size()) || magic != kGraphMagic || !r.string(storedKey) ||
        storedKey != expectedKey || !r.string(graph.symbolStorage, kMaximumSymbolStorage) ||
        !readU32Vector(r, graph.symbolOffsets) || !readU32Vector(r, graph.forwardOffsets) ||
        !readU32Vector(r, graph.forwardTargets) || !readU32Vector(r, graph.reverseOffsets) ||
        !readU32Vector(r, graph.reverseTargets) || !validCompactReferenceIndex(graph))
        return invalid("dependency graph cache entry is malformed");
    if (verifyFingerprint) {
        std::string actualKey;
        auto status = graphFingerprint(graph, actualKey);
        if (!status || actualKey != expectedKey)
            return invalid("dependency graph cache fingerprint mismatch");
    }
    return core::Status::ok();
}

core::Status ensureGraphStored(const std::filesystem::path& directory,
                               const IncrementalDemandState& state,
                               std::string& graphKey,
                               SummaryCacheStats* stats) {
    IncrementalDemandState normalized;
    const auto* graph = normalizedGraphForState(state, normalized);
    if (!validCompactReferenceIndex(*graph))
        return invalid("dependency compact reference index cannot be serialized");
    auto status = graphFingerprint(*graph, graphKey);
    if (!status) return status;
    const auto finalPath = graphCachePath(directory, graphKey);
    std::error_code ec;
    if (std::filesystem::is_regular_file(finalPath, ec) && !ec) {
        if (stats) ++stats->graphHits;
        return core::Status::ok();
    }
    ec.clear();
    std::filesystem::create_directories(finalPath.parent_path(), ec);
    if (ec) return ioError("cannot create dependency graph cache directory");
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto temp = finalPath.string() + ".tmp." + std::to_string(stamp);
    status = serializeGraph(temp, *graph, graphKey);
    if (!status) { std::filesystem::remove(temp, ec); return status; }
    std::filesystem::rename(temp, finalPath, ec);
    if (ec) {
        ec.clear();
        if (std::filesystem::is_regular_file(finalPath, ec) && !ec) {
            std::filesystem::remove(temp, ec);
            if (stats) ++stats->graphHits;
            return core::Status::ok();
        }
        std::filesystem::remove(temp, ec);
        return ioError("cannot publish dependency graph cache entry");
    }
    ArtifactWitness publishedWitness;
    if (fileWitness(finalPath, publishedWitness)) {
        (void)writeFingerprintRecord(fingerprintRecordPath(directory, finalPath),
                                     normalizedAbsolutePath(finalPath).generic_string(),
                                     publishedWitness, graphKey);
    }
    if (stats) ++stats->graphStores;
    return core::Status::ok();
}

core::Status loadSharedGraph(const std::filesystem::path& directory,
                             std::string_view graphKey,
                             CompactReferenceIndex& graph,
                             SummaryCacheStats* stats) {
    const auto path = graphCachePath(directory, graphKey);
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || ec) {
        if (stats) ++stats->graphMisses;
        return core::Status::error(core::StatusCode::NotFound, "dependency graph cache entry not found");
    }

    for (unsigned attempt = 0; attempt < 2U; ++attempt) {
        ArtifactWitness before;
        auto status = fileWitness(path, before);
        if (!status) break;

        std::string witnessedKey;
        bool witnessHit = false;
        status = lookupContentKeyWitness(directory, path, before, witnessedKey, witnessHit, nullptr);
        if (!status) break;
        witnessHit = witnessHit && witnessedKey == graphKey;

        status = deserializeGraph(path, graphKey, graph, !witnessHit);
        if (!status) break;

        ArtifactWitness after;
        status = fileWitness(path, after);
        if (!status) break;
        if (!sameWitness(before, after)) continue;

        if (!witnessHit) {
            status = writeFingerprintRecord(fingerprintRecordPath(directory, path),
                                            normalizedAbsolutePath(path).generic_string(),
                                            after, graphKey);
            if (!status) break;
        }
        if (stats) ++stats->graphHits;
        return core::Status::ok();
    }

    std::filesystem::remove(path, ec);
    std::filesystem::remove(fingerprintRecordPath(directory, path), ec);
    if (stats) ++stats->graphMisses;
    return invalid("dependency graph cache validation failed");
}

core::Status serializeState(const std::filesystem::path& path,
                            const IncrementalDemandState& state,
                            std::string_view graphKey) {
    Writer w(path); if (!w.good()) return ioError("cannot create dependency incremental state cache entry");
    w.bytes(kStateMagic.data(), kStateMagic.size());
    writeCombinedSummaryBody(w, state.index);
    w.boolean(state.priorityOrderDirty);
    w.string(graphKey);
    return w.close() ? core::Status::ok() : ioError("failed writing dependency incremental state cache entry");
}

core::Status deserializeState(const std::filesystem::path& path,
                              const std::filesystem::path& directory,
                              IncrementalDemandState& state,
                              SummaryCacheStats* stats) {
    Reader r(path);
    if (!r.good()) return core::Status::error(core::StatusCode::NotFound, "dependency incremental state cache entry not found");
    std::array<char, 8> magic{};
    std::string graphKey;
    state = {};
    if (!r.bytes(magic.data(), magic.size()) || magic != kStateMagic ||
        !readCombinedSummaryBody(r, state.index) || !r.boolean(state.priorityOrderDirty) ||
        !r.string(graphKey))
        return invalid("dependency incremental state cache body is malformed");
    auto status = loadSharedGraph(directory, graphKey, state.referenceIndex, stats);
    if (!status) return status;
    rebuildLoadedState(state);
    return core::Status::ok();
}

std::string queryFingerprint(std::string_view query) {
    std::uint64_t a=1469598103934665603ULL,b=1099511628211ULL;
    auto mix=[&](unsigned char byte){a^=byte;a*=1099511628211ULL;b^=static_cast<std::uint64_t>(byte)+0x9e3779b97f4a7c15ULL;b*=14029467366897019727ULL;};
    constexpr std::string_view salt="mosaic-analysis-query-v2";for(unsigned char c:salt)mix(c);for(unsigned char c:query)mix(c);
    std::ostringstream text;text<<std::hex<<std::setfill('0')<<std::setw(16)<<a<<std::setw(16)<<b;return text.str();
}

std::filesystem::path cachePath(const std::filesystem::path& directory, std::string_view key) { return directory/(std::string(key)+".mdsum"); }
std::filesystem::path imageCachePath(const std::filesystem::path& directory, std::string_view artifactKey, std::string_view queryKey) {
    return directory/"images"/(std::string(artifactKey)+"."+queryFingerprint(queryKey)+".mdimage");
}
std::filesystem::path analysisCachePath(const std::filesystem::path& directory, std::string_view artifactKey, std::string_view queryKey) {
    return directory/(std::string(artifactKey)+"."+queryFingerprint(queryKey)+".mdplan");
}
std::filesystem::path stateCachePath(const std::filesystem::path& directory, std::string_view artifactKey, std::string_view queryKey) {
    return directory/(std::string(artifactKey)+"."+queryFingerprint(queryKey)+".mdstate");
}
std::filesystem::path semanticStateCachePath(const std::filesystem::path& directory, std::string_view semanticKey, std::string_view queryKey) {
    return directory/"semantic"/(std::string(semanticKey)+"."+queryFingerprint(queryKey)+".mdstate");
}
std::filesystem::path inputManifestPath(const std::filesystem::path& directory, std::string_view artifactKey) {
    return directory/(std::string(artifactKey)+".mddeps");
}
std::filesystem::path donorIndexCachePath(const std::filesystem::path& directory, std::string_view corpusKey) {
    return directory/"donors"/(std::string(corpusKey)+".mdonor");
}
std::filesystem::path donorShardCachePath(const std::filesystem::path& directory, std::string_view artifactKey) {
    return directory/"donors"/"shards"/(std::string(artifactKey)+".mdonor");
}

core::Status serializeDonorIndex(const std::filesystem::path& path, const DonorIndex& index) {
    Writer w(path); if (!w.good()) return ioError("cannot create donor index cache entry");
    w.bytes(kDonorMagic.data(), kDonorMagic.size());
    w.count(index.images);
    for (const auto& image : index.images) {
        w.string(image.artifact); w.string(image.image); w.string(image.path.string()); w.u64(image.artifactBytes);
        w.count(image.api); for (const auto& token : image.api) w.string(token);
        w.count(image.exactSymbols); for (const auto& symbol : image.exactSymbols) w.string(symbol);
    }
    std::vector<std::string_view> tokens; tokens.reserve(index.postings.size());
    for (const auto& [token, _] : index.postings) tokens.emplace_back(token);
    std::sort(tokens.begin(), tokens.end());
    w.count(tokens);
    for (const auto token : tokens) {
        w.string(token);
        const auto& ids = index.postings.at(std::string(token));
        w.count(ids);
        for (const auto id : ids) w.u32(id);
    }
    w.u64(index.postingEntries);
    return w.close() ? core::Status::ok() : ioError("failed writing donor index cache entry");
}

core::Status deserializeDonorIndex(const std::filesystem::path& path, DonorIndex& index) {
    Reader r(path); if (!r.good()) return core::Status::error(core::StatusCode::NotFound, "donor index cache entry not found");
    std::array<char,8> magic{}; std::uint32_t count=0;
    if (!r.bytes(magic.data(),magic.size()) || magic != kDonorMagic || !r.count(count))
        return invalid("donor index cache body is malformed");
    index={}; index.images.resize(count);
    for (auto& image : index.images) {
        std::string pathText;
        if (!r.string(image.artifact)||!r.string(image.image)||!r.string(pathText)||!r.u64(image.artifactBytes))
            return invalid("donor image cache body is malformed");
        image.path=pathText;
        std::uint32_t n=0; if(!r.count(n)) return invalid("donor api cache body is malformed"); image.api.resize(n);
        for(auto& token:image.api) if(!r.string(token)) return invalid("donor api token is malformed");
        if(!r.count(n)) return invalid("donor exact-symbol cache body is malformed"); image.exactSymbols.resize(n);
        for(auto& symbol:image.exactSymbols) if(!r.string(symbol)) return invalid("donor exact symbol is malformed");
    }
    if(!r.count(count)) return invalid("donor postings cache body is malformed");
    index.postings.reserve(count);
    for(std::uint32_t i=0;i<count;++i){ std::string token; std::vector<std::uint32_t> ids;
        std::uint32_t n=0;
        if(!r.string(token)||!r.count(n)) return invalid("donor posting is malformed");
        ids.resize(n);
        for(auto& id:ids) if(!r.u32(id)||id>=index.images.size()) return invalid("donor posting image id is invalid");
        index.postings.emplace(std::move(token),std::move(ids));
    }
    std::uint64_t entries=0; if(!r.u64(entries)) return invalid("donor posting count is malformed");
    index.postingEntries=static_cast<std::size_t>(entries);
    return core::Status::ok();
}

std::filesystem::path normalizedAbsolutePath(const std::filesystem::path& path) {
    std::error_code ec;
    auto absolute = std::filesystem::absolute(path, ec);
    return (ec ? path : absolute).lexically_normal();
}

bool sameWitness(const ArtifactWitness& lhs, const ArtifactWitness& rhs) {
    return lhs.size == rhs.size && lhs.writeTime == rhs.writeTime;
}

core::Status fileWitness(const std::filesystem::path& path, ArtifactWitness& out) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || ec)
        return core::Status::error(core::StatusCode::NotFound, "dependency artifact is not a regular file");
    const auto size = std::filesystem::file_size(path, ec);
    if (ec) return ioError("cannot read dependency artifact size");
    const auto time = std::filesystem::last_write_time(path, ec);
    if (ec) return ioError("cannot read dependency artifact timestamp");
    out.size = static_cast<std::uint64_t>(size);
    out.writeTime = static_cast<std::int64_t>(time.time_since_epoch().count());
    return core::Status::ok();
}

std::filesystem::path fingerprintRecordPath(const std::filesystem::path& directory,
                                            const std::filesystem::path& artifact) {
    const auto normalized = normalizedAbsolutePath(artifact).generic_string();
    return directory/"fingerprints"/(queryFingerprint(std::string("artifact-path\n")+normalized)+".mdfp");
}

bool readFingerprintRecord(const std::filesystem::path& path, std::string& artifactPath,
                           ArtifactWitness& witness, std::string& key) {
    Reader r(path);
    std::array<char,8> magic{};
    std::uint64_t writeBits=0;
    if(!r.good()||!r.bytes(magic.data(),magic.size())||magic!=kFingerprintMagic||
       !r.string(artifactPath)||!r.u64(witness.size)||!r.u64(writeBits)||!r.string(key)) return false;
    witness.writeTime=std::bit_cast<std::int64_t>(writeBits);
    return true;
}

core::Status writeFingerprintRecord(const std::filesystem::path& path, std::string_view artifactPath,
                                    const ArtifactWitness& witness, std::string_view key) {
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(),ec);
    if(ec)return ioError("cannot create dependency fingerprint cache directory");
    const auto stamp=std::chrono::steady_clock::now().time_since_epoch().count();
    const auto temp=path.string()+".tmp."+std::to_string(stamp);
    Writer w(temp);
    if(!w.good())return ioError("cannot create dependency fingerprint record");
    w.bytes(kFingerprintMagic.data(),kFingerprintMagic.size());
    w.string(artifactPath);w.u64(witness.size);w.u64(std::bit_cast<std::uint64_t>(witness.writeTime));w.string(key);
    if(!w.close()){std::filesystem::remove(temp,ec);return ioError("cannot write dependency fingerprint record");}
    std::filesystem::remove(path,ec);ec.clear();std::filesystem::rename(temp,path,ec);
    if(ec){std::filesystem::remove(temp,ec);return ioError("cannot publish dependency fingerprint record");}
    return core::Status::ok();
}

core::Status lookupContentKeyWitness(const std::filesystem::path& directory,
                                          const std::filesystem::path& artifact,
                                          const ArtifactWitness& current,
                                          std::string& out, bool& hit,
                                          SummaryCacheStats* stats) {
    hit=false;
    const auto normalized=normalizedAbsolutePath(artifact);
    const auto recordPath=fingerprintRecordPath(directory,normalized);
    std::string recordedPath,recordedKey;ArtifactWitness recorded;
    if(readFingerprintRecord(recordPath,recordedPath,recorded,recordedKey)&&
       recordedPath==normalized.generic_string()&&sameWitness(current,recorded)) {
        std::error_code ec;
        const auto artifactTime=std::filesystem::last_write_time(normalized,ec);
        if(!ec){
            const auto recordTime=std::filesystem::last_write_time(recordPath,ec);
            if(!ec&&artifactTime<recordTime){
                hit=true;out=std::move(recordedKey);
                if(stats)++stats->fingerprintMetadataHits;
            }
        }
    }
    return core::Status::ok();
}

core::Status resolveContentKeyFast(const std::filesystem::path& directory,
                                   const std::filesystem::path& artifact, std::string& out,
                                   bool& metadataHit, SummaryCacheStats* stats,
                                   ArtifactWitness* provenWitness = nullptr) {
    metadataHit=false;
    const auto normalized=normalizedAbsolutePath(artifact);
    ArtifactWitness current;auto status=fileWitness(normalized,current);if(!status)return status;
    status=lookupContentKeyWitness(directory,normalized,current,out,metadataHit,stats);
    if(!status)return status;
    if(metadataHit){if(provenWitness)*provenWitness=current;return status;}
    for(unsigned attempt=0;attempt<2;++attempt){
        ArtifactWitness before;status=fileWitness(normalized,before);if(!status)return status;
        status=SummaryCache::contentKey(normalized,out);if(!status)return status;
        if(stats){++stats->fingerprintHashes;stats->fingerprintBytes+=before.size;}
        ArtifactWitness after;status=fileWitness(normalized,after);if(!status)return status;
        if(!sameWitness(before,after))continue;
        status=writeFingerprintRecord(fingerprintRecordPath(directory,normalized),
                                      normalized.generic_string(),after,out);
        if(status&&provenWitness)*provenWitness=after;
        return status;
    }
    return ioError("dependency artifact changed while fingerprinting");
}

struct InputManifestRecord {
    InputObservationKind kind=InputObservationKind::File;
    std::filesystem::path path;
    std::string contentKey;
};

core::Status writeInputManifest(const std::filesystem::path& path,
                                const std::filesystem::path& cacheDirectory,
                                std::string_view artifactKey, const InspectionReport& report,
                                SummaryCacheStats* stats) {
    std::vector<InputObservation> inputs=report.inputs;
    if(inputs.empty()&&!report.root.empty())inputs.push_back({report.root,InputObservationKind::File});
    for(auto& input:inputs)input.path=normalizedAbsolutePath(input.path);
    std::sort(inputs.begin(),inputs.end(),[](const auto& lhs,const auto& rhs){
        if(lhs.path!=rhs.path)return lhs.path.generic_string()<rhs.path.generic_string();
        return static_cast<int>(lhs.kind)<static_cast<int>(rhs.kind);
    });
    inputs.erase(std::unique(inputs.begin(),inputs.end(),[](const auto& lhs,const auto& rhs){return lhs.path==rhs.path&&lhs.kind==rhs.kind;}),inputs.end());
    const auto root=normalizedAbsolutePath(report.root);
    std::vector<InputManifestRecord> records;records.reserve(inputs.size());
    for(const auto& input:inputs){
        InputManifestRecord record;record.kind=input.kind;record.path=input.path;
        if(input.kind==InputObservationKind::File){
            if(input.path==root&&!artifactKey.empty())record.contentKey=artifactKey;
            else{bool metadataHit=false;auto status=resolveContentKeyFast(cacheDirectory,input.path,record.contentKey,metadataHit,stats);if(!status)return status;}
        }else{
            std::error_code ec;if(std::filesystem::is_regular_file(input.path,ec)&&!ec)return ioError("observed missing dependency appeared while caching inspection");
        }
        records.push_back(std::move(record));
    }
    Writer w(path);if(!w.good())return ioError("cannot create dependency input manifest");
    w.bytes(kInputMagic.data(),kInputMagic.size());w.count(records);
    for(const auto& record:records){w.u8(static_cast<std::uint8_t>(record.kind));w.string(record.path.string());w.string(record.contentKey);}
    return w.close()?core::Status::ok():ioError("failed writing dependency input manifest");
}

core::Status validateInputManifest(const std::filesystem::path& path,
                                   const std::filesystem::path& cacheDirectory,
                                   std::string_view artifactKey, bool& valid,
                                   SummaryCacheStats* stats) {
    valid=false;std::error_code ec;if(!std::filesystem::is_regular_file(path,ec)||ec){if(stats)++stats->inputValidationMisses;return core::Status::ok();}
    Reader r(path);std::array<char,8> magic{};std::uint32_t count=0;
    if(!r.good()||!r.bytes(magic.data(),magic.size())||magic!=kInputMagic||!r.count(count)){if(stats)++stats->inputValidationMisses;return core::Status::ok();}
    for(std::uint32_t i=0;i<count;++i){
        std::uint8_t rawKind=0;std::string pathText,expectedKey;
        if(!r.u8(rawKind)||rawKind>static_cast<std::uint8_t>(InputObservationKind::MissingFile)||!r.string(pathText)||!r.string(expectedKey)){if(stats)++stats->inputValidationMisses;return core::Status::ok();}
        const auto kind=static_cast<InputObservationKind>(rawKind);const std::filesystem::path inputPath(pathText);
        if(kind==InputObservationKind::MissingFile){
            ec.clear();if(std::filesystem::is_regular_file(inputPath,ec)&&!ec){if(stats)++stats->inputValidationMisses;return core::Status::ok();}
            continue;
        }
        if(expectedKey==artifactKey)continue;
        std::string currentKey;bool metadataHit=false;auto status=resolveContentKeyFast(cacheDirectory,inputPath,currentKey,metadataHit,stats);
        if(!status||currentKey!=expectedKey){if(stats)++stats->inputValidationMisses;return core::Status::ok();}
    }
    valid=true;if(stats)++stats->inputValidationHits;return core::Status::ok();
}
}


SummaryCache::SummaryCache(std::filesystem::path directory) : directory_(std::move(directory)) {}

core::Status SummaryCache::contentKey(const std::filesystem::path& artifact, std::string& out) {
    return detail::fingerprintArtifact(artifact, kSalt, true, out, nullptr);
}

core::Status SummaryCache::contentKey(const std::filesystem::path& artifact,
                                      std::span<const std::byte> bytes, std::string& out) {
    return detail::fingerprintBytes(artifact, bytes, kSalt, true, out);
}

core::Status SummaryCache::witnessArtifact(const std::filesystem::path& artifact,
                                           ArtifactWitness& out) const {
    return fileWitness(normalizedAbsolutePath(artifact), out);
}

core::Status SummaryCache::lookupContentKey(const std::filesystem::path& artifact,
                                            const ArtifactWitness& witness,
                                            std::string& out, bool& hit,
                                            SummaryCacheStats* stats) const {
    return lookupContentKeyWitness(directory_, artifact, witness, out, hit, stats);
}

core::Status SummaryCache::resolveContentKeyFromBytes(
    const std::filesystem::path& artifact, const ArtifactWitness& witness,
    std::span<const std::byte> bytes, std::string& out,
    SummaryCacheStats* stats) const {
    const auto normalized = normalizedAbsolutePath(artifact);
    if (bytes.size() != witness.size)
        return ioError("dependency artifact size changed while snapshotting");
    ArtifactWitness current;
    auto status = fileWitness(normalized, current);
    if (!status) return status;
    if (!sameWitness(current, witness))
        return ioError("dependency artifact changed while snapshotting");
    status = contentKey(normalized, bytes, out);
    if (!status) return status;
    if (stats) { ++stats->fingerprintHashes; stats->fingerprintBytes += bytes.size(); }
    ArtifactWitness after;
    status = fileWitness(normalized, after);
    if (!status) return status;
    if (!sameWitness(after, witness))
        return ioError("dependency artifact changed while snapshotting");
    return writeFingerprintRecord(fingerprintRecordPath(directory_, normalized),
                                  normalized.generic_string(), after, out);
}

core::Status SummaryCache::resolveContentKey(const std::filesystem::path& artifact, std::string& out,
                                                  bool& metadataHit, SummaryCacheStats* stats,
                                                  ArtifactWitness* provenWitness) const {
    return resolveContentKeyFast(directory_, artifact, out, metadataHit, stats, provenWitness);
}

core::Status SummaryCache::load(const std::filesystem::path& artifact, InspectionReport& report, bool& hit, SummaryCacheStats* stats) const {
    std::string key;bool metadataHit=false;auto status=resolveContentKey(artifact,key,metadataHit,stats);if(!status)return status;
    return loadByKey(key, report, hit, stats);
}

core::Status SummaryCache::loadByKey(std::string_view artifactKey, InspectionReport& report, bool& hit, SummaryCacheStats* stats) const {
    hit=false;const auto path=cachePath(directory_,artifactKey);std::error_code ec;
    if(!std::filesystem::is_regular_file(path,ec)){if(stats)++stats->misses;return core::Status::ok();}
    bool inputsValid=false;auto status=validateInputManifest(inputManifestPath(directory_,artifactKey),directory_,artifactKey,inputsValid,stats);
    if(!status)return status;if(!inputsValid){if(stats)++stats->misses;return core::Status::ok();}
    status=deserialize(path,report);if(!status){std::filesystem::remove(path,ec);if(stats)++stats->misses;return core::Status::ok();}
    hit=true;if(stats)++stats->hits;std::filesystem::last_write_time(path,std::filesystem::file_time_type::clock::now(),ec);return core::Status::ok();
}

core::Status SummaryCache::store(const std::filesystem::path& artifact, const InspectionReport& report, SummaryCacheStats* stats) const {
    std::string key;bool metadataHit=false;auto status=resolveContentKey(artifact,key,metadataHit,stats);if(!status)return status;
    return storeByKey(key, report, stats);
}

core::Status SummaryCache::storeByKey(std::string_view artifactKey, const InspectionReport& report, SummaryCacheStats* stats) const {
    std::error_code ec;std::filesystem::create_directories(directory_,ec);if(ec)return ioError("cannot create dependency summary cache directory");
    const auto finalPath=cachePath(directory_,artifactKey);const auto manifestPath=inputManifestPath(directory_,artifactKey);
    const auto stamp=std::chrono::steady_clock::now().time_since_epoch().count();const auto temp=finalPath.string()+".tmp."+std::to_string(stamp);const auto manifestTemp=manifestPath.string()+".tmp."+std::to_string(stamp);
    auto status=writeInputManifest(manifestTemp,directory_,artifactKey,report,stats);if(!status){std::filesystem::remove(manifestTemp,ec);return status;}
    status=serialize(temp,report);if(!status){std::filesystem::remove(temp,ec);std::filesystem::remove(manifestTemp,ec);return status;}
    std::filesystem::remove(finalPath,ec);ec.clear();std::filesystem::rename(temp,finalPath,ec);if(ec){std::filesystem::remove(temp,ec);std::filesystem::remove(manifestTemp,ec);return ioError("cannot publish dependency summary cache entry");}
    std::filesystem::remove(manifestPath,ec);ec.clear();std::filesystem::rename(manifestTemp,manifestPath,ec);if(ec){std::filesystem::remove(manifestTemp,ec);std::filesystem::remove(finalPath,ec);return ioError("cannot publish dependency input manifest");}
    if(stats)++stats->stores;return core::Status::ok();
}

core::Status SummaryCache::storeInputsByKey(std::string_view artifactKey, const InspectionReport& report,
                                             SummaryCacheStats* stats) const {
    std::error_code ec;
    std::filesystem::create_directories(directory_, ec);
    if (ec) return ioError("cannot create dependency summary cache directory");
    const auto finalPath = inputManifestPath(directory_, artifactKey);
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto temp = finalPath.string() + ".tmp." + std::to_string(stamp);
    auto status = writeInputManifest(temp, directory_, artifactKey, report, stats);
    if (!status) { std::filesystem::remove(temp, ec); return status; }
    std::filesystem::remove(finalPath, ec); ec.clear();
    std::filesystem::rename(temp, finalPath, ec);
    if (ec) { std::filesystem::remove(temp, ec); return ioError("cannot publish dependency input manifest"); }
    return core::Status::ok();
}

core::Status SummaryCache::loadImage(const std::filesystem::path& artifact, std::string_view queryKey,
                                         Image& image, bool& hit, SummaryCacheStats* stats,
                                         bool materializeReferenceStrings) const {
    std::string key;bool metadataHit=false;auto status=resolveContentKey(artifact,key,metadataHit,stats);if(!status)return status;
    return loadImageByKey(key,queryKey,image,hit,stats,materializeReferenceStrings);
}

core::Status SummaryCache::storeImage(const std::filesystem::path& artifact, std::string_view queryKey,
                                      const Image& image, SummaryCacheStats* stats) const {
    std::string key;bool metadataHit=false;auto status=resolveContentKey(artifact,key,metadataHit,stats);if(!status)return status;
    return storeImageByKey(key,queryKey,image,stats);
}

core::Status SummaryCache::loadImageByKey(std::string_view artifactKey, std::string_view queryKey,
                                              Image& image, bool& hit, SummaryCacheStats* stats,
                                              bool materializeReferenceStrings) const {
    hit=false;const auto path=imageCachePath(directory_,artifactKey,queryKey);std::error_code ec;
    if(!std::filesystem::is_regular_file(path,ec)){if(stats)++stats->imageMisses;return core::Status::ok();}
    auto status=deserializeImage(path,image,materializeReferenceStrings);
    if(!status){std::filesystem::remove(path,ec);if(stats)++stats->imageMisses;return core::Status::ok();}
    hit=true;if(stats)++stats->imageHits;std::filesystem::last_write_time(path,std::filesystem::file_time_type::clock::now(),ec);return core::Status::ok();
}

core::Status SummaryCache::storeImageByKey(std::string_view artifactKey, std::string_view queryKey,
                                               const Image& image, SummaryCacheStats* stats) const {
    std::error_code ec;const auto finalPath=imageCachePath(directory_,artifactKey,queryKey);
    std::filesystem::create_directories(finalPath.parent_path(),ec);if(ec)return ioError("cannot create dependency image cache directory");
    const auto stamp=std::chrono::steady_clock::now().time_since_epoch().count();const auto temp=finalPath.string()+".tmp."+std::to_string(stamp);
    auto status=serializeImage(temp,image);if(!status){std::filesystem::remove(temp,ec);return status;}
    std::filesystem::remove(finalPath,ec);ec.clear();std::filesystem::rename(temp,finalPath,ec);
    if(ec){std::filesystem::remove(temp,ec);return ioError("cannot publish dependency image cache entry");}
    if(stats)++stats->imageStores;return core::Status::ok();
}

core::Status SummaryCache::loadAnalysis(const std::filesystem::path& artifact, std::string_view queryKey,
                                            CombinedSummaryIndex& index, bool& hit, SummaryCacheStats* stats) const {
    std::string key;bool metadataHit=false;auto status=resolveContentKey(artifact,key,metadataHit,stats);if(!status)return status;
    return loadAnalysisByKey(key, queryKey, index, hit, stats);
}

core::Status SummaryCache::loadAnalysisByKey(std::string_view artifactKey, std::string_view queryKey,
                                                 CombinedSummaryIndex& index, bool& hit, SummaryCacheStats* stats) const {
    hit=false;const auto path=analysisCachePath(directory_,artifactKey,queryKey);std::error_code ec;
    if(!std::filesystem::is_regular_file(path,ec)){if(stats)++stats->analysisMisses;return core::Status::ok();}
    bool inputsValid=false;auto status=validateInputManifest(inputManifestPath(directory_,artifactKey),directory_,artifactKey,inputsValid,stats);
    if(!status)return status;if(!inputsValid){if(stats)++stats->analysisMisses;return core::Status::ok();}
    status=deserializeAnalysis(path,index);if(!status){std::filesystem::remove(path,ec);if(stats)++stats->analysisMisses;return core::Status::ok();}
    hit=true;if(stats)++stats->analysisHits;std::filesystem::last_write_time(path,std::filesystem::file_time_type::clock::now(),ec);return core::Status::ok();
}

core::Status SummaryCache::storeAnalysis(const std::filesystem::path& artifact, std::string_view queryKey,
                                             const CombinedSummaryIndex& index, SummaryCacheStats* stats) const {
    std::string key;bool metadataHit=false;auto status=resolveContentKey(artifact,key,metadataHit,stats);if(!status)return status;
    return storeAnalysisByKey(key, queryKey, index, stats);
}

core::Status SummaryCache::storeAnalysisByKey(std::string_view artifactKey, std::string_view queryKey,
                                                  const CombinedSummaryIndex& index, SummaryCacheStats* stats) const {
    std::error_code ec;std::filesystem::create_directories(directory_,ec);if(ec)return ioError("cannot create dependency summary cache directory");
    const auto finalPath=analysisCachePath(directory_,artifactKey,queryKey);const auto stamp=std::chrono::steady_clock::now().time_since_epoch().count();const auto temp=finalPath.string()+".tmp."+std::to_string(stamp);
    auto status=serializeAnalysis(temp,index);if(!status){std::filesystem::remove(temp,ec);return status;}std::filesystem::remove(finalPath,ec);ec.clear();std::filesystem::rename(temp,finalPath,ec);if(ec){std::filesystem::remove(temp,ec);return ioError("cannot publish dependency analysis cache entry");}if(stats)++stats->analysisStores;return core::Status::ok();
}

core::Status SummaryCache::loadState(const std::filesystem::path& artifact, std::string_view queryKey,
                                     IncrementalDemandState& state, bool& hit, SummaryCacheStats* stats) const {
    std::string key;bool metadataHit=false;auto status=resolveContentKey(artifact,key,metadataHit,stats);if(!status)return status;
    return loadStateByKey(key,queryKey,state,hit,stats);
}

core::Status publishStateAlias(const std::filesystem::path& source,
                                  const std::filesystem::path& finalPath) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(source, ec) || ec)
        return core::Status::error(core::StatusCode::NotFound,
                                   "source dependency state cache entry is missing");
    std::filesystem::create_directories(finalPath.parent_path(), ec);
    if (ec) return ioError("cannot create dependency state alias directory");
    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto temp = std::filesystem::path(finalPath.string() + ".tmp.alias." + std::to_string(stamp));
    std::filesystem::remove(temp, ec); ec.clear();
    std::filesystem::create_hard_link(source, temp, ec);
    if (ec) {
        ec.clear();
        std::filesystem::copy_file(source, temp, std::filesystem::copy_options::overwrite_existing, ec);
        if (ec) { std::filesystem::remove(temp, ec); return ioError("cannot clone dependency state cache entry"); }
    }
    std::filesystem::remove(finalPath, ec); ec.clear();
    std::filesystem::rename(temp, finalPath, ec);
    if (ec) { std::filesystem::remove(temp, ec); return ioError("cannot publish dependency state alias"); }
    return core::Status::ok();
}

core::Status SummaryCache::storeState(const std::filesystem::path& artifact, std::string_view queryKey,
                                      const IncrementalDemandState& state, SummaryCacheStats* stats) const {
    std::string key;bool metadataHit=false;auto status=resolveContentKey(artifact,key,metadataHit,stats);if(!status)return status;
    return storeStateByKey(key,queryKey,state,stats);
}

core::Status SummaryCache::loadStateByKey(std::string_view artifactKey, std::string_view queryKey,
                                          IncrementalDemandState& state, bool& hit, SummaryCacheStats* stats) const {
    hit=false;const auto path=stateCachePath(directory_,artifactKey,queryKey);std::error_code ec;
    if(!std::filesystem::is_regular_file(path,ec)){if(stats)++stats->stateMisses;return core::Status::ok();}
    bool inputsValid=false;auto status=validateInputManifest(inputManifestPath(directory_,artifactKey),directory_,artifactKey,inputsValid,stats);
    if(!status)return status;if(!inputsValid){if(stats)++stats->stateMisses;return core::Status::ok();}
    status=deserializeState(path,directory_,state,stats);if(!status){std::filesystem::remove(path,ec);if(stats)++stats->stateMisses;return core::Status::ok();}
    hit=true;if(stats)++stats->stateHits;std::filesystem::last_write_time(path,std::filesystem::file_time_type::clock::now(),ec);return core::Status::ok();
}

core::Status SummaryCache::storeStateByKey(std::string_view artifactKey, std::string_view queryKey,
                                           const IncrementalDemandState& state, SummaryCacheStats* stats) const {
    std::error_code ec;std::filesystem::create_directories(directory_,ec);if(ec)return ioError("cannot create dependency summary cache directory");
    const auto finalPath=stateCachePath(directory_,artifactKey,queryKey);const auto stamp=std::chrono::steady_clock::now().time_since_epoch().count();const auto temp=finalPath.string()+".tmp."+std::to_string(stamp);
    std::string graphKey;auto status=ensureGraphStored(directory_,state,graphKey,stats);if(!status)return status;
    status=serializeState(temp,state,graphKey);if(!status){std::filesystem::remove(temp,ec);return status;}
    std::filesystem::remove(finalPath,ec);ec.clear();std::filesystem::rename(temp,finalPath,ec);if(ec){std::filesystem::remove(temp,ec);return ioError("cannot publish dependency incremental state cache entry");}
    if(stats)++stats->stateStores;return core::Status::ok();
}

core::Status SummaryCache::loadSemanticState(std::string_view semanticKey, std::string_view queryKey,
                                                  IncrementalDemandState& state, bool& hit, SummaryCacheStats* stats) const {
    hit=false;const auto path=semanticStateCachePath(directory_,semanticKey,queryKey);std::error_code ec;
    if(!std::filesystem::is_regular_file(path,ec)){if(stats)++stats->semanticStateMisses;return core::Status::ok();}
    auto status=deserializeState(path,directory_,state,stats);
    if(!status){std::filesystem::remove(path,ec);if(stats)++stats->semanticStateMisses;return core::Status::ok();}
    hit=true;if(stats)++stats->semanticStateHits;std::filesystem::last_write_time(path,std::filesystem::file_time_type::clock::now(),ec);return core::Status::ok();
}

core::Status SummaryCache::storeSemanticState(std::string_view semanticKey, std::string_view queryKey,
                                                   const IncrementalDemandState& state, SummaryCacheStats* stats) const {
    std::error_code ec;const auto finalPath=semanticStateCachePath(directory_,semanticKey,queryKey);
    std::filesystem::create_directories(finalPath.parent_path(),ec);if(ec)return ioError("cannot create semantic dependency state cache directory");
    const auto stamp=std::chrono::steady_clock::now().time_since_epoch().count();const auto temp=finalPath.string()+".tmp."+std::to_string(stamp);
    std::string graphKey;auto status=ensureGraphStored(directory_,state,graphKey,stats);if(!status)return status;
    status=serializeState(temp,state,graphKey);if(!status){std::filesystem::remove(temp,ec);return status;}
    std::filesystem::remove(finalPath,ec);ec.clear();std::filesystem::rename(temp,finalPath,ec);
    if(ec){std::filesystem::remove(temp,ec);return ioError("cannot publish semantic dependency state cache entry");}
    if(stats)++stats->semanticStateStores;return core::Status::ok();
}

core::Status SummaryCache::linkSemanticStateFromArtifact(std::string_view artifactKey,
                                                          std::string_view semanticKey,
                                                          std::string_view queryKey,
                                                          SummaryCacheStats* stats) const {
    auto status = publishStateAlias(stateCachePath(directory_, artifactKey, queryKey),
                                    semanticStateCachePath(directory_, semanticKey, queryKey));
    if (status && stats) ++stats->semanticStateStores;
    return status;
}

core::Status SummaryCache::linkStateFromSemantic(std::string_view semanticKey,
                                                  std::string_view artifactKey,
                                                  std::string_view queryKey,
                                                  SummaryCacheStats* stats) const {
    auto status = publishStateAlias(semanticStateCachePath(directory_, semanticKey, queryKey),
                                    stateCachePath(directory_, artifactKey, queryKey));
    if (status && stats) ++stats->stateStores;
    return status;
}

std::string SummaryCache::donorCorpusKey(std::span<const std::string> artifactKeys) {
    std::vector<std::string_view> keys; keys.reserve(artifactKeys.size());
    for (const auto& key : artifactKeys) keys.emplace_back(key);
    std::sort(keys.begin(), keys.end());
    std::string joined;
    for(const auto key:keys){ joined.push_back('\n'); joined+=std::to_string(key.size()); joined.push_back(':'); joined.append(key); }
    const auto bytes = std::as_bytes(std::span<const char>(joined.data(), joined.size()));
    std::string strongKey;
    const auto status = detail::fingerprintBytes({}, bytes, "mosaic-donor-corpus-v1", false, strongKey);
    return status ? strongKey : queryFingerprint(joined);
}

core::Status SummaryCache::loadDonorIndexByKey(std::string_view corpusKey, DonorIndex& index, bool& hit,
                                                SummaryCacheStats* stats) const {
    hit=false; const auto path=donorIndexCachePath(directory_,corpusKey);
    std::error_code ec; if(!std::filesystem::is_regular_file(path,ec)||ec){if(stats)++stats->donorIndexMisses;return core::Status::ok();}
    auto status=deserializeDonorIndex(path,index); if(!status){std::filesystem::remove(path,ec);if(stats)++stats->donorIndexMisses;return core::Status::ok();}
    hit=true;if(stats)++stats->donorIndexHits;return core::Status::ok();
}

core::Status SummaryCache::storeDonorIndexByKey(std::string_view corpusKey, const DonorIndex& index,
                                                 SummaryCacheStats* stats) const {
    const auto finalPath=donorIndexCachePath(directory_,corpusKey); std::error_code ec;
    std::filesystem::create_directories(finalPath.parent_path(),ec); if(ec)return ioError("cannot create donor index cache directory");
    const auto temp=finalPath.string()+".tmp."+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    auto status=serializeDonorIndex(temp,index); if(!status){std::filesystem::remove(temp,ec);return status;}
    std::filesystem::remove(finalPath,ec); ec.clear(); std::filesystem::rename(temp,finalPath,ec);
    if(ec){std::filesystem::remove(temp,ec);return ioError("cannot publish donor index cache entry");}
    if(stats)++stats->donorIndexStores; return core::Status::ok();
}

core::Status SummaryCache::loadDonorShardByKey(std::string_view artifactKey, DonorIndex& index, bool& hit,
                                                SummaryCacheStats* stats) const {
    hit=false; const auto path=donorShardCachePath(directory_,artifactKey);
    std::error_code ec; if(!std::filesystem::is_regular_file(path,ec)||ec){if(stats)++stats->donorShardMisses;return core::Status::ok();}
    auto status=deserializeDonorIndex(path,index); if(!status){std::filesystem::remove(path,ec);if(stats)++stats->donorShardMisses;return core::Status::ok();}
    hit=true;if(stats)++stats->donorShardHits;return core::Status::ok();
}

core::Status SummaryCache::storeDonorShardByKey(std::string_view artifactKey, const DonorIndex& index,
                                                 SummaryCacheStats* stats) const {
    const auto finalPath=donorShardCachePath(directory_,artifactKey); std::error_code ec;
    std::filesystem::create_directories(finalPath.parent_path(),ec); if(ec)return ioError("cannot create donor shard cache directory");
    const auto temp=finalPath.string()+".tmp."+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    auto status=serializeDonorIndex(temp,index); if(!status){std::filesystem::remove(temp,ec);return status;}
    std::filesystem::remove(finalPath,ec); ec.clear(); std::filesystem::rename(temp,finalPath,ec);
    if(ec){std::filesystem::remove(temp,ec);return ioError("cannot publish donor shard cache entry");}
    if(stats)++stats->donorShardStores; return core::Status::ok();
}

core::Status SummaryCache::prune(const SummaryCachePolicy& policy, SummaryCacheStats* stats) const {
    std::error_code ec;if(!std::filesystem::exists(directory_,ec))return core::Status::ok();
    struct Entry{std::filesystem::path path;std::uint64_t size;std::filesystem::file_time_type time;};std::vector<Entry> entries;std::uint64_t total=0;const auto now=std::filesystem::file_time_type::clock::now();
    for(std::filesystem::recursive_directory_iterator it(directory_,ec),end;!ec&&it!=end;it.increment(ec)){if(!it->is_regular_file(ec))continue;const auto ext=it->path().extension();if(ext!=".mdsum"&&ext!=".mdplan"&&ext!=".mdstate"&&ext!=".mddeps"&&ext!=".mdfp"&&ext!=".mdimage"&&ext!=".mdgraph"&&ext!=".mdonor")continue;const auto size=static_cast<std::uint64_t>(it->file_size(ec));if(ec){ec.clear();continue;}const auto time=it->last_write_time(ec);if(ec){ec.clear();continue;}const auto age=now>=time?std::chrono::duration_cast<std::chrono::seconds>(now-time).count():0;if(policy.maximumAgeSeconds!=0&&static_cast<std::uint64_t>(age)>policy.maximumAgeSeconds){std::filesystem::remove(it->path(),ec);if(!ec&&stats){++stats->prunedEntries;stats->prunedBytes+=size;}ec.clear();continue;}entries.push_back({it->path(),size,time});total+=size;}
    if(ec)return ioError("cannot scan dependency summary cache");std::sort(entries.begin(),entries.end(),[](const auto& x,const auto& y){return x.time<y.time;});std::size_t cursor=0;
    while(cursor<entries.size()&&((policy.maximumEntries!=0&&entries.size()-cursor>policy.maximumEntries)||(policy.maximumBytes!=0&&total>policy.maximumBytes))){const auto& entry=entries[cursor++];std::filesystem::remove(entry.path,ec);if(!ec){total-=std::min(total,entry.size);if(stats){++stats->prunedEntries;stats->prunedBytes+=entry.size;}}ec.clear();}return core::Status::ok();
}

core::Status SummaryCache::pruneIfNeeded(const SummaryCachePolicy& policy, std::uint64_t intervalSeconds, SummaryCacheStats* stats) const {
    std::error_code ec;
    std::filesystem::create_directories(directory_, ec);
    if (ec) return ioError("cannot create dependency summary cache directory");
    const auto stamp = directory_ / ".prune-stamp";
    const auto now = std::filesystem::file_time_type::clock::now();
    if (intervalSeconds != 0 && std::filesystem::is_regular_file(stamp, ec)) {
        const auto previous = std::filesystem::last_write_time(stamp, ec);
        if (!ec && now >= previous) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - previous).count();
            if (elapsed >= 0 && static_cast<std::uint64_t>(elapsed) < intervalSeconds) return core::Status::ok();
        }
    }
    ec.clear();
    auto status = prune(policy, stats);
    if (!status) return status;
    std::ofstream marker(stamp, std::ios::trunc);
    if (!marker) return ioError("cannot update dependency summary cache prune stamp");
    marker << "mosaic dependency cache prune v6\n";
    return marker ? core::Status::ok() : ioError("cannot update dependency summary cache prune stamp");
}

}  // namespace mosaic::dependency
