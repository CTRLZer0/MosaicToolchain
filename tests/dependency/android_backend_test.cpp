#include <mosaic/dependency/Engine.h>

#include <algorithm>
#include <array>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <mosaic/dependency/SummaryCache.h>
#include "../../src/dependency/src/android/ZipArchive.h"

namespace md = mosaic::dependency;
namespace {

void append16(std::vector<std::uint8_t>& b, std::uint16_t v) {
    b.push_back(static_cast<std::uint8_t>(v)); b.push_back(static_cast<std::uint8_t>(v >> 8U));
}
void append32(std::vector<std::uint8_t>& b, std::uint32_t v) {
    for (unsigned s = 0; s < 32; s += 8) b.push_back(static_cast<std::uint8_t>(v >> s));
}
void append64(std::vector<std::uint8_t>& b, std::uint64_t v) {
    for (unsigned s = 0; s < 64; s += 8) b.push_back(static_cast<std::uint8_t>(v >> s));
}
void put16(std::vector<std::uint8_t>& b, std::size_t o, std::uint16_t v) {
    b[o] = static_cast<std::uint8_t>(v); b[o + 1] = static_cast<std::uint8_t>(v >> 8U);
}
void put32(std::vector<std::uint8_t>& b, std::size_t o, std::uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) b[o + i] = static_cast<std::uint8_t>(v >> (i * 8U));
}
void put64(std::vector<std::uint8_t>& b, std::size_t o, std::uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) b[o + i] = static_cast<std::uint8_t>(v >> (i * 8U));
}
std::uint32_t crc32(std::span<const std::uint8_t> bytes) {
    std::uint32_t crc = 0xffffffffU;
    for (auto byte : bytes) {
        crc ^= byte;
        for (int bit = 0; bit < 8; ++bit) crc = (crc >> 1U) ^ (0xedb88320U & (0U - (crc & 1U)));
    }
    return ~crc;
}
std::vector<std::uint8_t> arm64Elf() {
    constexpr std::size_t shoff = 64, shsize = 64, stringsOff = 256, dynamicOff = 272;
    std::vector<std::uint8_t> out(304, 0);
    out[0]=0x7f; out[1]='E'; out[2]='L'; out[3]='F'; out[4]=2; out[5]=1; out[6]=1;
    put16(out, 16, 3); put16(out, 18, 183); put32(out, 20, 1); put64(out, 40, shoff);
    put16(out, 52, 64); put16(out, 58, shsize); put16(out, 60, 3);
    const std::size_t str = shoff + shsize;
    put32(out, str + 4, 3); put64(out, str + 24, stringsOff); put64(out, str + 32, 9); put64(out, str + 48, 1);
    const std::size_t dyn = shoff + shsize * 2;
    put32(out, dyn + 4, 6); put64(out, dyn + 24, dynamicOff); put64(out, dyn + 32, 32);
    put32(out, dyn + 40, 1); put64(out, dyn + 48, 8); put64(out, dyn + 56, 16);
    const std::array<std::uint8_t,9> strings{{0,'l','i','b','c','.','s','o',0}};
    std::copy(strings.begin(), strings.end(), out.begin() + stringsOff);
    put64(out, dynamicOff, 1); put64(out, dynamicOff + 8, 1);
    return out;
}
std::vector<std::uint8_t> memberDex() {
    constexpr std::uint32_t stringOff = 0x70, stringCount = 6;
    constexpr std::uint32_t typeOff = stringOff + stringCount * 4, typeCount = 4;
    constexpr std::uint32_t protoOff = typeOff + typeCount * 4;
    constexpr std::uint32_t fieldOff = protoOff + 12;
    constexpr std::uint32_t methodOff = fieldOff + 8;
    constexpr std::uint32_t classOff = methodOff + 8;
    constexpr std::uint32_t typeListOff = classOff + 32;
    std::vector<std::uint8_t> out(typeListOff + 8, 0);
    out[0]='d'; out[1]='e'; out[2]='x'; out[3]='\n'; out[4]='0'; out[5]='3'; out[6]='5';
    put32(out, 36, 0x70); put32(out, 40, 0x12345678U);
    put32(out, 56, stringCount); put32(out, 60, stringOff);
    put32(out, 64, typeCount); put32(out, 68, typeOff);
    for (std::uint32_t i = 0; i < typeCount; ++i) put32(out, typeOff + i * 4, i);
    put32(out, 72, 1); put32(out, 76, protoOff);
    put32(out, 80, 1); put32(out, 84, fieldOff);
    put32(out, 88, 1); put32(out, 92, methodOff);
    put32(out, 96, 1); put32(out, 100, classOff);
    put32(out, protoOff + 4, 2); put32(out, protoOff + 8, typeListOff);
    put16(out, fieldOff, 1); put16(out, fieldOff + 2, 3); put32(out, fieldOff + 4, 5);
    put16(out, methodOff, 1); put16(out, methodOff + 2, 0); put32(out, methodOff + 4, 4);
    put32(out, classOff, 0);
    put32(out, typeListOff, 1); put16(out, typeListOff + 4, 3);
    const std::array<std::string,6> strings{
        "Lapp/Main;", "Landroid/view/View;", "V", "I", "setFoo", "ALPHA"};
    for (std::uint32_t i = 0; i < strings.size(); ++i) {
        const auto offset = static_cast<std::uint32_t>(out.size());
        put32(out, stringOff + i * 4, offset);
        out.push_back(static_cast<std::uint8_t>(strings[i].size()));
        out.insert(out.end(), strings[i].begin(), strings[i].end()); out.push_back(0);
    }
    put32(out, 32, static_cast<std::uint32_t>(out.size()));
    return out;
}
struct Member { std::string name; std::vector<std::uint8_t> bytes; std::uint32_t crc = 0, offset = 0; };
std::filesystem::path writeApk(const std::filesystem::path& path, bool mutateElf = false) {
    auto elf = arm64Elf();
    if (mutateElf) elf.push_back(0U);
    std::vector<Member> members{
        {"AndroidManifest.xml", {1,2,3,4}},
        {"classes.dex", memberDex()},
        {"lib/arm64-v8a/libfoo.so", std::move(elf)},
    };
    std::vector<std::uint8_t> zip;
    for (auto& m : members) {
        m.offset = static_cast<std::uint32_t>(zip.size()); m.crc = crc32(m.bytes);
        append32(zip, 0x04034b50U); append16(zip, 20); append16(zip, 0); append16(zip, 0);
        append16(zip, 0); append16(zip, 0); append32(zip, m.crc);
        append32(zip, static_cast<std::uint32_t>(m.bytes.size())); append32(zip, static_cast<std::uint32_t>(m.bytes.size()));
        append16(zip, static_cast<std::uint16_t>(m.name.size())); append16(zip, 0);
        zip.insert(zip.end(), m.name.begin(), m.name.end()); zip.insert(zip.end(), m.bytes.begin(), m.bytes.end());
    }
    const std::uint32_t centralOffset = static_cast<std::uint32_t>(zip.size());
    for (const auto& m : members) {
        append32(zip, 0x02014b50U); append16(zip, 20); append16(zip, 20); append16(zip, 0); append16(zip, 0);
        append16(zip, 0); append16(zip, 0); append32(zip, m.crc);
        append32(zip, static_cast<std::uint32_t>(m.bytes.size())); append32(zip, static_cast<std::uint32_t>(m.bytes.size()));
        append16(zip, static_cast<std::uint16_t>(m.name.size())); append16(zip, 0); append16(zip, 0); append16(zip, 0); append16(zip, 0);
        append32(zip, 0); append32(zip, m.offset); zip.insert(zip.end(), m.name.begin(), m.name.end());
    }
    const std::uint32_t centralSize = static_cast<std::uint32_t>(zip.size()) - centralOffset;
    append32(zip, 0x06054b50U); append16(zip, 0); append16(zip, 0);
    append16(zip, static_cast<std::uint16_t>(members.size())); append16(zip, static_cast<std::uint16_t>(members.size()));
    append32(zip, centralSize); append32(zip, centralOffset); append16(zip, 0);
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(zip.data()), static_cast<std::streamsize>(zip.size())); assert(f);
    return path;
}
const md::Image* image(const md::InspectionReport& r, std::string_view id) {
    auto it = std::find_if(r.images.begin(), r.images.end(), [id](const auto& i){ return i.identity == id; });
    return it == r.images.end() ? nullptr : &*it;
}
}

int main() {
    const auto nonce = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    const auto path = writeApk(std::filesystem::temp_directory_path() / ("mosaic-toolchain-android-" + nonce + ".apk"));
    auto engine = md::makeDefaultEngine();
    md::InspectionReport report;
    auto status = engine.inspect({path}, report);
    assert(status); assert(report.backend == "android-apk"); assert(report.failures.empty()); assert(report.images.size() == 3);
    assert(report.images[0].target.format == md::BinaryFormat::Archive && report.images[0].target.platform == md::Platform::Android);
    const auto* dex = image(report, "classes.dex"); assert(dex && dex->target.format == md::BinaryFormat::DEX);
    const auto hasImport = [&](std::string_view name) {
        return std::any_of(dex->imports.begin(), dex->imports.end(),
                           [name](const auto& symbol) { return symbol.name == name; });
    };
    assert(hasImport("Landroid/view/View;"));
    assert(hasImport("Landroid/view/View;->setFoo(I)V"));
    assert(hasImport("Landroid/view/View;->ALPHA:I"));
    const auto* elf = image(report, "lib/arm64-v8a/libfoo.so"); assert(elf && elf->target.architecture == md::Architecture::Arm64);
    assert(elf->dependencies.size() == 1 && elf->dependencies[0].name == "libc.so");

    const auto cacheDirectory = std::filesystem::path(path.string() + ".cache");
    md::InspectionRequest cachedRequest{path};
    cachedRequest.incrementalCacheDirectory = cacheDirectory;
    md::SummaryCacheStats cacheStats;
    cachedRequest.cacheStats = &cacheStats;
    md::InspectionReport cached;
    status = engine.inspect(cachedRequest, cached);
    assert(status && cached.images.size() == 3U);
    assert(cacheStats.imageHits == 0U && cacheStats.imageMisses == 2U &&
           cacheStats.imageStores == 2U);

    cacheStats = {}; cached = {};
    status = engine.inspect(cachedRequest, cached);
    assert(status && cached.images.size() == 3U);
    assert(cacheStats.imageHits == 2U && cacheStats.imageMisses == 0U &&
           cacheStats.imageStores == 0U);

    writeApk(path, true);
    cacheStats = {}; cached = {};
    status = engine.inspect(cachedRequest, cached);
    assert(status && cached.images.size() == 3U);
    assert(cacheStats.imageHits == 1U && cacheStats.imageMisses == 1U &&
           cacheStats.imageStores == 1U);
    const auto* changedDex = image(cached, "classes.dex");
    const auto* changedElf = image(cached, "lib/arm64-v8a/libfoo.so");
    assert(changedDex && changedElf);
    assert(changedElf->dependencies.size() == 1U && changedElf->dependencies[0].name == "libc.so");
    // Parallel member materialization must be deterministic and preserve the
    // exact normalized image order/content of the serial backend path.
    md::InspectionRequest parallelRequest{path};
    parallelRequest.maximumParallelism = 4U;
    parallelRequest.maximumWorkingSetBytes = 1U;
    md::SummaryCacheStats parallelStats;
    parallelRequest.cacheStats = &parallelStats;
    md::InspectionReport parallelReport;
    status = engine.inspect(parallelRequest, parallelReport);
    assert(status && parallelReport.images.size() == report.images.size());
    const auto largestMemberBytes = std::max(memberDex().size(), arm64Elf().size() + 1U);
    assert(parallelStats.peakWorkingSetBytes > 0U);
    assert(parallelStats.peakWorkingSetBytes <= 2ULL * largestMemberBytes);
    for (std::size_t i = 0; i < report.images.size(); ++i) {
        const auto& serialImage = report.images[i];
        const auto& parallelImage = parallelReport.images[i];
        assert(serialImage.identity == parallelImage.identity);
        assert(serialImage.path == parallelImage.path);
        assert(serialImage.target.format == parallelImage.target.format);
        assert(serialImage.target.platform == parallelImage.target.platform);
        assert(serialImage.target.architecture == parallelImage.target.architecture);
        assert(serialImage.dependencies.size() == parallelImage.dependencies.size());
        assert(serialImage.imports.size() == parallelImage.imports.size());
        assert(serialImage.exports.size() == parallelImage.exports.size());
        assert(serialImage.references.size() == parallelImage.references.size());
        for (std::size_t j = 0; j < serialImage.dependencies.size(); ++j)
            assert(serialImage.dependencies[j].name == parallelImage.dependencies[j].name);
        for (std::size_t j = 0; j < serialImage.imports.size(); ++j)
            assert(serialImage.imports[j].name == parallelImage.imports[j].name);
        for (std::size_t j = 0; j < serialImage.exports.size(); ++j)
            assert(serialImage.exports[j].name == parallelImage.exports[j].name);
    }

    {
        namespace ad = mosaic::dependency::android_detail;
        ad::ZipArchive archive;
        assert(ad::ZipArchive::open(path, archive));
        assert(archive.mapReadOnly(64U * 1024U * 1024U));
        assert(archive.mapped());
        const auto* dexEntry = archive.find("classes.dex");
        assert(dexEntry);
        std::span<const std::byte> mappedBytes;
        assert(archive.compressedView(*dexEntry, 16U * 1024U * 1024U, mappedBytes));
        std::vector<std::byte> streamedBytes;
        assert(archive.readCompressed(*dexEntry, 16U * 1024U * 1024U, streamedBytes));
        assert(mappedBytes.size() == streamedBytes.size());
        assert(std::equal(mappedBytes.begin(), mappedBytes.end(), streamedBytes.begin()));
        std::vector<std::byte> mappedDecoded, streamedDecoded;
        assert(archive.decode(*dexEntry, mappedBytes, 16U * 1024U * 1024U, mappedDecoded));
        assert(archive.decode(*dexEntry, streamedBytes, 16U * 1024U * 1024U, streamedDecoded));
        assert(mappedDecoded == streamedDecoded);
    }

    md::InspectionReport rootOnly; status = engine.inspect({path, false}, rootOnly);
    assert(status && rootOnly.images.size() == 1);
    std::filesystem::remove(path);
    std::error_code cleanupError;
    std::filesystem::remove_all(cacheDirectory, cleanupError);
    return 0;
}
