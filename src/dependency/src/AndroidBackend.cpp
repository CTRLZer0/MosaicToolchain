#include <mosaic/dependency/Builtins.h>

#include "android/DexImage.h"
#include "android/ElfImage.h"
#include "android/ZipArchive.h"

#include <mosaic/dependency/SummaryCache.h>

#include <algorithm>
#include <fstream>
#include <limits>
#include <optional>
#include <unordered_map>
#include <unordered_set>

namespace mosaic::dependency {
namespace {
using namespace android_detail;

bool isZip(std::span<const std::byte> prefix) {
    return prefix.size() >= 4 && std::to_integer<std::uint8_t>(prefix[0]) == 'P' &&
           std::to_integer<std::uint8_t>(prefix[1]) == 'K' &&
           std::to_integer<std::uint8_t>(prefix[2]) == 3 &&
           std::to_integer<std::uint8_t>(prefix[3]) == 4;
}
bool isDexName(std::string_view name) {
    if (name == "classes.dex") return true;
    if (!name.starts_with("classes") || !name.ends_with(".dex")) return false;
    const auto middle = name.substr(7, name.size() - 11);
    return !middle.empty() && std::all_of(middle.begin(), middle.end(), [](char c) { return c >= '0' && c <= '9'; });
}
std::optional<Architecture> abiFromEntry(std::string_view name) {
    if (!name.starts_with("lib/")) return std::nullopt;
    const auto slash = name.find('/', 4);
    if (slash == std::string_view::npos || !name.ends_with(".so")) return std::nullopt;
    const auto abi = name.substr(4, slash - 4);
    if (abi == "armeabi-v7a") return Architecture::Armv7;
    if (abi == "arm64-v8a") return Architecture::Arm64;
    if (abi == "x86") return Architecture::X86;
    if (abi == "x86_64") return Architecture::X86_64;
    if (abi == "riscv64") return Architecture::RiscV64;
    return Architecture::Unknown;
}
std::filesystem::path memberPath(const std::filesystem::path& apk, std::string_view entry) {
    return std::filesystem::path(apk.string() + "!/" + std::string(entry));
}
std::size_t compressedLimit(std::size_t maximumBytes) {
    constexpr std::size_t allowance = 1024U * 1024U;
    return maximumBytes > std::numeric_limits<std::size_t>::max() - allowance
        ? std::numeric_limits<std::size_t>::max()
        : maximumBytes + allowance;
}
std::string memberQueryKey(const ZipEntry& entry, bool dex) {
    return std::string("android-member-v1;kind=") + (dex ? "dex" : "elf") +
           ";method=" + std::to_string(entry.compressionMethod);
}
std::string_view importOwner(std::string_view symbol) {
    const auto arrow = symbol.find("->");
    return arrow == std::string_view::npos ? symbol : symbol.substr(0, arrow);
}

class AndroidBackend final : public Backend {
public:
    std::string_view id() const noexcept override { return "android-apk"; }
    BackendCapabilities capabilities() const override {
        return {{BinaryFormat::Archive, BinaryFormat::DEX, BinaryFormat::ELF},
                {Platform::Android},
                {Architecture::Armv7, Architecture::Arm64, Architecture::X86,
                 Architecture::X86_64, Architecture::RiscV64},
                true, true, true};
    }
    int probe(const InspectionRequest& request, std::span<const std::byte> prefix) const noexcept override {
        if (!isZip(prefix)) return 0;
        const auto ext = request.root.extension().string();
        if (ext == ".apk" || ext == ".APK") return 90;
        if (prefix.size() >= 30) {
            const auto nameLength = static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(prefix[26])) |
                                    (static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(prefix[27])) << 8U);
            if (30U + nameLength <= prefix.size()) {
                const std::string_view first(reinterpret_cast<const char*>(prefix.data() + 30), nameLength);
                if (first == "AndroidManifest.xml") return 100;
            }
        }
        return 0;
    }
    core::Status inspect(const InspectionRequest& request, InspectionReport& report) const override {
        ZipArchive archive;
        auto status = ZipArchive::open(request.root, archive);
        if (!status) return status;
        if (archive.find("AndroidManifest.xml") == nullptr || archive.find("classes.dex") == nullptr)
            return core::Status::error(core::StatusCode::InvalidFormat,
                                       "ZIP is not an APK with AndroidManifest.xml and classes.dex");

        report = {};
        report.backend = std::string(id());
        report.root = request.root;
        Image root;
        root.path = request.root;
        root.identity = request.root.filename().string();
        root.target = {BinaryFormat::Archive, Platform::Android, Architecture::Unknown};
        report.images.push_back(std::move(root));
        if (!request.expandClosure) return core::Status::ok();

        constexpr std::size_t kMaximumDexBytes = 256U * 1024U * 1024U;
        constexpr std::size_t kMaximumElfBytes = 512U * 1024U * 1024U;
        std::optional<SummaryCache> memberCache;
        if (!request.incrementalCacheDirectory.empty())
            memberCache.emplace(request.incrementalCacheDirectory);
        for (const auto& entry : archive.entries()) {
            const auto abi = abiFromEntry(entry.name);
            if (!isDexName(entry.name) && !abi) continue;
            if (report.images.size() >= request.maximumImages)
                return core::Status::error(core::StatusCode::ResourceExhausted,
                                           "Android dependency closure exceeded maximumImages");
            const bool dexMember = isDexName(entry.name);
            const std::size_t maximumBytes = dexMember ? kMaximumDexBytes : kMaximumElfBytes;
            Image image;
            image.path = memberPath(request.root, entry.name);
            image.identity = entry.name;
            std::vector<std::byte> bytes;
            std::string memberKey;
            std::string queryKey;
            if (memberCache.has_value()) {
                std::vector<std::byte> compressed;
                status = archive.readCompressed(entry, compressedLimit(maximumBytes), compressed);
                if (!status) {
                    report.failures.push_back({image.path, status.message});
                    continue;
                }
                status = SummaryCache::contentKey(image.path, std::span<const std::byte>(compressed), memberKey);
                if (!status) {
                    report.failures.push_back({image.path, status.message});
                    continue;
                }
                if (request.cacheStats) {
                    ++request.cacheStats->fingerprintHashes;
                    request.cacheStats->fingerprintBytes += compressed.size();
                }
                queryKey = memberQueryKey(entry, dexMember);
                bool imageHit = false;
                status = memberCache->loadImageByKey(memberKey, queryKey, image, imageHit, request.cacheStats);
                if (!status) return status;
                if (imageHit) {
                    report.images.front().dependencies.push_back({entry.name, false});
                    report.images.push_back(std::move(image));
                    continue;
                }
                status = archive.decode(entry, compressed, maximumBytes, bytes);
            } else {
                status = archive.read(entry, maximumBytes, bytes);
            }
            if (!status) {
                report.failures.push_back({image.path, status.message});
                continue;
            }
            if (dexMember) {
                if (bytes.size() < 8 || std::to_integer<std::uint8_t>(bytes[0]) != 'd' ||
                    std::to_integer<std::uint8_t>(bytes[1]) != 'e' ||
                    std::to_integer<std::uint8_t>(bytes[2]) != 'x' ||
                    std::to_integer<std::uint8_t>(bytes[3]) != '\n') {
                    report.failures.push_back({image.path, "APK DEX member has invalid DEX magic"});
                    continue;
                }
                image.target = {BinaryFormat::DEX, Platform::Android, Architecture::Unknown};
                DexInspection dex;
                status = inspectDex(bytes, dex);
                if (!status) {
                    report.failures.push_back({image.path, status.message});
                    continue;
                }
                image.exports.reserve(dex.definedClasses.size() + dex.definedMethods.size());
                for (auto& klass : dex.definedClasses)
                    image.exports.push_back({std::move(klass)});
                for (auto& method : dex.definedMethods)
                    image.exports.push_back({std::move(method)});
                image.imports.reserve(dex.referencedClasses.size() + dex.referencedMethods.size() +
                                      dex.referencedFields.size());
                for (auto& klass : dex.referencedClasses)
                    image.imports.push_back({std::move(klass.name), {}, false, klass.count, 0});
                for (auto& method : dex.referencedMethods)
                    image.imports.push_back({std::move(method.name), {}, false, method.count, 0});
                for (auto& field : dex.referencedFields)
                    image.imports.push_back({std::move(field.name), {}, false, field.count, 0});
                image.references.reserve(dex.referenceEdges.size());
                for (auto& edge : dex.referenceEdges)
                    image.references.push_back({std::move(edge.from), std::move(edge.to),
                        edge.call ? ReferenceKind::Call : ReferenceKind::Field, edge.count,
                        edge.dynamicDispatch});
                image.typeRelations.reserve(dex.typeRelations.size());
                for (auto& relation : dex.typeRelations)
                    image.typeRelations.push_back({std::move(relation.type),
                        std::move(relation.supertype), relation.interfaceRelation});
                image.instantiatedTypes = std::move(dex.instantiatedTypes);
                std::sort(image.imports.begin(), image.imports.end(),
                          [](const auto& lhs, const auto& rhs) { return lhs.name < rhs.name; });
            } else {
                ElfInspection elf;
                status = inspectElf(bytes, elf);
                if (!status) {
                    report.failures.push_back({image.path, status.message});
                    continue;
                }
                if (*abi != Architecture::Unknown && elf.architecture != *abi) {
                    report.failures.push_back({image.path, "APK native library ABI path disagrees with ELF machine"});
                    continue;
                }
                image.target = {BinaryFormat::ELF, Platform::Android, elf.architecture};
                for (auto& needed : elf.needed) image.dependencies.push_back({std::move(needed), false});
                image.imports = std::move(elf.imports);
                image.exports = std::move(elf.exports);
            }
            if (memberCache.has_value() && !memberKey.empty())
                (void)memberCache->storeImageByKey(memberKey, queryKey, image, request.cacheStats);
            report.images.front().dependencies.push_back({entry.name, false});
            report.images.push_back(std::move(image));
        }

        // Resolve class ownership across multidex. DEX imports whose class is
        // provided by another classes*.dex image become explicit inter-image
        // dependencies. Imports left without a provider are framework/runtime
        // demands and remain visible to consumers for preflight diagnostics.
        std::unordered_map<std::string, std::string> classProvider;
        for (const auto& image : report.images) {
            if (image.target.format != BinaryFormat::DEX) continue;
            for (const auto& symbol : image.exports)
                classProvider.try_emplace(std::string(importOwner(symbol.name)), image.identity);
        }
        for (auto& image : report.images) {
            if (image.target.format != BinaryFormat::DEX) continue;
            std::unordered_set<std::string> dependencies;
            for (auto& imported : image.imports) {
                const auto found = classProvider.find(std::string(importOwner(imported.name)));
                if (found == classProvider.end() || found->second == image.identity) continue;
                imported.provider = found->second;
                dependencies.insert(found->second);
            }
            for (const auto& provider : dependencies)
                image.dependencies.push_back({provider, false});
            std::sort(image.dependencies.begin(), image.dependencies.end(),
                      [](const auto& lhs, const auto& rhs) { return lhs.name < rhs.name; });
        }
        return core::Status::ok();
    }
};

}  // namespace

std::unique_ptr<Backend> makeAndroidBackend() { return std::make_unique<AndroidBackend>(); }

}  // namespace mosaic::dependency
