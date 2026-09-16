#include <mosaic/dependency/Builtins.h>

#include "android/DexImage.h"
#include "android/ElfImage.h"
#include "android/ZipArchive.h"

#include <mosaic/dependency/SummaryCache.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <fstream>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <numeric>
#include <thread>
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


struct AndroidMemberResult {
    core::Status status = core::Status::ok();
    std::optional<Image> image;
    std::optional<Failure> failure;
    SummaryCacheStats cacheStats;
};

class WorkingSetLimiter {
public:
    explicit WorkingSetLimiter(std::uint64_t budgetBytes)
        : budgetBytes_(std::max<std::uint64_t>(1U, budgetBytes)) {}

    class Lease {
    public:
        Lease(WorkingSetLimiter& owner, std::uint64_t bytes) : owner_(&owner), bytes_(owner.acquire(bytes)) {}
        Lease(const Lease&) = delete;
        Lease& operator=(const Lease&) = delete;
        Lease(Lease&& other) noexcept : owner_(other.owner_), bytes_(other.bytes_) {
            other.owner_ = nullptr; other.bytes_ = 0;
        }
        Lease& operator=(Lease&&) = delete;
        ~Lease() { if (owner_ != nullptr) owner_->release(bytes_); }
    private:
        WorkingSetLimiter* owner_ = nullptr;
        std::uint64_t bytes_ = 0;
    };

    std::size_t waits() const noexcept { return waits_; }
    std::uint64_t peakBytes() const noexcept { return peakBytes_; }

private:
    bool canAcquire(std::uint64_t bytes) const noexcept {
        if (inFlightBytes_ == 0U) return true; // one oversized member may run alone
        return bytes <= budgetBytes_ && inFlightBytes_ <= budgetBytes_ - bytes;
    }
    std::uint64_t acquire(std::uint64_t bytes) {
        bytes = std::max<std::uint64_t>(1U, bytes);
        std::unique_lock lock(mutex_);
        if (!canAcquire(bytes)) {
            ++waits_;
            condition_.wait(lock, [&] { return canAcquire(bytes); });
        }
        inFlightBytes_ += bytes;
        peakBytes_ = std::max(peakBytes_, inFlightBytes_);
        return bytes;
    }
    void release(std::uint64_t bytes) noexcept {
        {
            std::lock_guard lock(mutex_);
            inFlightBytes_ -= bytes;
        }
        condition_.notify_all();
    }

    const std::uint64_t budgetBytes_;
    mutable std::mutex mutex_;
    std::condition_variable condition_;
    std::uint64_t inFlightBytes_ = 0;
    std::uint64_t peakBytes_ = 0;
    std::size_t waits_ = 0;
};

std::uint64_t androidWorkingSetBudget(const InspectionRequest& request, std::size_t workers) {
    if (request.maximumWorkingSetBytes != 0U) return request.maximumWorkingSetBytes;
    constexpr std::uint64_t kMiB = 1024ULL * 1024ULL;
    constexpr std::uint64_t kPerWorker = 64ULL * kMiB;
    constexpr std::uint64_t kMinimum = 128ULL * kMiB;
    constexpr std::uint64_t kMaximum = 512ULL * kMiB;
    return std::clamp<std::uint64_t>(static_cast<std::uint64_t>(workers) * kPerWorker, kMinimum, kMaximum);
}

std::uint64_t androidMemberWorkingSet(const ZipArchive& archive, const ZipEntry& entry) {
    std::uint64_t bytes = entry.uncompressedSize;
    if (!archive.mapped()) bytes += entry.compressedSize;
    return std::max<std::uint64_t>(1U, bytes);
}

core::Status inspectAndroidMember(const ZipArchive& archive, const ZipEntry& entry,
                                  const InspectionRequest& request,
                                  WorkingSetLimiter* workingSetLimiter,
                                  AndroidMemberResult& result) {
    constexpr std::size_t kMaximumDexBytes = 256U * 1024U * 1024U;
    constexpr std::size_t kMaximumElfBytes = 512U * 1024U * 1024U;
    const bool dexMember = isDexName(entry.name);
    const auto abi = abiFromEntry(entry.name);
    if (!dexMember && !abi)
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "Android member is neither DEX nor ABI library");
    const std::size_t maximumBytes = dexMember ? kMaximumDexBytes : kMaximumElfBytes;
    Image image;
    image.path = memberPath(request.root, entry.name);
    image.identity = entry.name;
    std::vector<std::byte> bytes;
    std::string memberKey;
    std::string queryKey;
    std::optional<SummaryCache> memberCache;
    if (!request.incrementalCacheDirectory.empty())
        memberCache.emplace(request.incrementalCacheDirectory);
    std::optional<WorkingSetLimiter::Lease> workingSetLease;
    if (memberCache.has_value()) {
        std::vector<std::byte> compressedStorage;
        std::span<const std::byte> compressed;
        core::Status status;
        if (archive.mapped()) {
            status = archive.compressedView(entry, compressedLimit(maximumBytes), compressed);
        } else {
            status = archive.readCompressed(entry, compressedLimit(maximumBytes), compressedStorage);
            compressed = compressedStorage;
        }
        if (!status) { result.failure = Failure{image.path, status.message}; return core::Status::ok(); }
        status = SummaryCache::contentKey(image.path, compressed, memberKey);
        if (!status) { result.failure = Failure{image.path, status.message}; return core::Status::ok(); }
        ++result.cacheStats.fingerprintHashes;
        result.cacheStats.fingerprintBytes += compressed.size();
        queryKey = memberQueryKey(entry, dexMember);
        bool imageHit = false;
        status = memberCache->loadImageByKey(memberKey, queryKey, image, imageHit, &result.cacheStats,
                                                 request.materializeReferenceStrings);
        if (!status) return status;
        if (imageHit) { result.image = std::move(image); return core::Status::ok(); }
        if (workingSetLimiter != nullptr)
            workingSetLease.emplace(*workingSetLimiter, androidMemberWorkingSet(archive, entry));
        status = archive.decode(entry, compressed, maximumBytes, bytes);
        if (!status) { result.failure = Failure{image.path, status.message}; return core::Status::ok(); }
    } else {
        if (workingSetLimiter != nullptr)
            workingSetLease.emplace(*workingSetLimiter, androidMemberWorkingSet(archive, entry));
        auto status = archive.read(entry, maximumBytes, bytes);
        if (!status) { result.failure = Failure{image.path, status.message}; return core::Status::ok(); }
    }
    if (dexMember) {
        if (bytes.size() < 8 || std::to_integer<std::uint8_t>(bytes[0]) != 'd' ||
            std::to_integer<std::uint8_t>(bytes[1]) != 'e' ||
            std::to_integer<std::uint8_t>(bytes[2]) != 'x' ||
            std::to_integer<std::uint8_t>(bytes[3]) != '\n') {
            result.failure = Failure{image.path, "APK DEX member has invalid DEX magic"};
            return core::Status::ok();
        }
        image.target = {BinaryFormat::DEX, Platform::Android, Architecture::Unknown};
        DexInspection dex;
        auto status = inspectDex(bytes, dex);
        if (!status) { result.failure = Failure{image.path, status.message}; return core::Status::ok(); }
        image.exports.reserve(dex.definedClasses.size() + dex.definedMethods.size());
        for (auto& klass : dex.definedClasses) image.exports.push_back({std::move(klass)});
        for (auto& method : dex.definedMethods) image.exports.push_back({std::move(method)});
        image.imports.reserve(dex.referencedClasses.size() + dex.referencedMethods.size() + dex.referencedFields.size());
        for (auto& klass : dex.referencedClasses) image.imports.push_back({std::move(klass.name), {}, false, klass.count, 0});
        for (auto& method : dex.referencedMethods) image.imports.push_back({std::move(method.name), {}, false, method.count, 0});
        for (auto& field : dex.referencedFields) image.imports.push_back({std::move(field.name), {}, false, field.count, 0});
        image.references.reserve(dex.referenceEdges.size());
        for (auto& edge : dex.referenceEdges)
            image.references.push_back({std::move(edge.from), std::move(edge.to),
                edge.call ? ReferenceKind::Call : ReferenceKind::Field, edge.count, edge.dynamicDispatch});
        image.typeRelations.reserve(dex.typeRelations.size());
        for (auto& relation : dex.typeRelations)
            image.typeRelations.push_back({std::move(relation.type), std::move(relation.supertype), relation.interfaceRelation});
        image.instantiatedTypes = std::move(dex.instantiatedTypes);
        std::sort(image.imports.begin(), image.imports.end(), [](const auto& lhs, const auto& rhs) { return lhs.name < rhs.name; });
    } else {
        ElfInspection elf;
        auto status = inspectElf(bytes, elf);
        if (!status) { result.failure = Failure{image.path, status.message}; return core::Status::ok(); }
        if (*abi != Architecture::Unknown && elf.architecture != *abi) {
            result.failure = Failure{image.path, "APK native library ABI path disagrees with ELF machine"};
            return core::Status::ok();
        }
        image.target = {BinaryFormat::ELF, Platform::Android, elf.architecture};
        for (auto& needed : elf.needed) image.dependencies.push_back({std::move(needed), false});
        image.imports = std::move(elf.imports);
        image.exports = std::move(elf.exports);
    }
    if (!image.references.empty()) buildCompactImageReferences(image);
    if (memberCache.has_value() && !memberKey.empty())
        (void)memberCache->storeImageByKey(memberKey, queryKey, image, &result.cacheStats);
    if (!request.materializeReferenceStrings) image.references.clear();
    result.image = std::move(image);
    return core::Status::ok();
}

std::size_t androidMemberParallelism(const InspectionRequest& request,
                                     std::size_t members, std::uint64_t compressedBytes) {
    if (members < 2U) return 1U;
    if (request.maximumParallelism != 0U)
        return std::max<std::size_t>(1U, std::min(request.maximumParallelism, members));
    if (members < 4U || compressedBytes < 8ULL * 1024ULL * 1024ULL) return 1U;
    const auto hardware = std::max(1U, std::thread::hardware_concurrency());
    return std::min<std::size_t>({members, static_cast<std::size_t>(hardware), 8U});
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

        std::vector<const ZipEntry*> members;
        std::uint64_t compressedBytes = 0;
        for (const auto& entry : archive.entries()) {
            if (!isDexName(entry.name) && !abiFromEntry(entry.name)) continue;
            members.push_back(&entry);
            compressedBytes += entry.compressedSize;
        }
        if (members.size() + 1U > request.maximumImages)
            return core::Status::error(core::StatusCode::ResourceExhausted,
                                       "Android dependency closure exceeded maximumImages");
        std::vector<AndroidMemberResult> results(members.size());
        const auto workers = androidMemberParallelism(request, members.size(), compressedBytes);
        if (workers > 1U && compressedBytes >= 8ULL * 1024ULL * 1024ULL) {
            constexpr std::size_t kMaximumMappedApkBytes = 1024ULL * 1024ULL * 1024ULL;
            (void)archive.mapReadOnly(kMaximumMappedApkBytes);
        }
        std::unique_ptr<WorkingSetLimiter> workingSetLimiter;
        if (workers > 1U)
            workingSetLimiter = std::make_unique<WorkingSetLimiter>(androidWorkingSetBudget(request, workers));
        if (workers == 1U) {
            for (std::size_t i = 0; i < members.size(); ++i)
                results[i].status = inspectAndroidMember(archive, *members[i], request, nullptr, results[i]);
        } else {
            // Longest-processing-time first reduces the straggler tail for
            // skewed APKs. Results are still written to original ZIP slots, so
            // report ordering and cache identities remain deterministic.
            std::vector<std::size_t> workOrder(members.size());
            std::iota(workOrder.begin(), workOrder.end(), 0U);
            std::stable_sort(workOrder.begin(), workOrder.end(), [&](std::size_t lhs, std::size_t rhs) {
                const auto lhsCost = static_cast<std::uint64_t>(members[lhs]->compressedSize) +
                                     static_cast<std::uint64_t>(members[lhs]->uncompressedSize);
                const auto rhsCost = static_cast<std::uint64_t>(members[rhs]->compressedSize) +
                                     static_cast<std::uint64_t>(members[rhs]->uncompressedSize);
                return lhsCost > rhsCost;
            });
            std::atomic<std::size_t> cursor{0U};
            std::vector<std::jthread> threads;
            threads.reserve(workers);
            for (std::size_t worker = 0; worker < workers; ++worker) {
                threads.emplace_back([&] {
                    for (;;) {
                        const auto position = cursor.fetch_add(1U, std::memory_order_relaxed);
                        if (position >= workOrder.size()) break;
                        const auto i = workOrder[position];
                        results[i].status = inspectAndroidMember(archive, *members[i], request,
                                                                 workingSetLimiter.get(), results[i]);
                    }
                });
            }
            for (auto& thread : threads) thread.join();
        }
        if (request.cacheStats != nullptr && workingSetLimiter) {
            request.cacheStats->workingSetWaits += workingSetLimiter->waits();
            request.cacheStats->peakWorkingSetBytes =
                std::max(request.cacheStats->peakWorkingSetBytes, workingSetLimiter->peakBytes());
        }
        for (std::size_t i = 0; i < members.size(); ++i) {
            if (request.cacheStats) request.cacheStats->merge(results[i].cacheStats);
            if (!results[i].status) return results[i].status;
            if (results[i].failure.has_value()) {
                report.failures.push_back(std::move(*results[i].failure));
                continue;
            }
            if (!results[i].image.has_value()) continue;
            report.images.front().dependencies.push_back({members[i]->name, false});
            report.images.push_back(std::move(*results[i].image));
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
