/*
 * Mosaic — service-table companion for .mosaicpack containers.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: ServiceTable codec and deterministic directory layering.
 * Changelog:
 * - 2026-08-30: initial section-type-8 implementation with core-container validation.
 */
#include <mosaic/compatibility/ServiceSupportPack.h>

#include <mosaic/compatibility/SupportPack.h>

#include "TextValidation.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <limits>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace mosaic::compatibility {
namespace {

constexpr std::array<char, 8> kMagic{'M', 'O', 'S', 'P', 'A', 'C', 'K', '\0'};
constexpr uint32_t kDescriptorTableSectionType = 1;
constexpr uint32_t kStringPoolSectionType = 2;
constexpr uint32_t kServiceTableSectionType = 8;
constexpr uint64_t kAlignment = 8;
constexpr uint64_t kFnvOffsetBasis = 14695981039346656037ULL;
constexpr uint64_t kFnvPrime = 1099511628211ULL;
constexpr uint32_t kMaxServiceContracts = 65536;
constexpr uint32_t kDiskDescriptorStride = 40;

#pragma pack(push, 1)
struct DiskHeader {
    char magic[8];
    uint16_t major;
    uint16_t minor;
    uint32_t headerSize;
    uint32_t flags;
    uint32_t sectionCount;
    uint64_t sectionDirectoryOffset;
    uint64_t fileSize;
    uint64_t contentHash;
    uint64_t reserved[2];
};

struct DiskSection {
    uint32_t type;
    uint32_t flags;
    uint64_t offset;
    uint64_t size;
    uint32_t count;
    uint32_t stride;
};

struct DiskServiceContract {
    uint32_t serviceOffset;
    uint32_t targetOffset;
    uint32_t precedence;
    uint8_t strategy;
    uint8_t trust;
    uint16_t reserved16;
    uint32_t reserved32[2];
};
#pragma pack(pop)

static_assert(sizeof(DiskHeader) == 64);
static_assert(sizeof(DiskSection) == 32);
static_assert(sizeof(DiskServiceContract) == 24);
static_assert(offsetof(DiskHeader, contentHash) == 40);

void setError(ServiceSupportPackError* error,
              ServiceSupportPackError value) noexcept {
    if (error != nullptr) *error = value;
}

uint64_t alignUp(uint64_t value, uint64_t alignment) noexcept {
    if (value > std::numeric_limits<uint64_t>::max() - (alignment - 1)) return 0;
    return (value + alignment - 1) & ~(alignment - 1);
}

uint64_t hashBytes(std::span<const std::byte> bytes) noexcept {
    uint64_t hash = kFnvOffsetBasis;
    constexpr size_t hashOffset = offsetof(DiskHeader, contentHash);
    for (size_t i = 0; i < bytes.size(); ++i) {
        const uint8_t value =
            (i >= hashOffset && i < hashOffset + sizeof(uint64_t))
                ? 0
                : std::to_integer<uint8_t>(bytes[i]);
        hash ^= value;
        hash *= kFnvPrime;
    }
    return hash;
}

const DiskSection* findSection(std::span<const DiskSection> sections,
                               uint32_t type) noexcept {
    const DiskSection* result = nullptr;
    for (const auto& section : sections) {
        if (section.type != type) continue;
        if (result != nullptr) return nullptr;
        result = &section;
    }
    return result;
}

size_t countSections(std::span<const DiskSection> sections,
                     uint32_t type) noexcept {
    return static_cast<size_t>(std::count_if(
        sections.begin(), sections.end(),
        [type](const auto& section) { return section.type == type; }));
}

bool readString(std::span<const std::byte> pool, uint32_t offset,
                std::string& out) {
    if (offset >= pool.size()) return false;
    const char* begin = reinterpret_cast<const char*>(pool.data() + offset);
    const size_t remaining = pool.size() - offset;
    const void* end = std::memchr(begin, '\0', remaining);
    if (end == nullptr) return false;
    const size_t length = static_cast<const char*>(end) - begin;
    if (length > kServiceContractMaxTextBytes) return false;
    out.assign(begin, length);
    return detail::isValidUtf8(out);
}

bool validDiskEnums(const DiskServiceContract& disk) noexcept {
    return disk.strategy <= static_cast<uint8_t>(ServiceStrategy::Provider) &&
           disk.trust <= static_cast<uint8_t>(SemanticTrust::BuiltIn);
}

uint32_t layeredPrecedence(size_t lexicalIndex,
                           uint32_t encodedPrecedence) noexcept {
    constexpr uint32_t kLayerMask = 0xffffU;
    const uint64_t oneBased = static_cast<uint64_t>(lexicalIndex) + 1;
    if (oneBased > kLayerMask) return std::numeric_limits<uint32_t>::max();
    const uint32_t layer = static_cast<uint32_t>(oneBased);
    return (layer << 16U) | std::min(encodedPrecedence, kLayerMask);
}

}  // namespace

std::vector<std::byte> ServiceSupportPack::encode(
    std::span<const ServiceContract> contracts) {
    if (contracts.size() > kMaxServiceContracts) return {};

    std::vector<ServiceContract> normalized(contracts.begin(), contracts.end());
    std::sort(normalized.begin(), normalized.end(), [](const auto& left, const auto& right) {
        return left.serviceName < right.serviceName;
    });

    ServiceContractRegistry validation;
    std::unordered_set<std::string> serviceNames;
    serviceNames.reserve(normalized.size());
    for (auto& contract : normalized) {
        contract.origin = SemanticOrigin::SupportPack;
        if (!contract.wellFormed() ||
            !serviceNames.emplace(contract.serviceName).second) {
            return {};
        }
        std::string error;
        if (!validation.install(contract, &error)) return {};
    }

    std::vector<std::byte> strings(1, std::byte{0});
    std::unordered_map<std::string, uint32_t> interned;
    interned.emplace(std::string{}, 0);
    const auto intern = [&strings, &interned](const std::string& value) -> uint32_t {
        if (const auto found = interned.find(value); found != interned.end()) {
            return found->second;
        }
        if (value.size() > std::numeric_limits<uint32_t>::max() ||
            strings.size() > std::numeric_limits<uint32_t>::max() - value.size() - 1) {
            return std::numeric_limits<uint32_t>::max();
        }
        const uint32_t offset = static_cast<uint32_t>(strings.size());
        const auto* raw = reinterpret_cast<const std::byte*>(value.data());
        strings.insert(strings.end(), raw, raw + value.size());
        strings.push_back(std::byte{0});
        interned.emplace(value, offset);
        return offset;
    };

    std::vector<DiskServiceContract> diskContracts;
    diskContracts.reserve(normalized.size());
    for (const auto& contract : normalized) {
        DiskServiceContract disk{};
        disk.serviceOffset = intern(contract.serviceName);
        disk.targetOffset = intern(contract.target);
        if (disk.serviceOffset == std::numeric_limits<uint32_t>::max() ||
            disk.targetOffset == std::numeric_limits<uint32_t>::max()) {
            return {};
        }
        disk.precedence = contract.precedence;
        disk.strategy = static_cast<uint8_t>(contract.strategy);
        disk.trust = static_cast<uint8_t>(contract.trust);
        diskContracts.push_back(disk);
    }

    constexpr uint32_t sectionCount = 3;
    const uint64_t directoryOffset = sizeof(DiskHeader);
    const uint64_t directorySize = sectionCount * sizeof(DiskSection);
    const uint64_t descriptorOffset = alignUp(directoryOffset + directorySize, kAlignment);
    const uint64_t serviceOffset = descriptorOffset;
    const uint64_t serviceBytes =
        static_cast<uint64_t>(diskContracts.size()) * sizeof(DiskServiceContract);
    const uint64_t stringOffset = alignUp(serviceOffset + serviceBytes, kAlignment);
    if (descriptorOffset == 0 || stringOffset == 0 ||
        stringOffset > std::numeric_limits<uint64_t>::max() - strings.size()) {
        return {};
    }
    const uint64_t fileSize = stringOffset + strings.size();
    if (fileSize > kSupportPackMaxBytes ||
        fileSize > std::numeric_limits<size_t>::max()) {
        return {};
    }

    DiskHeader header{};
    std::memcpy(header.magic, kMagic.data(), kMagic.size());
    header.major = kSupportPackFormatMajor;
    header.minor = kSupportPackFormatMinor;
    header.headerSize = sizeof(DiskHeader);
    header.sectionCount = sectionCount;
    header.sectionDirectoryOffset = directoryOffset;
    header.fileSize = fileSize;

    const std::array<DiskSection, sectionCount> sections{{
        {kDescriptorTableSectionType, 0, descriptorOffset, 0, 0,
         kDiskDescriptorStride},
        {kServiceTableSectionType, 0, serviceOffset, serviceBytes,
         static_cast<uint32_t>(diskContracts.size()), sizeof(DiskServiceContract)},
        {kStringPoolSectionType, 0, stringOffset, strings.size(), 0, 1},
    }};

    std::vector<std::byte> bytes(static_cast<size_t>(fileSize), std::byte{0});
    std::memcpy(bytes.data(), &header, sizeof(header));
    std::memcpy(bytes.data() + static_cast<size_t>(directoryOffset),
                sections.data(), static_cast<size_t>(directorySize));
    if (!diskContracts.empty()) {
        std::memcpy(bytes.data() + static_cast<size_t>(serviceOffset),
                    diskContracts.data(), static_cast<size_t>(serviceBytes));
    }
    std::memcpy(bytes.data() + static_cast<size_t>(stringOffset),
                strings.data(), strings.size());

    header.contentHash = hashBytes(bytes);
    std::memcpy(bytes.data(), &header, sizeof(header));
    return bytes;
}

bool ServiceSupportPack::decode(std::span<const std::byte> bytes,
                                std::vector<ServiceContract>& out,
                                ServiceSupportPackError* error) {
    setError(error, ServiceSupportPackError::None);

    // Reuse the canonical v1 container validation, including integrity hash,
    // section bounds/overlap limits and UTF-8 descriptor parsing. Unknown
    // extension sections are intentionally allowed by the core codec.
    SupportPack container;
    SupportPackError containerError = SupportPackError::None;
    if (!SupportPack::decode(bytes, container, &containerError)) {
        (void)containerError;
        setError(error, ServiceSupportPackError::ContainerInvalid);
        return false;
    }

    DiskHeader header{};
    std::memcpy(&header, bytes.data(), sizeof(header));
    const uint64_t directoryBytes =
        static_cast<uint64_t>(header.sectionCount) * sizeof(DiskSection);
    std::vector<DiskSection> storage(header.sectionCount);
    std::memcpy(storage.data(),
                bytes.data() + static_cast<size_t>(header.sectionDirectoryOffset),
                static_cast<size_t>(directoryBytes));
    const std::span<const DiskSection> sections(storage);

    const size_t serviceSectionCount =
        countSections(sections, kServiceTableSectionType);
    if (serviceSectionCount > 1) {
        setError(error, ServiceSupportPackError::DuplicateSection);
        return false;
    }
    if (serviceSectionCount == 0) {
        out.clear();
        return true;
    }

    if (countSections(sections, kStringPoolSectionType) != 1) {
        setError(error, ServiceSupportPackError::InvalidSection);
        return false;
    }
    const DiskSection* serviceSection =
        findSection(sections, kServiceTableSectionType);
    const DiskSection* stringSection =
        findSection(sections, kStringPoolSectionType);
    if (serviceSection == nullptr || stringSection == nullptr ||
        serviceSection->stride != sizeof(DiskServiceContract) ||
        serviceSection->count > kMaxServiceContracts ||
        serviceSection->size !=
            static_cast<uint64_t>(serviceSection->count) * sizeof(DiskServiceContract) ||
        stringSection->stride != 1 || stringSection->size == 0) {
        setError(error, ServiceSupportPackError::InvalidSection);
        return false;
    }

    const auto strings = bytes.subspan(static_cast<size_t>(stringSection->offset),
                                       static_cast<size_t>(stringSection->size));
    if (strings.front() != std::byte{0}) {
        setError(error, ServiceSupportPackError::InvalidSection);
        return false;
    }

    std::vector<ServiceContract> decoded;
    decoded.reserve(serviceSection->count);
    std::unordered_set<std::string> serviceNames;
    serviceNames.reserve(serviceSection->count);
    ServiceContractRegistry validation;
    for (uint32_t index = 0; index < serviceSection->count; ++index) {
        DiskServiceContract disk{};
        const uint64_t offset = serviceSection->offset +
            static_cast<uint64_t>(index) * sizeof(DiskServiceContract);
        std::memcpy(&disk, bytes.data() + static_cast<size_t>(offset), sizeof(disk));
        if (!validDiskEnums(disk) || disk.reserved16 != 0 ||
            disk.reserved32[0] != 0 || disk.reserved32[1] != 0) {
            setError(error, ServiceSupportPackError::InvalidContract);
            return false;
        }

        ServiceContract contract;
        if (!readString(strings, disk.serviceOffset, contract.serviceName) ||
            !readString(strings, disk.targetOffset, contract.target)) {
            setError(error, ServiceSupportPackError::InvalidStringOffset);
            return false;
        }
        contract.strategy = static_cast<ServiceStrategy>(disk.strategy);
        contract.trust = static_cast<SemanticTrust>(disk.trust);
        contract.origin = SemanticOrigin::SupportPack;
        contract.precedence = disk.precedence;
        if (!contract.wellFormed()) {
            setError(error, ServiceSupportPackError::InvalidContract);
            return false;
        }
        if (!serviceNames.emplace(contract.serviceName).second) {
            setError(error, ServiceSupportPackError::DuplicateService);
            return false;
        }
        std::string validationError;
        if (!validation.install(contract, &validationError)) {
            setError(error, ServiceSupportPackError::InvalidContract);
            return false;
        }
        decoded.push_back(std::move(contract));
    }

    out = std::move(decoded);
    return true;
}

bool ServiceSupportPack::load(const std::filesystem::path& path,
                              std::vector<ServiceContract>& out,
                              ServiceSupportPackError* error) {
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream) {
        setError(error, ServiceSupportPackError::Io);
        return false;
    }
    const std::streampos end = stream.tellg();
    if (end < 0) {
        setError(error, ServiceSupportPackError::Io);
        return false;
    }
    const uint64_t fileSize = static_cast<uint64_t>(end);
    if (fileSize > kSupportPackMaxBytes ||
        fileSize > std::numeric_limits<size_t>::max() ||
        fileSize > static_cast<uint64_t>(std::numeric_limits<std::streamsize>::max())) {
        setError(error, ServiceSupportPackError::TooLarge);
        return false;
    }

    std::vector<std::byte> bytes(static_cast<size_t>(fileSize));
    stream.seekg(0, std::ios::beg);
    if (!bytes.empty() &&
        !stream.read(reinterpret_cast<char*>(bytes.data()),
                     static_cast<std::streamsize>(bytes.size()))) {
        setError(error, ServiceSupportPackError::Io);
        return false;
    }
    return decode(bytes, out, error);
}

ServiceSupportPackDirectoryResult ServiceSupportPack::applyDirectory(
    const std::filesystem::path& directory,
    ServiceContractRegistry& registry) {
    ServiceSupportPackDirectoryResult result;
    std::error_code ec;
    if (!std::filesystem::is_directory(directory, ec) || ec) return result;

    std::vector<std::filesystem::path> candidates;
    for (std::filesystem::directory_iterator it(directory, ec), end;
         !ec && it != end; it.increment(ec)) {
        const auto status = it->symlink_status(ec);
        if (ec) break;
        if (!std::filesystem::is_regular_file(status)) continue;
        if (it->path().extension() == kSupportPackExtension) {
            candidates.push_back(it->path());
        }
    }
    if (ec) return result;

    std::sort(candidates.begin(), candidates.end(), [](const auto& left, const auto& right) {
        return left.filename().native() < right.filename().native();
    });

    for (size_t fileIndex = 0; fileIndex < candidates.size(); ++fileIndex) {
        std::vector<ServiceContract> contracts;
        ServiceSupportPackError packError = ServiceSupportPackError::None;
        if (!load(candidates[fileIndex], contracts, &packError)) {
            ++result.filesRejected;
            continue;
        }

        ServiceContractRegistry next = registry;
        bool validLayer = true;
        for (auto& contract : contracts) {
            contract.origin = SemanticOrigin::SupportPack;
            contract.precedence = layeredPrecedence(fileIndex, contract.precedence);
            std::string installError;
            if (!next.install(contract, &installError)) {
                validLayer = false;
                break;
            }
        }
        if (!validLayer) {
            ++result.filesRejected;
            continue;
        }

        registry = std::move(next);
        ++result.filesLoaded;
        result.contractsInstalled += contracts.size();
    }
    return result;
}

const char* serviceSupportPackErrorName(ServiceSupportPackError error) noexcept {
    switch (error) {
        case ServiceSupportPackError::None: return "none";
        case ServiceSupportPackError::Io: return "io";
        case ServiceSupportPackError::TooLarge: return "too-large";
        case ServiceSupportPackError::ContainerInvalid: return "container-invalid";
        case ServiceSupportPackError::DuplicateSection: return "duplicate-section";
        case ServiceSupportPackError::InvalidSection: return "invalid-section";
        case ServiceSupportPackError::InvalidStringOffset: return "invalid-string-offset";
        case ServiceSupportPackError::InvalidContract: return "invalid-contract";
        case ServiceSupportPackError::DuplicateService: return "duplicate-service";
    }
    return "unknown";
}

}  // namespace mosaic::compatibility
