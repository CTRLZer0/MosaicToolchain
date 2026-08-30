/*
 * Mosaic — hot-loadable compatibility support pack.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: binary .mosaicpack encoder/decoder and legacy ShimRegistry adapter.
 * Changelog:
 * - 2026-08-30: bound allocations, validate text/flags and reject overlapping sections.
 * - 2026-08-29: make v1 section-directory based for recipes/symbols/signatures expansion.
 * - 2026-08-29: add deterministic directory loading for on-the-fly support updates.
 * - 2026-08-29: initial versioned codec with FNV-1a integrity.
 */
#include <mosaic/compatibility/SupportPack.h>

#include "TextValidation.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <limits>
#include <unordered_map>
#include <unordered_set>

namespace mosaic::compatibility {
namespace {

constexpr std::array<char, 8> kMagic{'M', 'O', 'S', 'P', 'A', 'C', 'K', '\0'};
constexpr uint64_t kAlignment = 8;
constexpr uint64_t kFnvOffsetBasis = 14695981039346656037ULL;
constexpr uint64_t kFnvPrime = 1099511628211ULL;

enum class SectionType : uint32_t {
    DescriptorTable = 1,
    StringPool = 2,
    SelectorTable = 3,
    SymbolTable = 4,
    RecipeBytecode = 5,
    ResourceIndex = 6,
    Signature = 7,
};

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

struct DiskDescriptor {
    uint32_t sdkOffset;
    uint32_t categoryOffset;
    uint32_t componentOffset;
    uint32_t runtimeInstallNameOffset;
    uint32_t notesOffset;
    uint8_t implementation;
    uint8_t maturity;
    uint16_t flags;
    uint32_t reserved[4];
};
#pragma pack(pop)

static_assert(sizeof(DiskHeader) == 64);
static_assert(sizeof(DiskSection) == 32);
static_assert(sizeof(DiskDescriptor) == 40);
static_assert(offsetof(DiskHeader, contentHash) == 40);

uint64_t alignUp(uint64_t value, uint64_t alignment) {
    if (value > std::numeric_limits<uint64_t>::max() - (alignment - 1)) return 0;
    return (value + alignment - 1) & ~(alignment - 1);
}

bool rangeFits(uint64_t offset, uint64_t size, uint64_t total) {
    return offset <= total && size <= total - offset;
}

bool rangesOverlap(uint64_t aOffset, uint64_t aSize, uint64_t bOffset, uint64_t bSize) {
    if (aSize == 0 || bSize == 0) return false;
    return aOffset < bOffset + bSize && bOffset < aOffset + aSize;
}

uint64_t hashBytes(std::span<const std::byte> bytes) {
    uint64_t hash = kFnvOffsetBasis;
    const size_t hashOffset = offsetof(DiskHeader, contentHash);
    for (size_t i = 0; i < bytes.size(); ++i) {
        const uint8_t value = (i >= hashOffset && i < hashOffset + sizeof(uint64_t))
                                  ? 0
                                  : std::to_integer<uint8_t>(bytes[i]);
        hash ^= value;
        hash *= kFnvPrime;
    }
    return hash;
}

void setError(SupportPackError* error, SupportPackError value) {
    if (error != nullptr) *error = value;
}

bool validImplementation(uint8_t value) {
    return value <= static_cast<uint8_t>(ShimImplementation::CompatibilityFallback);
}

bool validMaturity(uint8_t value) {
    return value <= static_cast<uint8_t>(ShimMaturity::StubOnly);
}

bool validDescriptorText(const ShimDescriptor& descriptor) {
    using detail::isValidTextField;
    return isValidTextField(descriptor.sdk, kSupportPackMaxStringBytes, false) &&
           isValidTextField(descriptor.category, kSupportPackMaxStringBytes, false) &&
           isValidTextField(descriptor.component, kSupportPackMaxStringBytes, false) &&
           isValidTextField(descriptor.runtimeInstallName, kSupportPackMaxStringBytes, true) &&
           isValidTextField(descriptor.notes, kSupportPackMaxStringBytes, true);
}

bool readString(std::span<const std::byte> pool, uint32_t offset, std::string& out) {
    if (offset >= pool.size()) return false;
    const char* begin = reinterpret_cast<const char*>(pool.data() + offset);
    const size_t remaining = pool.size() - offset;
    const void* end = std::memchr(begin, '\0', remaining);
    if (end == nullptr) return false;
    const size_t length = static_cast<const char*>(end) - begin;
    if (length > kSupportPackMaxStringBytes) return false;
    out.assign(begin, length);
    return detail::isValidUtf8(out);
}

const DiskSection* findSection(std::span<const DiskSection> sections, SectionType type) {
    const DiskSection* found = nullptr;
    for (const auto& section : sections) {
        if (section.type != static_cast<uint32_t>(type)) continue;
        if (found != nullptr) return nullptr;
        found = &section;
    }
    return found;
}

}  // namespace

std::vector<std::byte> SupportPack::encode(std::span<const ShimDescriptor> descriptors) {
    if (descriptors.size() > kSupportPackMaxDescriptors) return {};

    std::unordered_set<std::string_view> components;
    components.reserve(descriptors.size());
    for (const auto& descriptor : descriptors) {
        if (!validDescriptorText(descriptor) || !components.emplace(descriptor.component).second) {
            return {};
        }
    }

    std::vector<std::byte> strings(1, std::byte{0});
    std::unordered_map<std::string, uint32_t> interned;
    interned.emplace(std::string{}, 0);

    const auto intern = [&strings, &interned](const std::string& value) -> uint32_t {
        if (const auto found = interned.find(value); found != interned.end()) return found->second;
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

    std::vector<DiskDescriptor> diskDescriptors;
    diskDescriptors.reserve(descriptors.size());
    for (const auto& descriptor : descriptors) {
        DiskDescriptor disk{};
        disk.sdkOffset = intern(descriptor.sdk);
        disk.categoryOffset = intern(descriptor.category);
        disk.componentOffset = intern(descriptor.component);
        disk.runtimeInstallNameOffset = intern(descriptor.runtimeInstallName);
        disk.notesOffset = intern(descriptor.notes);
        if (disk.sdkOffset == std::numeric_limits<uint32_t>::max() ||
            disk.categoryOffset == std::numeric_limits<uint32_t>::max() ||
            disk.componentOffset == std::numeric_limits<uint32_t>::max() ||
            disk.runtimeInstallNameOffset == std::numeric_limits<uint32_t>::max() ||
            disk.notesOffset == std::numeric_limits<uint32_t>::max()) {
            return {};
        }
        disk.implementation = static_cast<uint8_t>(descriptor.implementation);
        disk.maturity = static_cast<uint8_t>(descriptor.maturity);
        diskDescriptors.push_back(disk);
    }

    constexpr uint32_t sectionCount = 2;
    const uint64_t directoryOffset = sizeof(DiskHeader);
    const uint64_t directorySize = sectionCount * sizeof(DiskSection);
    const uint64_t descriptorsOffset = alignUp(directoryOffset + directorySize, kAlignment);
    const uint64_t descriptorBytes =
        static_cast<uint64_t>(diskDescriptors.size()) * sizeof(DiskDescriptor);
    const uint64_t stringsOffset = alignUp(descriptorsOffset + descriptorBytes, kAlignment);
    if (descriptorsOffset == 0 || stringsOffset == 0 ||
        stringsOffset > std::numeric_limits<uint64_t>::max() - strings.size()) {
        return {};
    }
    const uint64_t fileSize = stringsOffset + strings.size();
    if (fileSize > kSupportPackMaxBytes || fileSize > std::numeric_limits<size_t>::max()) return {};

    DiskHeader header{};
    std::memcpy(header.magic, kMagic.data(), kMagic.size());
    header.major = kSupportPackFormatMajor;
    header.minor = kSupportPackFormatMinor;
    header.headerSize = sizeof(DiskHeader);
    header.sectionCount = sectionCount;
    header.sectionDirectoryOffset = directoryOffset;
    header.fileSize = fileSize;

    std::array<DiskSection, sectionCount> sections{};
    sections[0] = {
        static_cast<uint32_t>(SectionType::DescriptorTable), 0, descriptorsOffset,
        descriptorBytes, static_cast<uint32_t>(diskDescriptors.size()), sizeof(DiskDescriptor)};
    sections[1] = {static_cast<uint32_t>(SectionType::StringPool), 0, stringsOffset,
                   strings.size(), 0, 1};

    std::vector<std::byte> bytes(static_cast<size_t>(fileSize), std::byte{0});
    std::memcpy(bytes.data(), &header, sizeof(header));
    std::memcpy(bytes.data() + static_cast<size_t>(directoryOffset), sections.data(), directorySize);
    if (!diskDescriptors.empty()) {
        std::memcpy(bytes.data() + static_cast<size_t>(descriptorsOffset),
                    diskDescriptors.data(), static_cast<size_t>(descriptorBytes));
    }
    std::memcpy(bytes.data() + static_cast<size_t>(stringsOffset), strings.data(), strings.size());

    header.contentHash = hashBytes(bytes);
    std::memcpy(bytes.data(), &header, sizeof(header));
    return bytes;
}

bool SupportPack::decode(std::span<const std::byte> bytes, SupportPack& out,
                         SupportPackError* error) {
    setError(error, SupportPackError::None);
    if (bytes.size() < sizeof(DiskHeader)) {
        setError(error, SupportPackError::TooSmall);
        return false;
    }
    if (bytes.size() > kSupportPackMaxBytes) {
        setError(error, SupportPackError::TooLarge);
        return false;
    }

    DiskHeader header{};
    std::memcpy(&header, bytes.data(), sizeof(header));
    if (std::memcmp(header.magic, kMagic.data(), kMagic.size()) != 0) {
        setError(error, SupportPackError::BadMagic);
        return false;
    }
    if (header.major != kSupportPackFormatMajor || header.minor > kSupportPackFormatMinor) {
        setError(error, SupportPackError::UnsupportedVersion);
        return false;
    }
    if (header.flags != 0 || header.reserved[0] != 0 || header.reserved[1] != 0) {
        setError(error, SupportPackError::UnsupportedFlags);
        return false;
    }
    if (header.headerSize != sizeof(DiskHeader) || header.fileSize != bytes.size() ||
        header.sectionDirectoryOffset % kAlignment != 0 || header.sectionCount == 0 ||
        header.sectionCount > kSupportPackMaxSections) {
        setError(error, SupportPackError::MalformedLayout);
        return false;
    }
    const uint64_t directorySize = static_cast<uint64_t>(header.sectionCount) * sizeof(DiskSection);
    if (header.sectionDirectoryOffset < header.headerSize ||
        !rangeFits(header.sectionDirectoryOffset, directorySize, header.fileSize)) {
        setError(error, SupportPackError::MalformedLayout);
        return false;
    }
    if (hashBytes(bytes) != header.contentHash) {
        setError(error, SupportPackError::IntegrityMismatch);
        return false;
    }

    std::vector<DiskSection> sectionStorage(header.sectionCount);
    std::memcpy(sectionStorage.data(),
                bytes.data() + static_cast<size_t>(header.sectionDirectoryOffset),
                static_cast<size_t>(directorySize));
    const std::span<const DiskSection> sections(sectionStorage);
    const uint64_t payloadFloor = header.sectionDirectoryOffset + directorySize;
    for (size_t i = 0; i < sections.size(); ++i) {
        const auto& section = sections[i];
        if (section.flags != 0 || section.offset % kAlignment != 0 ||
            !rangeFits(section.offset, section.size, header.fileSize) ||
            section.offset < payloadFloor) {
            setError(error, section.flags != 0
                                ? SupportPackError::UnsupportedFlags
                                : SupportPackError::MalformedLayout);
            return false;
        }
        for (size_t j = 0; j < i; ++j) {
            if (rangesOverlap(section.offset, section.size,
                              sections[j].offset, sections[j].size)) {
                setError(error, SupportPackError::OverlappingSections);
                return false;
            }
        }
    }

    const DiskSection* descriptorSection = findSection(sections, SectionType::DescriptorTable);
    const DiskSection* stringSection = findSection(sections, SectionType::StringPool);
    if (descriptorSection == nullptr || stringSection == nullptr ||
        descriptorSection->stride != sizeof(DiskDescriptor) ||
        descriptorSection->count > kSupportPackMaxDescriptors ||
        descriptorSection->size !=
            static_cast<uint64_t>(descriptorSection->count) * sizeof(DiskDescriptor) ||
        stringSection->stride != 1 || stringSection->size == 0) {
        setError(error, SupportPackError::MalformedLayout);
        return false;
    }

    const auto strings = bytes.subspan(static_cast<size_t>(stringSection->offset),
                                       static_cast<size_t>(stringSection->size));
    if (strings.front() != std::byte{0}) {
        setError(error, SupportPackError::MalformedLayout);
        return false;
    }

    std::vector<ShimDescriptor> decoded;
    decoded.reserve(descriptorSection->count);
    std::unordered_set<std::string> components;
    components.reserve(descriptorSection->count);
    for (uint32_t i = 0; i < descriptorSection->count; ++i) {
        DiskDescriptor disk{};
        const uint64_t offset = descriptorSection->offset +
                                static_cast<uint64_t>(i) * sizeof(DiskDescriptor);
        std::memcpy(&disk, bytes.data() + static_cast<size_t>(offset), sizeof(disk));
        if (!validImplementation(disk.implementation) || !validMaturity(disk.maturity) ||
            disk.flags != 0 || std::any_of(std::begin(disk.reserved), std::end(disk.reserved),
                                          [](uint32_t value) { return value != 0; })) {
            setError(error, disk.flags != 0
                                ? SupportPackError::UnsupportedFlags
                                : SupportPackError::InvalidDescriptor);
            return false;
        }

        ShimDescriptor descriptor;
        if (!readString(strings, disk.sdkOffset, descriptor.sdk) ||
            !readString(strings, disk.categoryOffset, descriptor.category) ||
            !readString(strings, disk.componentOffset, descriptor.component) ||
            !readString(strings, disk.runtimeInstallNameOffset, descriptor.runtimeInstallName) ||
            !readString(strings, disk.notesOffset, descriptor.notes)) {
            setError(error, SupportPackError::InvalidStringOffset);
            return false;
        }
        if (!validDescriptorText(descriptor)) {
            setError(error, SupportPackError::InvalidDescriptor);
            return false;
        }
        if (!components.emplace(descriptor.component).second) {
            setError(error, SupportPackError::DuplicateComponent);
            return false;
        }
        descriptor.implementation = static_cast<ShimImplementation>(disk.implementation);
        descriptor.maturity = static_cast<ShimMaturity>(disk.maturity);
        decoded.push_back(std::move(descriptor));
    }

    out = SupportPack(std::move(decoded));
    return true;
}

bool SupportPack::load(const std::filesystem::path& path, SupportPack& out,
                       SupportPackError* error) {
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream) {
        setError(error, SupportPackError::Io);
        return false;
    }
    const std::streampos end = stream.tellg();
    if (end < 0) {
        setError(error, SupportPackError::Io);
        return false;
    }
    const uint64_t fileSize = static_cast<uint64_t>(end);
    if (fileSize > kSupportPackMaxBytes) {
        setError(error, SupportPackError::TooLarge);
        return false;
    }
    if (fileSize > std::numeric_limits<size_t>::max() ||
        fileSize > static_cast<uint64_t>(std::numeric_limits<std::streamsize>::max())) {
        setError(error, SupportPackError::TooLarge);
        return false;
    }
    const size_t size = static_cast<size_t>(fileSize);
    std::vector<std::byte> bytes(size);
    stream.seekg(0, std::ios::beg);
    if (!bytes.empty() &&
        !stream.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(size))) {
        setError(error, SupportPackError::Io);
        return false;
    }
    return decode(bytes, out, error);
}

SupportPackDirectoryResult SupportPack::applyDirectory(const std::filesystem::path& directory,
                                                       ShimRegistry& registry) {
    SupportPackDirectoryResult result;
    std::error_code ec;
    if (!std::filesystem::is_directory(directory, ec) || ec) return result;

    std::vector<std::filesystem::path> candidates;
    for (std::filesystem::directory_iterator it(directory, ec), end; !ec && it != end;
         it.increment(ec)) {
        const auto status = it->symlink_status(ec);
        if (ec) break;
        if (!std::filesystem::is_regular_file(status)) continue;
        const auto& path = it->path();
        if (path.extension() == kSupportPackExtension) candidates.push_back(path);
    }
    if (ec) return result;

    std::sort(candidates.begin(), candidates.end(), [](const auto& lhs, const auto& rhs) {
        return lhs.filename().native() < rhs.filename().native();
    });
    for (const auto& path : candidates) {
        SupportPack pack;
        SupportPackError error = SupportPackError::None;
        if (!load(path, pack, &error)) {
            ++result.rejected;
            continue;
        }
        pack.applyTo(registry);
        ++result.loaded;
    }
    return result;
}

void SupportPack::applyTo(ShimRegistry& registry) const {
    for (const auto& descriptor : descriptors_) registry.registerShim(descriptor);
}

const char* supportPackErrorName(SupportPackError error) noexcept {
    switch (error) {
        case SupportPackError::None: return "none";
        case SupportPackError::Io: return "io";
        case SupportPackError::TooSmall: return "too-small";
        case SupportPackError::TooLarge: return "too-large";
        case SupportPackError::BadMagic: return "bad-magic";
        case SupportPackError::UnsupportedVersion: return "unsupported-version";
        case SupportPackError::UnsupportedFlags: return "unsupported-flags";
        case SupportPackError::MalformedLayout: return "malformed-layout";
        case SupportPackError::OverlappingSections: return "overlapping-sections";
        case SupportPackError::InvalidStringOffset: return "invalid-string-offset";
        case SupportPackError::InvalidDescriptor: return "invalid-descriptor";
        case SupportPackError::DuplicateComponent: return "duplicate-component";
        case SupportPackError::IntegrityMismatch: return "integrity-mismatch";
    }
    return "unknown";
}

}  // namespace mosaic::compatibility
