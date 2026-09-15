#include "ElfImage.h"

#include <cstdint>
#include <limits>

namespace mosaic::dependency::android_detail {
namespace {

template <typename T>
bool readLE(std::span<const std::byte> bytes, std::size_t offset, T& out) {
    if (offset > bytes.size() || sizeof(T) > bytes.size() - offset) return false;
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < sizeof(T); ++i)
        value |= static_cast<std::uint64_t>(std::to_integer<std::uint8_t>(bytes[offset + i])) << (i * 8U);
    out = static_cast<T>(value);
    return true;
}
bool within(std::uint64_t offset, std::uint64_t size, std::uint64_t limit) {
    return offset <= limit && size <= limit - offset;
}
core::Status invalid(std::string message) {
    return core::Status::error(core::StatusCode::InvalidFormat, std::move(message));
}
Architecture architecture(std::uint16_t machine) {
    switch (machine) {
        case 3: return Architecture::X86;
        case 40: return Architecture::Armv7;
        case 62: return Architecture::X86_64;
        case 183: return Architecture::Arm64;
        case 243: return Architecture::RiscV64;
        default: return Architecture::Unknown;
    }
}
std::string readCString(std::span<const std::byte> bytes, std::size_t offset, std::size_t end) {
    if (offset >= end || end > bytes.size()) return {};
    std::string value;
    for (std::size_t i = offset; i < end; ++i) {
        const char ch = static_cast<char>(std::to_integer<std::uint8_t>(bytes[i]));
        if (ch == '\0') return value;
        value.push_back(ch);
    }
    return {};
}

}  // namespace

core::Status inspectElf(std::span<const std::byte> bytes, ElfInspection& out) {
    out = {};
    if (bytes.size() < 52 || std::to_integer<std::uint8_t>(bytes[0]) != 0x7f ||
        std::to_integer<std::uint8_t>(bytes[1]) != 'E' || std::to_integer<std::uint8_t>(bytes[2]) != 'L' ||
        std::to_integer<std::uint8_t>(bytes[3]) != 'F') return invalid("Android native library is not ELF");
    const std::uint8_t elfClass = std::to_integer<std::uint8_t>(bytes[4]);
    const std::uint8_t encoding = std::to_integer<std::uint8_t>(bytes[5]);
    if (elfClass != 1 && elfClass != 2) return invalid("Android ELF class is unsupported");
    if (encoding != 1) return core::Status::error(core::StatusCode::Unsupported, "big-endian Android ELF is unsupported");
    std::uint16_t machine = 0;
    if (!readLE(bytes, 18, machine)) return invalid("Android ELF machine field is truncated");
    out.architecture = architecture(machine);
    if (out.architecture == Architecture::Unknown)
        return core::Status::error(core::StatusCode::Unsupported, "Android ELF machine architecture is unsupported");

    std::uint64_t shoff = 0;
    std::uint16_t shentsize = 0, shnum = 0;
    if (elfClass == 2) {
        if (bytes.size() < 64 || !readLE(bytes, 40, shoff) || !readLE(bytes, 58, shentsize) || !readLE(bytes, 60, shnum))
            return invalid("ELF64 section table header is truncated");
        if (shentsize < 64) return invalid("ELF64 section entry size is invalid");
    } else {
        std::uint32_t shoff32 = 0;
        if (!readLE(bytes, 32, shoff32) || !readLE(bytes, 46, shentsize) || !readLE(bytes, 48, shnum))
            return invalid("ELF32 section table header is truncated");
        shoff = shoff32;
        if (shentsize < 40) return invalid("ELF32 section entry size is invalid");
    }
    if (shnum == 0) return core::Status::ok();
    if (!within(shoff, static_cast<std::uint64_t>(shentsize) * shnum, bytes.size()))
        return invalid("Android ELF section table exceeds file bounds");

    struct Section { std::uint32_t type = 0, link = 0; std::uint64_t offset = 0, size = 0, entsize = 0; };
    std::vector<Section> sections(shnum);
    for (std::uint16_t i = 0; i < shnum; ++i) {
        const std::size_t base = static_cast<std::size_t>(shoff) + static_cast<std::size_t>(i) * shentsize;
        auto& section = sections[i];
        if (!readLE(bytes, base + 4, section.type)) return invalid("ELF section type is truncated");
        if (elfClass == 2) {
            if (!readLE(bytes, base + 24, section.offset) || !readLE(bytes, base + 32, section.size) ||
                !readLE(bytes, base + 40, section.link) || !readLE(bytes, base + 56, section.entsize))
                return invalid("ELF64 section metadata is truncated");
        } else {
            std::uint32_t offset = 0, size = 0, entsize = 0;
            if (!readLE(bytes, base + 16, offset) || !readLE(bytes, base + 20, size) ||
                !readLE(bytes, base + 24, section.link) || !readLE(bytes, base + 36, entsize))
                return invalid("ELF32 section metadata is truncated");
            section.offset = offset; section.size = size; section.entsize = entsize;
        }
        if (section.type != 8 && !within(section.offset, section.size, bytes.size()))
            return invalid("ELF section exceeds file bounds");
    }

    for (const auto& symbols : sections) {
        if (symbols.type != 11) continue;  // SHT_DYNSYM
        if (symbols.link >= sections.size()) return invalid("ELF dynsym string-table link is invalid");
        const auto& strings = sections[symbols.link];
        const std::uint64_t minimumEntry = elfClass == 2 ? 24U : 16U;
        const std::uint64_t entrySize = symbols.entsize != 0 ? symbols.entsize : minimumEntry;
        if (entrySize < minimumEntry || symbols.size % entrySize != 0)
            return invalid("ELF dynsym entry size is invalid");
        for (std::uint64_t cursor = 0; cursor < symbols.size; cursor += entrySize) {
            const std::size_t at = static_cast<std::size_t>(symbols.offset + cursor);
            std::uint32_t nameOffset = 0;
            std::uint16_t sectionIndex = 0;
            std::uint8_t info = 0;
            if (!readLE(bytes, at, nameOffset)) return invalid("ELF dynsym name is truncated");
            if (elfClass == 2) {
                if (!readLE(bytes, at + 4, info) || !readLE(bytes, at + 6, sectionIndex))
                    return invalid("ELF64 dynsym metadata is truncated");
            } else {
                if (!readLE(bytes, at + 12, info) || !readLE(bytes, at + 14, sectionIndex))
                    return invalid("ELF32 dynsym metadata is truncated");
            }
            const std::uint8_t binding = info >> 4U;
            const std::uint8_t type = info & 0x0fU;
            if ((binding != 1 && binding != 2) || type == 3 || type == 4 || nameOffset == 0)
                continue;  // global/weak only; ignore SECTION/FILE/anonymous symbols
            if (nameOffset >= strings.size) return invalid("ELF dynsym string offset is invalid");
            auto name = readCString(bytes, static_cast<std::size_t>(strings.offset + nameOffset),
                                    static_cast<std::size_t>(strings.offset + strings.size));
            if (name.empty()) return invalid("ELF dynsym symbol name is missing or unterminated");
            if (sectionIndex == 0) {
                if (std::none_of(out.imports.begin(), out.imports.end(), [&](const auto& existing) {
                        return existing.name == name;
                    }))
                    out.imports.push_back({std::move(name), {}, binding == 2});
            } else if (std::none_of(out.exports.begin(), out.exports.end(), [&](const auto& existing) {
                           return existing.name == name;
                       })) {
                out.exports.push_back({std::move(name)});
            }
        }
    }

    for (const auto& dynamic : sections) {
        if (dynamic.type != 6) continue;  // SHT_DYNAMIC
        if (dynamic.link >= sections.size()) return invalid("ELF dynamic string-table link is invalid");
        const auto& strings = sections[dynamic.link];
        const std::uint64_t entrySize = dynamic.entsize != 0 ? dynamic.entsize : (elfClass == 2 ? 16U : 8U);
        if (entrySize < (elfClass == 2 ? 16U : 8U) || dynamic.size % entrySize != 0)
            return invalid("ELF dynamic section entry size is invalid");
        for (std::uint64_t cursor = 0; cursor < dynamic.size; cursor += entrySize) {
            const std::size_t at = static_cast<std::size_t>(dynamic.offset + cursor);
            std::uint64_t tag = 0, value = 0;
            if (elfClass == 2) {
                if (!readLE(bytes, at, tag) || !readLE(bytes, at + 8, value)) return invalid("ELF64 dynamic entry is truncated");
            } else {
                std::uint32_t tag32 = 0, value32 = 0;
                if (!readLE(bytes, at, tag32) || !readLE(bytes, at + 4, value32)) return invalid("ELF32 dynamic entry is truncated");
                tag = tag32; value = value32;
            }
            if (tag == 0) break;
            if (tag != 1) continue;  // DT_NEEDED
            if (value >= strings.size) return invalid("ELF DT_NEEDED string offset is invalid");
            auto name = readCString(bytes, static_cast<std::size_t>(strings.offset + value),
                                    static_cast<std::size_t>(strings.offset + strings.size));
            if (name.empty()) return invalid("ELF DT_NEEDED string is missing or unterminated");
            out.needed.push_back(std::move(name));
        }
    }
    return core::Status::ok();
}

}  // namespace mosaic::dependency::android_detail
