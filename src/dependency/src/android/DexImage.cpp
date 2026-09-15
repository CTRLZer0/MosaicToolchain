#include "DexImage.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <unordered_set>

namespace mosaic::dependency::android_detail {
namespace {

bool readU32(std::span<const std::byte> bytes, std::size_t offset, std::uint32_t& out) {
    if (offset > bytes.size() || 4 > bytes.size() - offset) return false;
    out = 0;
    for (unsigned i = 0; i < 4; ++i)
        out |= static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(bytes[offset + i])) << (i * 8U);
    return true;
}

core::Status invalid(std::string message) {
    return core::Status::error(core::StatusCode::InvalidFormat, std::move(message));
}

bool tableWithin(std::uint32_t offset, std::uint32_t count, std::uint32_t stride, std::size_t size) {
    const std::uint64_t bytes = static_cast<std::uint64_t>(count) * stride;
    return offset <= size && bytes <= size - offset;
}

bool readUleb128(std::span<const std::byte> bytes, std::size_t& cursor, std::uint32_t& out) {
    out = 0;
    unsigned shift = 0;
    for (unsigned i = 0; i < 5; ++i) {
        if (cursor >= bytes.size()) return false;
        const auto byte = std::to_integer<std::uint8_t>(bytes[cursor++]);
        out |= static_cast<std::uint32_t>(byte & 0x7fU) << shift;
        if ((byte & 0x80U) == 0) return true;
        shift += 7;
    }
    return false;
}

bool dexString(std::span<const std::byte> bytes,
               std::span<const std::uint32_t> stringOffsets,
               std::uint32_t index,
               std::string& out) {
    out.clear();
    if (index >= stringOffsets.size()) return false;
    std::size_t cursor = stringOffsets[index];
    std::uint32_t utf16Length = 0;
    if (!readUleb128(bytes, cursor, utf16Length)) return false;
    (void)utf16Length;
    while (cursor < bytes.size()) {
        const char ch = static_cast<char>(std::to_integer<std::uint8_t>(bytes[cursor++]));
        if (ch == '\0') return true;
        out.push_back(ch);
        if (out.size() > 65'536) return false;
    }
    return false;
}

std::string referencedClass(std::string_view descriptor) {
    while (!descriptor.empty() && descriptor.front() == '[') descriptor.remove_prefix(1);
    if (descriptor.size() >= 2 && descriptor.front() == 'L' && descriptor.back() == ';')
        return std::string(descriptor);
    return {};
}

}  // namespace

core::Status inspectDex(std::span<const std::byte> bytes, DexInspection& out) {
    out = {};
    if (bytes.size() < 8 || std::to_integer<std::uint8_t>(bytes[0]) != 'd' ||
        std::to_integer<std::uint8_t>(bytes[1]) != 'e' ||
        std::to_integer<std::uint8_t>(bytes[2]) != 'x' ||
        std::to_integer<std::uint8_t>(bytes[3]) != '\n')
        return invalid("Android DEX image has invalid magic");

    // Tiny magic-only fixtures remain valid dependency images, but there is no
    // class graph to expose. Real DEX files have a 0x70-byte header.
    if (bytes.size() < 0x70) return core::Status::ok();

    std::uint32_t fileSize = 0, headerSize = 0, endianTag = 0;
    std::uint32_t stringCount = 0, stringOff = 0, typeCount = 0, typeOff = 0;
    std::uint32_t classCount = 0, classOff = 0;
    if (!readU32(bytes, 32, fileSize) || !readU32(bytes, 36, headerSize) ||
        !readU32(bytes, 40, endianTag) || !readU32(bytes, 56, stringCount) ||
        !readU32(bytes, 60, stringOff) || !readU32(bytes, 64, typeCount) ||
        !readU32(bytes, 68, typeOff) || !readU32(bytes, 96, classCount) ||
        !readU32(bytes, 100, classOff))
        return invalid("Android DEX header is truncated");
    if (headerSize < 0x70 || fileSize > bytes.size())
        return invalid("Android DEX header size/file size is invalid");
    if (endianTag != 0x12345678U)
        return core::Status::error(core::StatusCode::Unsupported,
                                   "reverse-endian Android DEX is unsupported");
    if (!tableWithin(stringOff, stringCount, 4, bytes.size()) ||
        !tableWithin(typeOff, typeCount, 4, bytes.size()) ||
        !tableWithin(classOff, classCount, 32, bytes.size()))
        return invalid("Android DEX identifier/class table exceeds file bounds");

    std::vector<std::uint32_t> stringOffsets(stringCount);
    for (std::uint32_t i = 0; i < stringCount; ++i) {
        if (!readU32(bytes, static_cast<std::size_t>(stringOff) + i * 4U, stringOffsets[i]) ||
            stringOffsets[i] >= bytes.size())
            return invalid("Android DEX string_id points outside image");
    }
    std::vector<std::uint32_t> descriptorStrings(typeCount);
    for (std::uint32_t i = 0; i < typeCount; ++i) {
        if (!readU32(bytes, static_cast<std::size_t>(typeOff) + i * 4U, descriptorStrings[i]) ||
            descriptorStrings[i] >= stringCount)
            return invalid("Android DEX type_id has invalid descriptor string index");
    }

    std::unordered_set<std::string> defined;
    defined.reserve(classCount);
    for (std::uint32_t i = 0; i < classCount; ++i) {
        std::uint32_t classIndex = 0;
        if (!readU32(bytes, static_cast<std::size_t>(classOff) + i * 32U, classIndex) ||
            classIndex >= typeCount)
            return invalid("Android DEX class_def has invalid class_idx");
        std::string descriptor;
        if (!dexString(bytes, stringOffsets, descriptorStrings[classIndex], descriptor))
            return invalid("Android DEX class descriptor is malformed");
        auto klass = referencedClass(descriptor);
        if (klass.empty()) return invalid("Android DEX class_def descriptor is not a class type");
        defined.insert(std::move(klass));
    }

    out.definedClasses.assign(defined.begin(), defined.end());
    std::sort(out.definedClasses.begin(), out.definedClasses.end());

    std::unordered_set<std::string> referenced;
    referenced.reserve(typeCount);
    for (std::uint32_t i = 0; i < typeCount; ++i) {
        std::string descriptor;
        if (!dexString(bytes, stringOffsets, descriptorStrings[i], descriptor))
            return invalid("Android DEX type descriptor is malformed");
        auto klass = referencedClass(descriptor);
        if (klass.empty() || defined.contains(klass)) continue;
        referenced.insert(std::move(klass));
    }
    out.referencedClasses.assign(referenced.begin(), referenced.end());
    std::sort(out.referencedClasses.begin(), out.referencedClasses.end());
    return core::Status::ok();
}

}  // namespace mosaic::dependency::android_detail
