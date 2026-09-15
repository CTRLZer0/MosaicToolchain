#include "DexImage.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <map>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace mosaic::dependency::android_detail {
namespace {

bool readU16(std::span<const std::byte> bytes, std::size_t offset, std::uint16_t& out) {
    if (offset > bytes.size() || 2 > bytes.size() - offset) return false;
    out = static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(bytes[offset])) |
          (static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(bytes[offset + 1])) << 8U);
    return true;
}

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

bool typeDescriptor(std::span<const std::byte> bytes,
                    std::span<const std::uint32_t> stringOffsets,
                    std::span<const std::uint32_t> descriptorStrings,
                    std::uint32_t typeIndex, std::string& out) {
    if (typeIndex >= descriptorStrings.size()) return false;
    return dexString(bytes, stringOffsets, descriptorStrings[typeIndex], out);
}

bool prototypeDescriptor(std::span<const std::byte> bytes,
                         std::span<const std::uint32_t> stringOffsets,
                         std::span<const std::uint32_t> descriptorStrings,
                         std::span<const std::byte> protoIds, std::uint32_t protoIndex,
                         std::string& out) {
    out.clear();
    constexpr std::size_t kProtoStride = 12;
    if (protoIndex >= protoIds.size() / kProtoStride) return false;
    const std::size_t offset = static_cast<std::size_t>(protoIndex) * kProtoStride;
    std::uint32_t returnType = 0, parametersOff = 0;
    if (!readU32(protoIds, offset + 4, returnType) || !readU32(protoIds, offset + 8, parametersOff))
        return false;
    out.push_back('(');
    if (parametersOff != 0) {
        std::uint32_t count = 0;
        if (!readU32(bytes, parametersOff, count)) return false;
        if (count > 65'536U) return false;
        const std::uint64_t end = static_cast<std::uint64_t>(parametersOff) + 4U +
                                  static_cast<std::uint64_t>(count) * 2U;
        if (end > bytes.size()) return false;
        for (std::uint32_t index = 0; index < count; ++index) {
            std::uint16_t typeIndex = 0;
            if (!readU16(bytes, static_cast<std::size_t>(parametersOff) + 4U + index * 2U, typeIndex))
                return false;
            std::string descriptor;
            if (!typeDescriptor(bytes, stringOffsets, descriptorStrings, typeIndex, descriptor))
                return false;
            out += descriptor;
        }
    }
    out.push_back(')');
    std::string result;
    if (!typeDescriptor(bytes, stringOffsets, descriptorStrings, returnType, result)) return false;
    out += result;
    return true;
}


bool instructionWidth(std::span<const std::byte> bytes, std::size_t insnsOff,
                      std::uint32_t insnsSize, std::uint32_t pc, std::uint32_t& out) {
    out = 0;
    auto unit = [&](std::uint32_t at, std::uint16_t& value) {
        return at < insnsSize && readU16(bytes, insnsOff + static_cast<std::size_t>(at) * 2U, value);
    };
    std::uint16_t first = 0;
    if (!unit(pc, first)) return false;
    const auto opcode = static_cast<std::uint8_t>(first & 0xffU);
    if (opcode == 0x00U) {
        if (first == 0x0000U) { out = 1; return true; }
        std::uint16_t size16 = 0;
        if (!unit(pc + 1U, size16)) return false;
        if (first == 0x0100U) out = 4U + static_cast<std::uint32_t>(size16) * 2U;
        else if (first == 0x0200U) out = 2U + static_cast<std::uint32_t>(size16) * 4U;
        else if (first == 0x0300U) {
            std::uint16_t lo = 0, hi = 0;
            if (!unit(pc + 2U, lo) || !unit(pc + 3U, hi)) return false;
            const std::uint32_t count = static_cast<std::uint32_t>(lo) |
                                        (static_cast<std::uint32_t>(hi) << 16U);
            const std::uint64_t dataBytes = static_cast<std::uint64_t>(size16) * count;
            if (dataBytes > std::numeric_limits<std::uint32_t>::max()) return false;
            out = 4U + static_cast<std::uint32_t>((dataBytes + 1U) / 2U);
        } else return false;
        return out != 0 && pc <= insnsSize && out <= insnsSize - pc;
    }
    if (opcode == 0x18U) out = 5;
    else if (opcode == 0xfaU || opcode == 0xfbU) out = 4;
    else if (opcode == 0x03U || opcode == 0x06U || opcode == 0x09U || opcode == 0x14U ||
             opcode == 0x17U || opcode == 0x1bU || opcode == 0x24U || opcode == 0x25U ||
             opcode == 0x26U || opcode == 0x2aU || opcode == 0x2bU || opcode == 0x2cU ||
             (opcode >= 0x6eU && opcode <= 0x72U) || (opcode >= 0x74U && opcode <= 0x78U) ||
             opcode == 0xfcU || opcode == 0xfdU) out = 3;
    else if (opcode == 0x02U || opcode == 0x05U || opcode == 0x08U || opcode == 0x13U ||
             opcode == 0x15U || opcode == 0x16U || opcode == 0x19U || opcode == 0x1aU ||
             opcode == 0x1cU || opcode == 0x1fU || opcode == 0x20U || opcode == 0x22U ||
             opcode == 0x23U || opcode == 0x29U || (opcode >= 0x2dU && opcode <= 0x3dU) ||
             (opcode >= 0x44U && opcode <= 0x6dU) || (opcode >= 0x90U && opcode <= 0xafU) ||
             (opcode >= 0xd0U && opcode <= 0xe2U) || opcode == 0xfeU || opcode == 0xffU) out = 2;
    else if ((opcode >= 0xe3U && opcode <= 0xf9U) || opcode == 0x73U ||
             (opcode >= 0x79U && opcode <= 0x7aU) || (opcode >= 0x3eU && opcode <= 0x43U))
        return false;
    else out = 1;
    return pc <= insnsSize && out <= insnsSize - pc;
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
    std::uint32_t protoCount = 0, protoOff = 0, fieldCount = 0, fieldOff = 0;
    std::uint32_t methodCount = 0, methodOff = 0, classCount = 0, classOff = 0;
    if (!readU32(bytes, 32, fileSize) || !readU32(bytes, 36, headerSize) ||
        !readU32(bytes, 40, endianTag) || !readU32(bytes, 56, stringCount) ||
        !readU32(bytes, 60, stringOff) || !readU32(bytes, 64, typeCount) ||
        !readU32(bytes, 68, typeOff) || !readU32(bytes, 72, protoCount) ||
        !readU32(bytes, 76, protoOff) || !readU32(bytes, 80, fieldCount) ||
        !readU32(bytes, 84, fieldOff) || !readU32(bytes, 88, methodCount) ||
        !readU32(bytes, 92, methodOff) || !readU32(bytes, 96, classCount) ||
        !readU32(bytes, 100, classOff))
        return invalid("Android DEX header is truncated");
    if (headerSize < 0x70 || fileSize > bytes.size())
        return invalid("Android DEX header size/file size is invalid");
    if (endianTag != 0x12345678U)
        return core::Status::error(core::StatusCode::Unsupported,
                                   "reverse-endian Android DEX is unsupported");
    if (!tableWithin(stringOff, stringCount, 4, bytes.size()) ||
        !tableWithin(typeOff, typeCount, 4, bytes.size()) ||
        !tableWithin(protoOff, protoCount, 12, bytes.size()) ||
        !tableWithin(fieldOff, fieldCount, 8, bytes.size()) ||
        !tableWithin(methodOff, methodCount, 8, bytes.size()) ||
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

    for (std::uint32_t i = 0; i < classCount; ++i) {
        const std::size_t offset = static_cast<std::size_t>(classOff) + i * 32U;
        std::uint32_t classIndex = 0, superclassIndex = 0, interfacesOff = 0;
        if (!readU32(bytes, offset, classIndex) || !readU32(bytes, offset + 8U, superclassIndex) ||
            !readU32(bytes, offset + 12U, interfacesOff) || classIndex >= typeCount)
            return invalid("Android DEX class_def hierarchy metadata is invalid");
        std::string klass;
        if (!typeDescriptor(bytes, stringOffsets, descriptorStrings, classIndex, klass))
            return invalid("Android DEX class hierarchy type cannot be decoded");
        if (superclassIndex != 0xffffffffU) {
            std::string supertype;
            if (!typeDescriptor(bytes, stringOffsets, descriptorStrings, superclassIndex, supertype))
                return invalid("Android DEX superclass type cannot be decoded");
            out.typeRelations.push_back({klass, std::move(supertype), false});
        }
        if (interfacesOff != 0) {
            std::uint32_t count = 0;
            if (!readU32(bytes, interfacesOff, count) ||
                static_cast<std::uint64_t>(interfacesOff) + 4U + static_cast<std::uint64_t>(count) * 2U > bytes.size())
                return invalid("Android DEX interface type_list is malformed");
            for (std::uint32_t n = 0; n < count; ++n) {
                std::uint16_t typeIndex = 0;
                if (!readU16(bytes, static_cast<std::size_t>(interfacesOff) + 4U + n * 2U, typeIndex))
                    return invalid("Android DEX interface type index is truncated");
                std::string interfaceType;
                if (!typeDescriptor(bytes, stringOffsets, descriptorStrings, typeIndex, interfaceType))
                    return invalid("Android DEX interface type cannot be decoded");
                out.typeRelations.push_back({klass, std::move(interfaceType), true});
            }
        }
    }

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
    {
        std::vector<std::string> sorted(referenced.begin(), referenced.end());
        std::sort(sorted.begin(), sorted.end());
        for (auto& name : sorted) out.referencedClasses.push_back({std::move(name), 1});
    }

    const auto protoIds = bytes.subspan(protoOff, static_cast<std::size_t>(protoCount) * 12U);
    std::vector<std::string> methodSymbols(methodCount);
    for (std::uint32_t i = 0; i < methodCount; ++i) {
        const std::size_t offset = static_cast<std::size_t>(methodOff) + i * 8U;
        std::uint16_t classIndex = 0, protoIndex = 0;
        std::uint32_t nameIndex = 0;
        if (!readU16(bytes, offset, classIndex) || !readU16(bytes, offset + 2, protoIndex) ||
            !readU32(bytes, offset + 4, nameIndex) || classIndex >= typeCount ||
            protoIndex >= protoCount || nameIndex >= stringCount)
            return invalid("Android DEX method_id table contains invalid index");
        std::string owner, name, prototype;
        if (!typeDescriptor(bytes, stringOffsets, descriptorStrings, classIndex, owner) ||
            !dexString(bytes, stringOffsets, nameIndex, name) ||
            !prototypeDescriptor(bytes, stringOffsets, descriptorStrings, protoIds, protoIndex, prototype))
            return invalid("Android DEX method_id cannot be decoded");
        methodSymbols[i] = owner + "->" + name + prototype;
    }

    std::vector<std::string> fieldSymbols(fieldCount);
    for (std::uint32_t i = 0; i < fieldCount; ++i) {
        const std::size_t offset = static_cast<std::size_t>(fieldOff) + i * 8U;
        std::uint16_t classIndex = 0, typeIndex = 0;
        std::uint32_t nameIndex = 0;
        if (!readU16(bytes, offset, classIndex) || !readU16(bytes, offset + 2, typeIndex) ||
            !readU32(bytes, offset + 4, nameIndex) || classIndex >= typeCount ||
            typeIndex >= typeCount || nameIndex >= stringCount)
            return invalid("Android DEX field_id table contains invalid index");
        std::string owner, type, name;
        if (!typeDescriptor(bytes, stringOffsets, descriptorStrings, classIndex, owner) ||
            !typeDescriptor(bytes, stringOffsets, descriptorStrings, typeIndex, type) ||
            !dexString(bytes, stringOffsets, nameIndex, name))
            return invalid("Android DEX field_id cannot be decoded");
        fieldSymbols[i] = owner + "->" + name + ":" + type;
    }

    std::unordered_map<std::string, std::uint32_t> methodReferences;
    std::unordered_map<std::string, std::uint32_t> fieldReferences;
    std::map<std::tuple<std::string, std::string, bool>, std::uint32_t> callEdges;
    std::map<std::pair<std::string, std::string>, std::uint32_t> fieldEdges;
    std::unordered_set<std::string> definedMethods;
    std::unordered_set<std::string> instantiatedTypes;

    auto scanCode = [&](std::string_view caller, std::uint32_t codeOff) -> core::Status {
        if (codeOff > bytes.size() || 16U > bytes.size() - codeOff)
            return invalid("Android DEX code_item header is truncated");
        std::uint32_t insnsSize = 0;
        if (!readU32(bytes, static_cast<std::size_t>(codeOff) + 12U, insnsSize))
            return invalid("Android DEX code_item instruction count is truncated");
        const std::size_t insnsOff = static_cast<std::size_t>(codeOff) + 16U;
        if (static_cast<std::uint64_t>(insnsSize) * 2U > bytes.size() - insnsOff)
            return invalid("Android DEX code_item instructions exceed image bounds");
        for (std::uint32_t pc = 0; pc < insnsSize;) {
            std::uint16_t first = 0;
            if (!readU16(bytes, insnsOff + static_cast<std::size_t>(pc) * 2U, first))
                return invalid("Android DEX instruction is truncated");
            const auto opcode = static_cast<std::uint8_t>(first & 0xffU);
            std::uint32_t width = 0;
            if (!instructionWidth(bytes, insnsOff, insnsSize, pc, width))
                return invalid("Android DEX code_item contains unsupported or malformed opcode");
            const bool normalInvoke = (opcode >= 0x6eU && opcode <= 0x72U) ||
                                      (opcode >= 0x74U && opcode <= 0x78U);
            const bool polymorphicInvoke = opcode == 0xfaU || opcode == 0xfbU;
            if (opcode == 0x22U) {
                std::uint16_t typeIndex = 0;
                if (!readU16(bytes, insnsOff + static_cast<std::size_t>(pc + 1U) * 2U, typeIndex))
                    return invalid("Android DEX new-instance type index is truncated");
                std::string instantiated;
                if (!typeDescriptor(bytes, stringOffsets, descriptorStrings, typeIndex, instantiated))
                    return invalid("Android DEX new-instance type cannot be decoded");
                if (!instantiated.empty()) instantiatedTypes.insert(std::move(instantiated));
            }
            if (normalInvoke || polymorphicInvoke) {
                std::uint16_t methodIndex = 0;
                if (!readU16(bytes, insnsOff + static_cast<std::size_t>(pc + 1U) * 2U, methodIndex) ||
                    methodIndex >= methodSymbols.size())
                    return invalid("Android DEX invoke uses invalid method index");
                const auto& target = methodSymbols[methodIndex];
                const bool dynamicDispatch = opcode == 0x6eU || opcode == 0x72U ||
                                             opcode == 0x74U || opcode == 0x78U;
                ++callEdges[{std::string(caller), target, dynamicDispatch}];
                const auto owner = referencedClass(target.substr(0, target.find("->")));
                if (!owner.empty() && !defined.contains(owner)) ++methodReferences[target];
            } else if (opcode >= 0x52U && opcode <= 0x6dU) {
                std::uint16_t fieldIndex = 0;
                if (!readU16(bytes, insnsOff + static_cast<std::size_t>(pc + 1U) * 2U, fieldIndex) ||
                    fieldIndex >= fieldSymbols.size())
                    return invalid("Android DEX field opcode uses invalid field index");
                const auto& target = fieldSymbols[fieldIndex];
                ++fieldEdges[{std::string(caller), target}];
                const auto owner = referencedClass(target.substr(0, target.find("->")));
                if (!owner.empty() && !defined.contains(owner)) ++fieldReferences[target];
            }
            pc += width;
        }
        return core::Status::ok();
    };

    for (std::uint32_t i = 0; i < classCount; ++i) {
        std::uint32_t classDataOff = 0;
        if (!readU32(bytes, static_cast<std::size_t>(classOff) + i * 32U + 24U, classDataOff))
            return invalid("Android DEX class_def class_data_off is truncated");
        if (classDataOff == 0) continue;
        std::size_t cursor = classDataOff;
        std::uint32_t staticFields = 0, instanceFields = 0, directMethods = 0, virtualMethods = 0;
        if (!readUleb128(bytes, cursor, staticFields) || !readUleb128(bytes, cursor, instanceFields) ||
            !readUleb128(bytes, cursor, directMethods) || !readUleb128(bytes, cursor, virtualMethods))
            return invalid("Android DEX class_data header is malformed");
        auto skipFields = [&](std::uint32_t count) -> bool {
            std::uint32_t index = 0, access = 0;
            for (std::uint32_t n = 0; n < count; ++n)
                if (!readUleb128(bytes, cursor, index) || !readUleb128(bytes, cursor, access)) return false;
            return true;
        };
        if (!skipFields(staticFields) || !skipFields(instanceFields))
            return invalid("Android DEX encoded_field list is malformed");
        auto readMethods = [&](std::uint32_t count) -> core::Status {
            std::uint32_t methodIndex = 0;
            for (std::uint32_t n = 0; n < count; ++n) {
                std::uint32_t diff = 0, access = 0, codeOff = 0;
                if (!readUleb128(bytes, cursor, diff) || !readUleb128(bytes, cursor, access) ||
                    !readUleb128(bytes, cursor, codeOff))
                    return invalid("Android DEX encoded_method list is malformed");
                if (diff > methodCount - std::min(methodIndex, methodCount))
                    return invalid("Android DEX encoded_method index overflows method table");
                methodIndex += diff;
                if (methodIndex >= methodSymbols.size())
                    return invalid("Android DEX encoded_method index is invalid");
                const auto& symbol = methodSymbols[methodIndex];
                definedMethods.insert(symbol);
                if (codeOff != 0) {
                    auto status = scanCode(symbol, codeOff);
                    if (!status) return status;
                }
                (void)access;
            }
            return core::Status::ok();
        };
        auto status = readMethods(directMethods); if (!status) return status;
        status = readMethods(virtualMethods); if (!status) return status;
    }

    out.definedMethods.assign(definedMethods.begin(), definedMethods.end());
    std::sort(out.definedMethods.begin(), out.definedMethods.end());
    out.instantiatedTypes.assign(instantiatedTypes.begin(), instantiatedTypes.end());
    std::sort(out.instantiatedTypes.begin(), out.instantiatedTypes.end());
    for (const auto& symbol : methodSymbols) {
        const auto ownerEnd = symbol.find("->");
        if (ownerEnd == std::string::npos || defined.contains(symbol.substr(0, ownerEnd))) continue;
        methodReferences.try_emplace(symbol, 0U);
    }
    for (const auto& symbol : fieldSymbols) {
        const auto ownerEnd = symbol.find("->");
        if (ownerEnd == std::string::npos || defined.contains(symbol.substr(0, ownerEnd))) continue;
        fieldReferences.try_emplace(symbol, 0U);
    }
    for (auto& [name, count] : methodReferences)
        out.referencedMethods.push_back({name, std::max(1U, count)});
    for (auto& [name, count] : fieldReferences)
        out.referencedFields.push_back({name, std::max(1U, count)});
    std::sort(out.referencedMethods.begin(), out.referencedMethods.end(),
              [](const auto& a, const auto& b) { return a.name < b.name; });
    std::sort(out.referencedFields.begin(), out.referencedFields.end(),
              [](const auto& a, const auto& b) { return a.name < b.name; });
    for (const auto& [edge, count] : callEdges)
        out.referenceEdges.push_back({std::get<0>(edge), std::get<1>(edge), true,
                                      std::get<2>(edge), count});
    for (const auto& [edge, count] : fieldEdges)
        out.referenceEdges.push_back({edge.first, edge.second, false, false, count});
    std::sort(out.referenceEdges.begin(), out.referenceEdges.end(), [](const auto& a, const auto& b) {
        if (a.from != b.from) return a.from < b.from;
        if (a.to != b.to) return a.to < b.to;
        return a.call > b.call;
    });
    return core::Status::ok();
}

}  // namespace mosaic::dependency::android_detail
