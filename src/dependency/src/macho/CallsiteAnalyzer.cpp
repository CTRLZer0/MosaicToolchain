#include "CallsiteAnalyzer.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <queue>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace mosaic::dependency::macho {
namespace {

constexpr std::uint32_t kSectionTypeMask = 0xffU;
constexpr std::uint32_t kSymbolStubs = 0x8U;
constexpr std::uint32_t kAttrSomeInstructions = 0x00000400U;
constexpr std::uint32_t kAttrPureInstructions = 0x80000000U;
constexpr std::uint32_t kIndirectSymbolLocal = 0x80000000U;
constexpr std::uint32_t kIndirectSymbolAbs = 0x40000000U;
constexpr std::uint8_t kNStab = 0xe0U;
constexpr std::uint8_t kNType = 0x0eU;
constexpr std::uint8_t kNSect = 0x0eU;
constexpr std::uint16_t kArmThumbDef = 0x0008U;

core::Status invalid(std::string_view message) {
  return core::Status::error(core::StatusCode::InvalidFormat, message);
}

bool rangeFits(std::uint64_t offset, std::uint64_t size, std::size_t limit) {
  return offset <= limit && size <= static_cast<std::uint64_t>(limit) - offset;
}

std::uint16_t le16(std::span<const std::byte> bytes, std::size_t offset) {
  return static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(bytes[offset])) |
         (static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(bytes[offset + 1U])) << 8U);
}

std::uint32_t le32(std::span<const std::byte> bytes, std::size_t offset) {
  return static_cast<std::uint32_t>(le16(bytes, offset)) |
         (static_cast<std::uint32_t>(le16(bytes, offset + 2U)) << 16U);
}

std::int64_t signExtend(std::uint64_t value, unsigned bits) {
  const std::uint64_t sign = std::uint64_t{1} << (bits - 1U);
  return static_cast<std::int64_t>((value ^ sign) - sign);
}

bool executableSection(const Section& section) {
  if ((section.flags & kSectionTypeMask) == kSymbolStubs) return false;
  return section.sectionName == "__text" ||
         (section.flags & (kAttrSomeInstructions | kAttrPureInstructions)) != 0U;
}

enum class Arm32Mode { Arm, Thumb, Unknown };

struct FunctionRange {
  std::string name;
  const Section* section = nullptr;
  std::uint64_t start = 0;
  std::uint64_t end = 0;
  Arm32Mode arm32Mode = Arm32Mode::Unknown;
};

std::string syntheticFunctionName(std::uint64_t address) {
  std::ostringstream stream;
  stream << "@macho:0x" << std::hex << address;
  return stream.str();
}

const Section* executableSectionContaining(const ParsedImage& image, std::uint64_t address) {
  for (const auto& section : image.sections) {
    if (!executableSection(section)) continue;
    if (address >= section.address && address < section.address + section.size) return &section;
  }
  return nullptr;
}

std::vector<FunctionRange> functions(const ParsedImage& image) {
  const bool arm32 = image.target.architecture == Architecture::Armv7 ||
                     image.target.architecture == Architecture::Armv7s;
  std::unordered_map<std::uint64_t, const ParsedSymbol*> symbolAt;
  std::unordered_map<std::uint64_t, Arm32Mode> modeAt;
  for (const auto& symbol : image.symbols) {
    if (symbol.name.empty() || (symbol.type & kNStab) != 0U ||
        (symbol.type & kNType) != kNSect || symbol.section == 0U ||
        symbol.section > image.sections.size()) continue;
    const std::uint64_t address = arm32 ? (symbol.value & ~std::uint64_t{1U}) : symbol.value;
    const auto& section = image.sections[symbol.section - 1U];
    if (!executableSection(section) || address < section.address ||
        address >= section.address + section.size) continue;
    symbolAt.try_emplace(address, &symbol);
    if (arm32)
      modeAt[address] = ((symbol.description & kArmThumbDef) != 0U || (symbol.value & 1U) != 0U)
                            ? Arm32Mode::Thumb
                            : Arm32Mode::Arm;
  }

  std::vector<std::uint64_t> starts;
  starts.reserve(image.functionStarts.size() + symbolAt.size());
  for (const auto encoded : image.functionStarts) {
    const std::uint64_t address = arm32 ? (encoded & ~std::uint64_t{1U}) : encoded;
    starts.push_back(address);
    if (arm32 && (encoded & 1U) != 0U) modeAt[address] = Arm32Mode::Thumb;
  }
  for (const auto& [address, _] : symbolAt) starts.push_back(address);
  std::sort(starts.begin(), starts.end());
  starts.erase(std::unique(starts.begin(), starts.end()), starts.end());

  std::vector<FunctionRange> result;
  result.reserve(starts.size());
  for (const auto address : starts) {
    const auto* section = executableSectionContaining(image, address);
    if (section == nullptr) continue;
    FunctionRange range;
    range.start = address;
    range.end = section->address + section->size;
    range.section = section;
    if (const auto found = symbolAt.find(address); found != symbolAt.end())
      range.name = found->second->name;
    else
      range.name = syntheticFunctionName(address);
    if (const auto mode = modeAt.find(address); mode != modeAt.end())
      range.arm32Mode = mode->second;
    result.push_back(std::move(range));
  }
  std::sort(result.begin(), result.end(), [](const auto& lhs, const auto& rhs) {
    if (lhs.section != rhs.section) return lhs.section < rhs.section;
    return lhs.start < rhs.start;
  });
  for (std::size_t i = 0; i < result.size(); ++i) {
    for (std::size_t next = i + 1U; next < result.size(); ++next) {
      if (result[next].section != result[i].section) break;
      if (result[next].start > result[i].start) {
        result[i].end = std::min(result[i].end, result[next].start);
        break;
      }
    }
  }
  return result;
}

std::unordered_map<std::uint64_t, std::string> stubTargets(const ParsedImage& image) {
  std::unordered_map<std::uint64_t, std::string> result;
  for (const auto& section : image.sections) {
    if ((section.flags & kSectionTypeMask) != kSymbolStubs || section.reserved2 == 0U)
      continue;
    const std::uint64_t count = section.size / section.reserved2;
    for (std::uint64_t index = 0; index < count; ++index) {
      const std::uint64_t indirectIndex = static_cast<std::uint64_t>(section.reserved1) + index;
      if (indirectIndex >= image.indirectSymbols.size()) break;
      const std::uint32_t symbolIndex = image.indirectSymbols[static_cast<std::size_t>(indirectIndex)];
      if ((symbolIndex & (kIndirectSymbolLocal | kIndirectSymbolAbs)) != 0U ||
          symbolIndex >= image.symbols.size()) continue;
      const auto& symbol = image.symbols[symbolIndex];
      if (symbol.name.empty()) continue;
      result.emplace(section.address + index * section.reserved2, symbol.name);
    }
  }
  return result;
}

void addEdge(std::string_view from, std::string_view to,
             std::vector<ReferenceEdge>& out,
             std::unordered_map<std::string, std::size_t>& indexes) {
  if (from.empty() || to.empty()) return;
  std::string key(from);
  key.push_back('\x1f');
  key.append(to);
  if (const auto found = indexes.find(key); found != indexes.end()) {
    auto& count = out[found->second].count;
    if (count != std::numeric_limits<std::uint32_t>::max()) ++count;
    return;
  }
  indexes.emplace(std::move(key), out.size());
  out.push_back({std::string(from), std::string(to), ReferenceKind::Call, 1U, false});
}

std::optional<std::uint64_t> armBranchTarget(std::uint32_t instruction,
                                             std::uint64_t address) {
  if ((instruction & 0x0f000000U) == 0x0b000000U) {
    const auto delta = signExtend(static_cast<std::uint64_t>(instruction & 0x00ffffffU) << 2U, 26U);
    return static_cast<std::uint64_t>(static_cast<std::int64_t>(address + 8U) + delta);
  }
  if ((instruction & 0xfe000000U) == 0xfa000000U) {
    const std::uint64_t encoded =
        (static_cast<std::uint64_t>(instruction & 0x00ffffffU) << 2U) |
        (static_cast<std::uint64_t>((instruction >> 24U) & 1U) << 1U);
    const auto delta = signExtend(encoded, 26U);
    return static_cast<std::uint64_t>(static_cast<std::int64_t>((address + 8U) & ~3ULL) + delta);
  }
  return std::nullopt;
}

std::optional<std::uint64_t> thumbBranchTarget(std::uint16_t first, std::uint16_t second,
                                               std::uint64_t address) {
  if ((first & 0xf800U) != 0xf000U) return std::nullopt;
  const std::uint32_t s = (first >> 10U) & 1U;
  const std::uint32_t j1 = (second >> 13U) & 1U;
  const std::uint32_t j2 = (second >> 11U) & 1U;
  const std::uint32_t i1 = (~(j1 ^ s)) & 1U;
  const std::uint32_t i2 = (~(j2 ^ s)) & 1U;
  std::uint32_t encoded = 0U;
  std::uint64_t pc = address + 4U;
  if ((second & 0xd000U) == 0xd000U) {
    encoded = (s << 24U) | (i1 << 23U) | (i2 << 22U) |
              ((first & 0x03ffU) << 12U) | ((second & 0x07ffU) << 1U);
  } else if ((second & 0xd001U) == 0xc000U) {
    // Thumb-2 BLX immediate switches to ARM state. Its low two offset bits are
    // zero and the architectural PC is word-aligned before adding imm32.
    encoded = (s << 24U) | (i1 << 23U) | (i2 << 22U) |
              ((first & 0x03ffU) << 12U) | (((second >> 1U) & 0x03ffU) << 2U);
    pc &= ~std::uint64_t{3U};
  } else {
    return std::nullopt;
  }
  const auto delta = signExtend(encoded, 25U);
  return static_cast<std::uint64_t>(static_cast<std::int64_t>(pc) + delta);
}

std::optional<std::uint64_t> arm64BranchTarget(std::uint32_t instruction,
                                               std::uint64_t address) {
  if ((instruction & 0xfc000000U) != 0x94000000U) return std::nullopt;
  const auto delta = signExtend(static_cast<std::uint64_t>(instruction & 0x03ffffffU) << 2U, 28U);
  return static_cast<std::uint64_t>(static_cast<std::int64_t>(address) + delta);
}

}  // namespace

core::Status analyzeCallsites(std::span<const std::byte> slice,
                              const ParsedImage& image,
                              std::vector<ReferenceEdge>& out,
                              std::span<const std::string> roots) {
  out.clear();
  auto targets = stubTargets(image);
  const auto functionRanges = functions(image);
  for (const auto& function : functionRanges) targets.try_emplace(function.start, function.name);
  if (targets.empty()) return core::Status::ok();

  std::unordered_map<std::string, std::size_t> indexes;
  std::unordered_map<std::uint64_t, std::size_t> functionAt;
  std::unordered_map<std::string_view, std::vector<std::size_t>> functionsByName;
  std::vector<bool> scheduled;
  std::queue<std::size_t> pending;
  const bool selective = !roots.empty();
  if (selective) {
    functionAt.reserve(functionRanges.size());
    functionsByName.reserve(functionRanges.size());
    scheduled.resize(functionRanges.size(), false);
    for (std::size_t index = 0; index < functionRanges.size(); ++index) {
      functionAt.try_emplace(functionRanges[index].start, index);
      functionsByName[functionRanges[index].name].push_back(index);
    }
    for (const auto& root : roots) {
      const auto found = functionsByName.find(root);
      if (found == functionsByName.end()) continue;
      for (const auto index : found->second) {
        if (scheduled[index]) continue;
        scheduled[index] = true;
        pending.push(index);
      }
    }
  }

  auto scan = [&](std::size_t functionIndex) -> core::Status {
    const auto& function = functionRanges[functionIndex];
    if (function.end <= function.start) return core::Status::ok();
    const std::uint64_t relative = function.start - function.section->address;
    const std::uint64_t bytes = function.end - function.start;
    const std::uint64_t fileOffset = function.section->fileOffset + relative;
    if (!rangeFits(fileOffset, bytes, slice.size()))
      return invalid("Mach-O executable section exceeds selected slice");

    const auto record = [&](std::uint64_t target) {
      const auto found = targets.find(target);
      if (found == targets.end()) return;
      addEdge(function.name, found->second, out, indexes);
      if (!selective) return;
      const auto local = functionAt.find(target);
      if (local == functionAt.end() || scheduled[local->second]) return;
      scheduled[local->second] = true;
      pending.push(local->second);
    };

    if (image.target.architecture == Architecture::Arm64 ||
        image.target.architecture == Architecture::Arm64e) {
      for (std::uint64_t offset = 0; offset + 4U <= bytes; offset += 4U) {
        const auto target = arm64BranchTarget(
            le32(slice, static_cast<std::size_t>(fileOffset + offset)),
            function.start + offset);
        if (target) record(*target);
      }
    } else if (image.target.architecture == Architecture::Armv7 ||
               image.target.architecture == Architecture::Armv7s) {
      if (function.arm32Mode != Arm32Mode::Arm) {
        for (std::uint64_t offset = 0; offset + 4U <= bytes; offset += 2U) {
          const auto target = thumbBranchTarget(
              le16(slice, static_cast<std::size_t>(fileOffset + offset)),
              le16(slice, static_cast<std::size_t>(fileOffset + offset + 2U)),
              function.start + offset);
          if (target) record(*target);
        }
      }
      if (function.arm32Mode != Arm32Mode::Thumb) {
        for (std::uint64_t offset = 0; offset + 4U <= bytes; offset += 4U) {
          const auto target = armBranchTarget(
              le32(slice, static_cast<std::size_t>(fileOffset + offset)),
              function.start + offset);
          if (target) record(*target);
        }
      }
    }
    return core::Status::ok();
  };

  if (!selective) {
    for (std::size_t index = 0; index < functionRanges.size(); ++index) {
      auto status = scan(index);
      if (!status) return status;
    }
  } else {
    while (!pending.empty()) {
      const auto index = pending.front();
      pending.pop();
      auto status = scan(index);
      if (!status) return status;
    }
  }
  return core::Status::ok();
}

}  // namespace mosaic::dependency::macho
