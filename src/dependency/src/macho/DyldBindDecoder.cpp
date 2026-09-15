#include "DyldBindDecoder.h"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <string>

namespace mosaic::dependency::macho {
namespace {

constexpr std::uint8_t kOpcodeMask = 0xf0U;
constexpr std::uint8_t kImmediateMask = 0x0fU;
constexpr std::uint8_t kDone = 0x00U;
constexpr std::uint8_t kSetDylibOrdinalImm = 0x10U;
constexpr std::uint8_t kSetDylibOrdinalULEB = 0x20U;
constexpr std::uint8_t kSetDylibSpecialImm = 0x30U;
constexpr std::uint8_t kSetSymbolTrailingFlagsImm = 0x40U;
constexpr std::uint8_t kSetTypeImm = 0x50U;
constexpr std::uint8_t kSetAddendSLEB = 0x60U;
constexpr std::uint8_t kSetSegmentAndOffsetULEB = 0x70U;
constexpr std::uint8_t kAddAddressULEB = 0x80U;
constexpr std::uint8_t kDoBind = 0x90U;
constexpr std::uint8_t kDoBindAddAddressULEB = 0xa0U;
constexpr std::uint8_t kDoBindAddAddressImmScaled = 0xb0U;
constexpr std::uint8_t kDoBindULEBTimesSkippingULEB = 0xc0U;
constexpr std::uint8_t kThreaded = 0xd0U;
constexpr std::uint8_t kBindTypePointer = 1U;
constexpr std::uint8_t kBindTypeTextAbsolute32 = 2U;
constexpr std::uint8_t kBindTypeTextPCRelative32 = 3U;
constexpr std::uint8_t kWeakImportFlag = 0x01U;
constexpr std::uint8_t kKnownSymbolFlags = 0x09U;
constexpr std::uint64_t kMaximumOperations = 1'000'000U;

core::Status invalid(std::string_view message) {
  return core::Status::error(core::StatusCode::InvalidFormat, message);
}

core::Status unsupported(std::string_view message) {
  return core::Status::error(core::StatusCode::Unsupported, message);
}

std::uint8_t byte(std::span<const std::byte> bytes, std::size_t offset) {
  return std::to_integer<std::uint8_t>(bytes[offset]);
}

core::Status readULEB128(std::span<const std::byte> bytes, std::size_t &cursor,
                         std::uint64_t &out) {
  std::uint64_t value = 0;
  unsigned shift = 0;
  for (unsigned count = 0; count < 10U; ++count) {
    if (cursor >= bytes.size())
      return invalid("Mach-O dyld bind ULEB128 is truncated");
    const std::uint8_t current = byte(bytes, cursor++);
    const std::uint64_t payload = current & 0x7fU;
    if (shift >= 64U ||
        payload > (std::numeric_limits<std::uint64_t>::max() >> shift)) {
      return invalid("Mach-O dyld bind ULEB128 overflows");
    }
    value |= payload << shift;
    if ((current & 0x80U) == 0U) {
      out = value;
      return core::Status::ok();
    }
    shift += 7U;
  }
  return invalid("Mach-O dyld bind ULEB128 exceeds maximum length");
}

core::Status readSLEB128(std::span<const std::byte> bytes, std::size_t &cursor,
                         std::int64_t &out) {
  std::uint64_t value = 0;
  unsigned shift = 0;
  std::uint8_t current = 0;
  for (unsigned count = 0; count < 10U; ++count) {
    if (cursor >= bytes.size())
      return invalid("Mach-O dyld bind SLEB128 is truncated");
    current = byte(bytes, cursor++);
    value |= static_cast<std::uint64_t>(current & 0x7fU) << shift;
    shift += 7U;
    if ((current & 0x80U) == 0U) {
      if (shift < 64U && (current & 0x40U) != 0U)
        value |= (~std::uint64_t{0}) << shift;
      out = static_cast<std::int64_t>(value);
      return core::Status::ok();
    }
  }
  return invalid("Mach-O dyld bind SLEB128 exceeds maximum length");
}

enum class StreamKind { Regular, Weak, Lazy };

struct BindState {
  std::uint8_t type = kBindTypePointer;
  std::size_t segmentIndex = 0;
  std::uint64_t segmentOffset = 0;
  bool segmentSelected = false;
  std::int32_t libraryOrdinal = 0;
  bool libraryOrdinalSet = false;
  std::string symbol;
  bool weakImport = false;
  std::int64_t addend = 0;
};

std::string providerForOrdinal(const ParsedImage &image, std::int32_t ordinal) {
  if (ordinal > 0 &&
      static_cast<std::size_t>(ordinal) <= image.dependencies.size()) {
    return image.dependencies[static_cast<std::size_t>(ordinal - 1)].name;
  }
  switch (ordinal) {
  case 0:
    return "<self>";
  case -1:
    return "<main-executable>";
  case -2:
    return "<flat-namespace>";
  case -3:
    return "<weak-lookup>";
  default:
    return {};
  }
}

core::Status advance(BindState &state, std::uint64_t amount, std::uint8_t pointerSize) {
  if (pointerSize == 4U) {
    // Classic 32-bit dyld performs address arithmetic in uintptr_t. Historical
    // linkers encode backwards moves as large ULEBs whose low 32 bits are a
    // negative delta, so preserve modulo-2^32 arithmetic before range checking.
    const std::uint32_t current = static_cast<std::uint32_t>(state.segmentOffset);
    const std::uint32_t delta = static_cast<std::uint32_t>(amount);
    state.segmentOffset = static_cast<std::uint32_t>(current + delta);
    return core::Status::ok();
  }
  if (amount > std::numeric_limits<std::uint64_t>::max() - state.segmentOffset)
    return invalid("Mach-O dyld bind address advance overflows");
  state.segmentOffset += amount;
  return core::Status::ok();
}

core::Status advancePastPointer(BindState &state, std::uint8_t pointerSize,
                                std::uint64_t extra) {
  auto status = advance(state, pointerSize, pointerSize);
  if (!status) return status;
  return advance(state, extra, pointerSize);
}

bool sameImport(const SymbolImport &lhs, const SymbolImport &rhs) {
  return lhs.name == rhs.name && lhs.provider == rhs.provider &&
         lhs.weak == rhs.weak;
}

core::Status emit(const ParsedImage &image, const BindState &state,
                  StreamKind stream, std::vector<SymbolImport> &imports,
                  std::uint64_t &operationCount) {
  if (++operationCount > kMaximumOperations) {
    return core::Status::error(core::StatusCode::ResourceExhausted,
                               "Mach-O dyld bind operation limit exceeded");
  }
  if (!state.segmentSelected || state.segmentIndex >= image.segments.size()) {
    return invalid("Mach-O dyld bind has no valid selected segment");
  }
  const auto &segment = image.segments[state.segmentIndex];
  if (segment.virtualSize < image.pointerSize ||
      state.segmentOffset > segment.virtualSize - image.pointerSize) {
    return invalid("Mach-O dyld bind location exceeds selected segment");
  }
  if (!state.libraryOrdinalSet)
    return invalid("Mach-O dyld bind has no library ordinal");
  if (state.symbol.empty())
    return invalid("Mach-O dyld bind has no symbol name");
  if (state.type != kBindTypePointer && state.type != kBindTypeTextAbsolute32 &&
      state.type != kBindTypeTextPCRelative32) {
    return unsupported("Mach-O dyld bind type is unsupported");
  }
  const std::string provider = providerForOrdinal(image, state.libraryOrdinal);
  if (provider.empty())
    return invalid("Mach-O dyld bind library ordinal is invalid");
  SymbolImport imported{state.symbol, provider,
                        state.weakImport || stream == StreamKind::Weak};
  if (std::none_of(imports.begin(), imports.end(), [&](const auto &existing) {
        return sameImport(existing, imported);
      })) {
    imports.push_back(std::move(imported));
  }
  return core::Status::ok();
}

core::Status decodeStream(std::span<const std::byte> bytes,
                          const ParsedImage &image, StreamKind stream,
                          std::vector<SymbolImport> &imports) {
  BindState state;
  if (stream == StreamKind::Weak) {
    state.libraryOrdinal = -3;
    state.libraryOrdinalSet = true;
  }
  std::size_t cursor = 0;
  std::uint64_t operationCount = 0;
  while (cursor < bytes.size()) {
    const std::uint8_t encoded = byte(bytes, cursor++);
    const std::uint8_t opcode = encoded & kOpcodeMask;
    const std::uint8_t immediate = encoded & kImmediateMask;
    core::Status status;
    switch (opcode) {
    case kDone:
      if (stream != StreamKind::Lazy)
        return core::Status::ok();
      state = BindState{};
      break;
    case kSetDylibOrdinalImm:
      state.libraryOrdinal = immediate;
      state.libraryOrdinalSet = true;
      break;
    case kSetDylibOrdinalULEB: {
      std::uint64_t ordinal = 0;
      status = readULEB128(bytes, cursor, ordinal);
      if (!status)
        return status;
      if (ordinal > static_cast<std::uint64_t>(
                        std::numeric_limits<std::int32_t>::max())) {
        return invalid("Mach-O dyld bind library ordinal exceeds signed range");
      }
      state.libraryOrdinal = static_cast<std::int32_t>(ordinal);
      state.libraryOrdinalSet = true;
      break;
    }
    case kSetDylibSpecialImm:
      state.libraryOrdinal =
          immediate == 0U ? 0 : static_cast<std::int32_t>(immediate) - 16;
      state.libraryOrdinalSet = true;
      break;
    case kSetSymbolTrailingFlagsImm: {
      if ((immediate & ~kKnownSymbolFlags) != 0U) {
        return unsupported("Mach-O dyld bind symbol flags are unsupported");
      }
      const std::size_t start = cursor;
      while (cursor < bytes.size() && byte(bytes, cursor) != 0U)
        ++cursor;
      if (cursor >= bytes.size())
        return invalid("Mach-O dyld bind symbol is not terminated");
      if (cursor == start)
        return invalid("Mach-O dyld bind symbol is empty");
      state.symbol.assign(reinterpret_cast<const char *>(bytes.data() + start),
                          cursor - start);
      state.weakImport = (immediate & kWeakImportFlag) != 0U;
      ++cursor;
      break;
    }
    case kSetTypeImm:
      if (immediate != kBindTypePointer &&
          immediate != kBindTypeTextAbsolute32 &&
          immediate != kBindTypeTextPCRelative32) {
        return unsupported("Mach-O dyld bind selects an unsupported bind type");
      }
      state.type = immediate;
      break;
    case kSetAddendSLEB:
      status = readSLEB128(bytes, cursor, state.addend);
      if (!status)
        return status;
      break;
    case kSetSegmentAndOffsetULEB:
      if (immediate >= image.segments.size()) {
        return invalid("Mach-O dyld bind selects an invalid segment");
      }
      state.segmentIndex = immediate;
      state.segmentSelected = true;
      {
        std::uint64_t offset = 0;
        status = readULEB128(bytes, cursor, offset);
        if (!status) return status;
        state.segmentOffset = image.pointerSize == 4U ? static_cast<std::uint32_t>(offset) : offset;
      }
      break;
    case kAddAddressULEB: {
      std::uint64_t amount = 0;
      status = readULEB128(bytes, cursor, amount);
      if (!status)
        return status;
      status = advance(state, amount, image.pointerSize);
      if (!status)
        return status;
      break;
    }
    case kDoBind:
      status = emit(image, state, stream, imports, operationCount);
      if (!status)
        return status;
      status = advancePastPointer(state, image.pointerSize, 0U);
      if (!status)
        return status;
      break;
    case kDoBindAddAddressULEB: {
      status = emit(image, state, stream, imports, operationCount);
      if (!status)
        return status;
      std::uint64_t skip = 0;
      status = readULEB128(bytes, cursor, skip);
      if (!status)
        return status;
      status = advancePastPointer(state, image.pointerSize, skip);
      if (!status)
        return status;
      break;
    }
    case kDoBindAddAddressImmScaled:
      status = emit(image, state, stream, imports, operationCount);
      if (!status)
        return status;
      status = advancePastPointer(state, image.pointerSize,
                                  static_cast<std::uint64_t>(immediate) *
                                      image.pointerSize);
      if (!status)
        return status;
      break;
    case kDoBindULEBTimesSkippingULEB: {
      std::uint64_t count = 0;
      std::uint64_t skip = 0;
      status = readULEB128(bytes, cursor, count);
      if (!status)
        return status;
      status = readULEB128(bytes, cursor, skip);
      if (!status)
        return status;
      if (count > kMaximumOperations - operationCount) {
        return core::Status::error(
            core::StatusCode::ResourceExhausted,
            "Mach-O dyld bind repeat count exceeds limit");
      }
      for (std::uint64_t index = 0; index < count; ++index) {
        status = emit(image, state, stream, imports, operationCount);
        if (!status)
          return status;
        status = advancePastPointer(state, image.pointerSize, skip);
        if (!status)
          return status;
      }
      break;
    }
    case kThreaded:
      return unsupported(
          "Mach-O threaded/chained dyld bind opcodes are unsupported");
    default:
      return unsupported("Mach-O dyld bind opcode is unsupported");
    }
  }
  return core::Status::ok();
}

core::Status decodeRange(std::span<const std::byte> slice,
                         const ParsedImage &image, const DataRange &range,
                         StreamKind kind, std::vector<SymbolImport> &imports) {
  if (range.size == 0U)
    return core::Status::ok();
  if (range.offset > slice.size() || range.size > slice.size() - range.offset) {
    return invalid("Mach-O dyld bind range exceeds selected slice");
  }
  return decodeStream(slice.subspan(static_cast<std::size_t>(range.offset),
                                    static_cast<std::size_t>(range.size)),
                      image, kind, imports);
}

} // namespace

core::Status decodeClassicBindings(std::span<const std::byte> slice,
                                   const ParsedImage &image,
                                   std::vector<SymbolImport> &out) {
  if (image.chainedFixups.has_value()) {
    return unsupported("Mach-O chained-fixup imports are not implemented by "
                       "the classic bind decoder");
  }
  if (!image.dyldInfo.has_value()) {
    out.clear();
    return core::Status::ok();
  }
  std::vector<SymbolImport> decoded;
  auto status = decodeRange(slice, image, image.dyldInfo->bind,
                            StreamKind::Regular, decoded);
  if (!status)
    return status;
  status = decodeRange(slice, image, image.dyldInfo->weakBind, StreamKind::Weak,
                       decoded);
  if (!status)
    return status;
  status = decodeRange(slice, image, image.dyldInfo->lazyBind, StreamKind::Lazy,
                       decoded);
  if (!status)
    return status;
  out = std::move(decoded);
  return core::Status::ok();
}

} // namespace mosaic::dependency::macho
