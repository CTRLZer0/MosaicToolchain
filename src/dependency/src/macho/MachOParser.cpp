#include "MachOParser.h"

#include "MachOFile.h"
#include "CallsiteAnalyzer.h"

#include <algorithm>
#include <cstdint>
#include <system_error>
#include <cstring>
#include <limits>
#include <span>
#include <string_view>
#include <utility>
#include <unordered_set>

#include "DyldBindDecoder.h"
#include "ExportTrie.h"

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace mosaic::dependency::macho {
namespace {

constexpr std::uint32_t kSegment32 = 0x1U;
constexpr std::uint32_t kSymtab = 0x2U;
constexpr std::uint32_t kDysymtab = 0xbU;
constexpr std::uint32_t kLoadDylib = 0xcU;
constexpr std::uint32_t kIdDylib = 0xdU;
constexpr std::uint32_t kSegment64 = 0x19U;
constexpr std::uint32_t kLazyLoadDylib = 0x20U;
constexpr std::uint32_t kDyldInfo = 0x22U;
constexpr std::uint32_t kVersionMinMacOSX = 0x24U;
constexpr std::uint32_t kFunctionStarts = 0x26U;
constexpr std::uint32_t kVersionMinIPhoneOS = 0x25U;
constexpr std::uint32_t kVersionMinTVOS = 0x2fU;
constexpr std::uint32_t kVersionMinWatchOS = 0x30U;
constexpr std::uint32_t kSourceVersion = 0x2aU;
constexpr std::uint32_t kBuildVersion = 0x32U;
constexpr std::uint32_t kLoadWeakDylib = 0x80000018U;
constexpr std::uint32_t kRPath = 0x8000001cU;
constexpr std::uint32_t kReexportDylib = 0x8000001fU;
constexpr std::uint32_t kDyldInfoOnly = 0x80000022U;
constexpr std::uint32_t kLoadUpwardDylib = 0x80000023U;
constexpr std::uint32_t kDyldExportsTrie = 0x80000033U;
constexpr std::uint32_t kDyldChainedFixups = 0x80000034U;

constexpr std::uint8_t kNStab = 0xe0U;
constexpr std::uint8_t kNType = 0x0eU;
constexpr std::uint8_t kNExt = 0x01U;
constexpr std::uint8_t kNUndef = 0x00U;
constexpr std::uint16_t kNWeakRef = 0x0040U;

core::Status invalid(std::string_view message) {
  return core::Status::error(core::StatusCode::InvalidFormat, message);
}

core::Status unsupported(std::string_view message) {
  return core::Status::error(core::StatusCode::Unsupported, message);
}

class ReadOnlyFileView {
public:
  ReadOnlyFileView() = default;
  ReadOnlyFileView(const ReadOnlyFileView&) = delete;
  ReadOnlyFileView& operator=(const ReadOnlyFileView&) = delete;
  ~ReadOnlyFileView() { reset(); }

  core::Status open(const std::filesystem::path& path) {
    reset();
    std::error_code ec;
    const auto rawSize = std::filesystem::file_size(path, ec);
    if (ec)
      return core::Status::error(core::StatusCode::NotFound,
                                 "Mach-O image size could not be read");
    if (rawSize == 0U) return invalid("Mach-O image is empty");
    constexpr std::uint64_t kMaximumMappedImageBytes = 1024ULL * 1024ULL * 1024ULL;
    if (rawSize > kMaximumMappedImageBytes || rawSize > std::numeric_limits<std::size_t>::max())
      return core::Status::error(core::StatusCode::ResourceExhausted,
                                 "Mach-O image exceeds inspection size limit");
    size_ = static_cast<std::size_t>(rawSize);
#if defined(_WIN32)
    file_ = CreateFileW(path.c_str(), GENERIC_READ,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file_ == INVALID_HANDLE_VALUE) { reset(); return core::Status::error(core::StatusCode::NotFound, "Mach-O image could not be mapped"); }
    LARGE_INTEGER mappedSize{};
    if (!GetFileSizeEx(file_, &mappedSize) || mappedSize.QuadPart < 0 ||
        static_cast<std::uint64_t>(mappedSize.QuadPart) != rawSize) {
      reset(); return invalid("Mach-O image size changed while preparing mapping");
    }
    mapping_ = CreateFileMappingW(file_, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!mapping_) { reset(); return core::Status::error(core::StatusCode::InternalError, "Mach-O file mapping could not be created"); }
    const auto view = MapViewOfFile(mapping_, FILE_MAP_READ, 0, 0, 0);
    if (!view) { reset(); return core::Status::error(core::StatusCode::InternalError, "Mach-O file mapping view could not be created"); }
    data_ = reinterpret_cast<const std::byte*>(view);
#else
    const int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) { reset(); return core::Status::error(core::StatusCode::NotFound, "Mach-O image could not be mapped"); }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_size < 0 || static_cast<std::uint64_t>(st.st_size) != rawSize) {
      ::close(fd); reset(); return invalid("Mach-O image size changed while preparing mapping");
    }
    void* view = ::mmap(nullptr, size_, PROT_READ, MAP_PRIVATE, fd, 0);
    ::close(fd);
    if (view == MAP_FAILED) { reset(); return core::Status::error(core::StatusCode::InternalError, "Mach-O file mapping could not be created"); }
    data_ = reinterpret_cast<const std::byte*>(view);
#endif
    return core::Status::ok();
  }

  std::span<const std::byte> bytes() const noexcept { return {data_, size_}; }

private:
  void reset() noexcept {
#if defined(_WIN32)
    if (data_) UnmapViewOfFile(data_);
    if (mapping_) CloseHandle(mapping_);
    if (file_ != INVALID_HANDLE_VALUE) CloseHandle(file_);
    file_ = INVALID_HANDLE_VALUE; mapping_ = nullptr;
#else
    if (data_ && size_ != 0U) ::munmap(const_cast<std::byte*>(data_), size_);
#endif
    data_ = nullptr; size_ = 0U;
  }

  const std::byte* data_ = nullptr;
  std::size_t size_ = 0U;
#if defined(_WIN32)
  HANDLE file_ = INVALID_HANDLE_VALUE;
  HANDLE mapping_ = nullptr;
#endif
};

core::Status commandString(std::span<const std::byte> slice,
                           std::uint64_t commandOffset,
                           std::uint32_t commandSize, std::uint32_t minimumSize,
                           Endian endian, std::string &out) {
  if (commandSize < minimumSize)
    return invalid("Mach-O string load command is truncated");
  const std::uint32_t stringOffset = u32(slice, commandOffset + 8U, endian);
  if (stringOffset >= commandSize)
    return invalid("Mach-O load-command string offset exceeds command");
  const std::uint64_t start = commandOffset + stringOffset;
  const std::uint64_t end = commandOffset + commandSize;
  std::uint64_t cursor = start;
  while (cursor < end && u8(slice, cursor) != 0U)
    ++cursor;
  if (cursor >= end)
    return invalid("Mach-O load-command string is not terminated");
  out.assign(reinterpret_cast<const char *>(slice.data() + start),
             static_cast<std::size_t>(cursor - start));
  if (out.empty())
    return invalid("Mach-O load-command string is empty");
  return core::Status::ok();
}

std::string fixedName(std::span<const std::byte> slice, std::uint64_t offset) {
  std::size_t length = 0;
  while (length < 16U && u8(slice, offset + length) != 0U) ++length;
  return std::string(reinterpret_cast<const char*>(slice.data() + offset), length);
}

Version packedVersion(std::uint32_t value) {
  return {value >> 16U, (value >> 8U) & 0xffU, value & 0xffU};
}

SourceVersion packedSourceVersion(std::uint64_t value) {
  return {static_cast<std::uint32_t>(value >> 40U),
          static_cast<std::uint32_t>((value >> 30U) & 0x3ffU),
          static_cast<std::uint32_t>((value >> 20U) & 0x3ffU),
          static_cast<std::uint32_t>((value >> 10U) & 0x3ffU),
          static_cast<std::uint32_t>(value & 0x3ffU)};
}

Platform platformForBuildVersion(std::uint32_t value) {
  switch (value) {
  case 1U:
    return Platform::MacOS;
  case 2U:
  case 3U:
  case 4U:
  case 7U:
    return Platform::IOS;
  case 6U:
    return Platform::MacOS;
  default:
    return Platform::Unknown;
  }
}

bool isDependencyCommand(std::uint32_t command) {
  return command == kLoadDylib || command == kLoadWeakDylib ||
         command == kReexportDylib || command == kLoadUpwardDylib ||
         command == kLazyLoadDylib;
}

core::Status parseSymbolTable(std::span<const std::byte> slice, Endian endian,
                              const ParsedImage &image,
                              std::vector<SymbolImport> &imports,
                              std::vector<SymbolExport> &exports,
                              std::vector<ParsedSymbol> &symbols,
                              bool retainSymbols) {
  if (!image.symbolTable.has_value()) {
    symbols.clear();
    return core::Status::ok();
  }
  const auto &table = *image.symbolTable;
  const std::uint64_t entrySize = image.pointerSize == 8U ? 16U : 12U;
  if (!rangeFits(table.symbolOffset,
                 static_cast<std::uint64_t>(table.symbolCount) * entrySize,
                 slice.size()) ||
      !rangeFits(table.stringOffset, table.stringSize, slice.size())) {
    return invalid("Mach-O symbol table exceeds selected slice bounds");
  }
  symbols.clear();
  if (retainSymbols) symbols.resize(table.symbolCount);

  // Export tries and bind opcodes can populate these vectors before the nlist
  // table is decoded. Keep one membership index for the whole pass instead of
  // repeatedly scanning ever-growing vectors (quadratic on large toolchains).
  std::unordered_set<std::string> importNames;
  std::unordered_set<std::string> exportNames;
  const auto expectedNames = static_cast<std::size_t>(
      std::min<std::uint32_t>(table.symbolCount, 64U * 1024U));
  importNames.reserve(imports.size() + expectedNames);
  exportNames.reserve(exports.size() + expectedNames);
  for (const auto& imported : imports) importNames.insert(imported.name);
  for (const auto& exported : exports) exportNames.insert(exported.name);
  for (std::uint32_t index = 0; index < table.symbolCount; ++index) {
    const std::uint64_t entry =
        table.symbolOffset + static_cast<std::uint64_t>(index) * entrySize;
    const std::uint32_t stringIndex = u32(slice, entry, endian);
    const std::uint8_t type = u8(slice, entry + 4U);
    const std::uint16_t description = u16(slice, entry + 6U, endian);
    ParsedSymbol* stored = retainSymbols ? &symbols[index] : nullptr;
    if (stored != nullptr) {
      stored->type = type;
      stored->section = u8(slice, entry + 5U);
      stored->description = description;
      stored->value = image.pointerSize == 8U ? u64(slice, entry + 8U, endian)
                                              : u32(slice, entry + 8U, endian);
    }
    if (stringIndex == 0U) continue;
    if (stringIndex >= table.stringSize)
      return invalid("Mach-O symbol name exceeds string table bounds");
    const std::uint64_t nameStart = table.stringOffset + stringIndex;
    const std::uint64_t nameEnd = table.stringOffset + table.stringSize;
    const auto* begin = reinterpret_cast<const char *>(slice.data() + nameStart);
    const auto available = static_cast<std::size_t>(nameEnd - nameStart);
    const auto* terminator = static_cast<const char*>(std::memchr(begin, 0, available));
    if (terminator == nullptr)
      return invalid("Mach-O symbol name is not terminated");
    const std::string_view name(begin, static_cast<std::size_t>(terminator - begin));
    if (stored != nullptr) stored->name.assign(name);
    if (name.empty() || (type & kNStab) != 0U || (type & kNExt) == 0U) continue;
    if ((type & kNType) == kNUndef) {
      if (importNames.emplace(name).second)
        imports.push_back({std::string(name), {}, (description & kNWeakRef) != 0U});
    } else if (exportNames.emplace(name).second) {
      exports.push_back({std::string(name)});
    }
  }
  return core::Status::ok();
}

core::Status parseThin(std::span<const std::byte> slice,
                       const std::filesystem::path &path,
                       const SliceSelection &selection,
                       const ParseOptions &options, ParsedImage &out) {
  const auto header = thinHeader(slice);
  if (!header.has_value())
    return unsupported("selected FAT slice is not a supported Mach-O image");
  const std::size_t headerSize = header->is64 ? 32U : 28U;
  if (slice.size() < headerSize)
    return invalid("Mach-O header is truncated");
  const std::uint32_t cpuType = u32(slice, 4U, header->endian);
  const std::uint32_t cpuSubtype = u32(slice, 8U, header->endian);
  const auto architecture = architectureFor(cpuType, cpuSubtype);
  if (!architecture.has_value())
    return unsupported("Mach-O CPU architecture is unsupported");
  if (selection.advertisedArchitecture.has_value() &&
      *architecture != *selection.advertisedArchitecture) {
    return invalid(
        "FAT Mach-O architecture table disagrees with selected slice header");
  }
  if (options.preferredArchitecture.has_value() &&
      !sameArchitectureFamily(*architecture, *options.preferredArchitecture)) {
    return unsupported("Mach-O image architecture is incompatible with "
                       "requested closure family");
  }

  const std::uint32_t commandCount = u32(slice, 16U, header->endian);
  const std::uint32_t commandsSize = u32(slice, 20U, header->endian);
  if (!rangeFits(headerSize, commandsSize, slice.size())) {
    return invalid("Mach-O load commands exceed selected slice bounds");
  }

  ParsedImage parsed;
  parsed.path = path;
  parsed.identity = path.filename().string();
  parsed.target.format = BinaryFormat::MachO;
  parsed.target.architecture = *architecture;
  parsed.sliceOffset = selection.offset;
  parsed.sliceSize = selection.size;
  parsed.pointerSize = header->is64 ? 8U : 4U;

  bool sawBuildVersion = false;
  bool sawVersionMin = false;
  bool sawSourceVersion = false;
  std::uint64_t commandOffset = headerSize;
  const std::uint64_t commandsEnd = headerSize + commandsSize;
  for (std::uint32_t index = 0; index < commandCount; ++index) {
    if (!rangeFits(commandOffset, 8U, commandsEnd))
      return invalid("Mach-O load command header is truncated");
    const std::uint32_t command = u32(slice, commandOffset, header->endian);
    const std::uint32_t commandSize =
        u32(slice, commandOffset + 4U, header->endian);
    if (commandSize < 8U ||
        !rangeFits(commandOffset, commandSize, commandsEnd)) {
      return invalid("Mach-O load command exceeds declared command area");
    }

    if (command == kSegment32) {
      if (header->is64 || commandSize < 56U)
        return invalid("LC_SEGMENT command is malformed");
      const std::uint32_t sectionCount =
          u32(slice, commandOffset + 48U, header->endian);
      if (static_cast<std::uint64_t>(sectionCount) * 68U > commandSize - 56U) {
        return invalid("LC_SEGMENT section table exceeds load command bounds");
      }
      Segment segment;
      segment.name = fixedName(slice, commandOffset + 8U);
      segment.virtualAddress = u32(slice, commandOffset + 24U, header->endian);
      segment.virtualSize = u32(slice, commandOffset + 28U, header->endian);
      segment.fileOffset = u32(slice, commandOffset + 32U, header->endian);
      segment.fileSize = u32(slice, commandOffset + 36U, header->endian);
      if (segment.fileSize != 0U &&
          !rangeFits(segment.fileOffset, segment.fileSize, slice.size())) {
        return invalid("LC_SEGMENT file range exceeds selected slice");
      }
      const std::uint64_t sectionBase = commandOffset + 56U;
      for (std::uint32_t sectionIndex = 0; sectionIndex < sectionCount; ++sectionIndex) {
        const std::uint64_t offset = sectionBase + static_cast<std::uint64_t>(sectionIndex) * 68U;
        Section section;
        section.sectionName = fixedName(slice, offset);
        section.segmentName = fixedName(slice, offset + 16U);
        section.address = u32(slice, offset + 32U, header->endian);
        section.size = u32(slice, offset + 36U, header->endian);
        section.fileOffset = u32(slice, offset + 40U, header->endian);
        section.flags = u32(slice, offset + 56U, header->endian);
        section.reserved1 = u32(slice, offset + 60U, header->endian);
        section.reserved2 = u32(slice, offset + 64U, header->endian);
        parsed.sections.push_back(std::move(section));
      }
      parsed.segments.push_back(segment);
    } else if (command == kSegment64) {
      if (!header->is64 || commandSize < 72U)
        return invalid("LC_SEGMENT_64 command is malformed");
      const std::uint32_t sectionCount =
          u32(slice, commandOffset + 64U, header->endian);
      if (static_cast<std::uint64_t>(sectionCount) * 80U > commandSize - 72U) {
        return invalid(
            "LC_SEGMENT_64 section table exceeds load command bounds");
      }
      Segment segment;
      segment.name = fixedName(slice, commandOffset + 8U);
      segment.virtualAddress = u64(slice, commandOffset + 24U, header->endian);
      segment.virtualSize = u64(slice, commandOffset + 32U, header->endian);
      segment.fileOffset = u64(slice, commandOffset + 40U, header->endian);
      segment.fileSize = u64(slice, commandOffset + 48U, header->endian);
      if (segment.fileSize != 0U &&
          !rangeFits(segment.fileOffset, segment.fileSize, slice.size())) {
        return invalid("LC_SEGMENT_64 file range exceeds selected slice");
      }
      const std::uint64_t sectionBase = commandOffset + 72U;
      for (std::uint32_t sectionIndex = 0; sectionIndex < sectionCount; ++sectionIndex) {
        const std::uint64_t offset = sectionBase + static_cast<std::uint64_t>(sectionIndex) * 80U;
        Section section;
        section.sectionName = fixedName(slice, offset);
        section.segmentName = fixedName(slice, offset + 16U);
        section.address = u64(slice, offset + 32U, header->endian);
        section.size = u64(slice, offset + 40U, header->endian);
        section.fileOffset = u32(slice, offset + 48U, header->endian);
        section.flags = u32(slice, offset + 64U, header->endian);
        section.reserved1 = u32(slice, offset + 68U, header->endian);
        section.reserved2 = u32(slice, offset + 72U, header->endian);
        parsed.sections.push_back(std::move(section));
      }
      parsed.segments.push_back(segment);
    } else if (isDependencyCommand(command) || command == kIdDylib) {
      std::string name;
      auto status = commandString(slice, commandOffset, commandSize, 24U,
                                  header->endian, name);
      if (!status)
        return status;
      if (command == kIdDylib) {
        parsed.identity = std::move(name);
      } else {
        parsed.dependencies.push_back(
            {std::move(name), command == kLoadWeakDylib});
      }
    } else if (command == kRPath) {
      std::string value;
      auto status = commandString(slice, commandOffset, commandSize, 12U,
                                  header->endian, value);
      if (!status)
        return status;
      parsed.runPaths.push_back(std::move(value));
    } else if (command == kDyldInfo || command == kDyldInfoOnly) {
      if (commandSize < 48U)
        return invalid("LC_DYLD_INFO command is truncated");
      if (parsed.dyldInfo.has_value())
        return invalid("Mach-O contains multiple LC_DYLD_INFO commands");
      DyldInfo info;
      info.bind = {u32(slice, commandOffset + 16U, header->endian),
                   u32(slice, commandOffset + 20U, header->endian)};
      info.weakBind = {u32(slice, commandOffset + 24U, header->endian),
                       u32(slice, commandOffset + 28U, header->endian)};
      info.lazyBind = {u32(slice, commandOffset + 32U, header->endian),
                       u32(slice, commandOffset + 36U, header->endian)};
      info.exports = {u32(slice, commandOffset + 40U, header->endian),
                      u32(slice, commandOffset + 44U, header->endian)};
      for (const auto *range :
           {&info.bind, &info.weakBind, &info.lazyBind, &info.exports}) {
        if (range->size != 0U &&
            !rangeFits(range->offset, range->size, slice.size())) {
          return invalid("LC_DYLD_INFO data range exceeds selected slice");
        }
      }
      parsed.dyldInfo = info;
    } else if (command == kDyldExportsTrie || command == kDyldChainedFixups ||
               command == kFunctionStarts) {
      if (commandSize < 16U)
        return invalid("Mach-O linkedit data command is truncated");
      DataRange range{u32(slice, commandOffset + 8U, header->endian),
                      u32(slice, commandOffset + 12U, header->endian)};
      if (range.size != 0U &&
          !rangeFits(range.offset, range.size, slice.size())) {
        return invalid("Mach-O linkedit data range exceeds selected slice");
      }
      if (command == kDyldExportsTrie) {
        if (parsed.exportsTrie.has_value())
          return invalid("Mach-O contains multiple export tries");
        parsed.exportsTrie = range;
      } else if (command == kDyldChainedFixups) {
        if (parsed.chainedFixups.has_value())
          return invalid("Mach-O contains multiple chained-fixup commands");
        parsed.chainedFixups = range;
      } else {
        if (parsed.functionStartsRange.has_value())
          return invalid("Mach-O contains multiple LC_FUNCTION_STARTS commands");
        parsed.functionStartsRange = range;
      }
    } else if (command == kSymtab) {
      if (commandSize < 24U)
        return invalid("LC_SYMTAB command is truncated");
      if (parsed.symbolTable.has_value())
        return invalid("Mach-O contains multiple LC_SYMTAB commands");
      parsed.symbolTable =
          SymbolTable{u32(slice, commandOffset + 8U, header->endian),
                      u32(slice, commandOffset + 12U, header->endian),
                      u32(slice, commandOffset + 16U, header->endian),
                      u32(slice, commandOffset + 20U, header->endian)};
    } else if (command == kDysymtab) {
      if (commandSize < 80U)
        return invalid("LC_DYSYMTAB command is truncated");
      if (parsed.dynamicSymbolTable.has_value())
        return invalid("Mach-O contains multiple LC_DYSYMTAB commands");
      parsed.dynamicSymbolTable = DynamicSymbolTable{
          u32(slice, commandOffset + 56U, header->endian),
          u32(slice, commandOffset + 60U, header->endian)};
    } else if (command == kBuildVersion) {
      if (sawVersionMin)
        return invalid("Mach-O mixes LC_BUILD_VERSION with version-min commands");
      sawBuildVersion = true;
      if (commandSize < 24U)
        return invalid("LC_BUILD_VERSION command is truncated");
      const std::uint32_t toolCount =
          u32(slice, commandOffset + 20U, header->endian);
      const std::uint64_t toolsBytes =
          static_cast<std::uint64_t>(toolCount) * 8U;
      if (toolsBytes > commandSize - 24U)
        return invalid("LC_BUILD_VERSION tool table is truncated");
      const std::uint32_t platformIdentifier =
          u32(slice, commandOffset + 8U, header->endian);
      if (std::any_of(parsed.build.variants.begin(), parsed.build.variants.end(),
                      [platformIdentifier](const auto &variant) {
                        return variant.platformIdentifier == platformIdentifier;
                      })) {
        return invalid("Mach-O contains duplicate LC_BUILD_VERSION platform variants");
      }
      const Platform platform = platformForBuildVersion(platformIdentifier);
      if (parsed.target.platform != Platform::Unknown &&
          platform != Platform::Unknown && parsed.target.platform != platform) {
        return invalid("Mach-O contains incompatible build platform variants");
      }
      if (parsed.target.platform == Platform::Unknown && platform != Platform::Unknown)
        parsed.target.platform = platform;

      BuildPlatformVariant variant;
      variant.platformIdentifier = platformIdentifier;
      variant.minimumOS =
          packedVersion(u32(slice, commandOffset + 12U, header->endian));
      variant.sdk =
          packedVersion(u32(slice, commandOffset + 16U, header->endian));
      variant.tools.reserve(toolCount);
      for (std::uint32_t toolIndex = 0; toolIndex < toolCount; ++toolIndex) {
        const std::uint64_t toolOffset = commandOffset + 24U + toolIndex * 8U;
        const std::uint32_t identifier =
            u32(slice, toolOffset, header->endian);
        if (std::any_of(variant.tools.begin(), variant.tools.end(),
                        [identifier](const auto &tool) {
                          return tool.identifier == identifier;
                        })) {
          return invalid("LC_BUILD_VERSION contains duplicate tool identifiers");
        }
        variant.tools.push_back(
            {identifier, packedVersion(
                             u32(slice, toolOffset + 4U, header->endian))});
      }
      parsed.build.variants.push_back(variant);
      if (!parsed.build.platformIdentifier.has_value()) {
        parsed.build.platformIdentifier = variant.platformIdentifier;
        parsed.build.minimumOS = variant.minimumOS;
        parsed.build.sdk = variant.sdk;
        parsed.build.tools = variant.tools;
      }
    } else if (command == kSourceVersion) {
      if (sawSourceVersion)
        return invalid("Mach-O contains multiple LC_SOURCE_VERSION commands");
      sawSourceVersion = true;
      if (commandSize < 16U)
        return invalid("LC_SOURCE_VERSION command is truncated");
      const SourceVersion source = packedSourceVersion(
          u64(slice, commandOffset + 8U, header->endian));
      if (parsed.build.source.has_value() && *parsed.build.source != source)
        return invalid("Mach-O contains conflicting source versions");
      parsed.build.source = source;
    } else if (command == kVersionMinMacOSX ||
               command == kVersionMinIPhoneOS ||
               command == kVersionMinTVOS ||
               command == kVersionMinWatchOS) {
      if (sawVersionMin)
        return invalid("Mach-O contains multiple version-min commands");
      if (sawBuildVersion)
        return invalid("Mach-O mixes LC_BUILD_VERSION with version-min commands");
      sawVersionMin = true;
      if (commandSize < 16U)
        return invalid("Mach-O version-min command is truncated");
      const Platform platform = command == kVersionMinMacOSX
                                    ? Platform::MacOS
                                    : Platform::IOS;
      if (parsed.target.platform != Platform::Unknown &&
          parsed.target.platform != platform)
        return invalid("Mach-O contains conflicting platform commands");
      parsed.target.platform = platform;
      parsed.build.platformIdentifier = command == kVersionMinMacOSX ? 1U :
                                        command == kVersionMinIPhoneOS ? 2U :
                                        command == kVersionMinTVOS ? 3U : 4U;
      const Version minimumOS =
          packedVersion(u32(slice, commandOffset + 8U, header->endian));
      const Version sdk =
          packedVersion(u32(slice, commandOffset + 12U, header->endian));
      if (parsed.build.minimumOS.has_value() &&
          *parsed.build.minimumOS != minimumOS)
        return invalid("Mach-O contains conflicting minimum OS versions");
      if (parsed.build.sdk.has_value() && *parsed.build.sdk != sdk)
        return invalid("Mach-O contains conflicting SDK versions");
      parsed.build.minimumOS = minimumOS;
      parsed.build.sdk = sdk;
    }
    commandOffset += commandSize;
  }
  if (commandOffset != commandsEnd)
    return invalid("Mach-O load-command sizes do not match sizeofcmds");
  if (parsed.target.platform == Platform::Unknown &&
      (*architecture == Architecture::Armv7 ||
       *architecture == Architecture::Armv7s)) {
    parsed.target.platform = Platform::IOS;
  }
  if (!parsed.exportsTrie.has_value() && parsed.dyldInfo.has_value() &&
      parsed.dyldInfo->exports.size != 0U) {
    parsed.exportsTrie = parsed.dyldInfo->exports;
  }

  std::vector<SymbolImport> imports;
  bool authoritativeChainedImports = false;
  if (parsed.chainedFixups.has_value()) {
    auto status = decodeChainedFixupImports(slice, parsed, imports);
    if (status) {
      authoritativeChainedImports = true;
    } else if (status.code == core::StatusCode::Unsupported) {
      parsed.importsComplete = false;
      parsed.importDiagnostic = status.message;
      imports.clear();
    } else {
      return status;
    }
  } else {
    auto status = decodeClassicBindings(slice, parsed, imports);
    if (!status)
      return status;
  }
  if (options.analyzeCallsites && parsed.functionStartsRange.has_value() &&
      parsed.functionStartsRange->size != 0U) {
    const auto text = std::find_if(parsed.segments.begin(), parsed.segments.end(),
                                   [](const auto &segment) { return segment.name == "__TEXT"; });
    if (text != parsed.segments.end()) {
      const auto &range = *parsed.functionStartsRange;
      std::size_t cursor = static_cast<std::size_t>(range.offset);
      const std::size_t end = cursor + static_cast<std::size_t>(range.size);
      std::uint64_t address = text->virtualAddress;
      while (cursor < end) {
        std::uint64_t delta = 0U;
        unsigned shift = 0U;
        bool terminated = false;
        for (unsigned count = 0; count < 10U && cursor < end; ++count) {
          const std::uint8_t current = u8(slice, cursor++);
          const std::uint64_t payload = current & 0x7fU;
          if (shift >= 64U || payload > (std::numeric_limits<std::uint64_t>::max() >> shift))
            return invalid("LC_FUNCTION_STARTS ULEB128 overflows");
          delta |= payload << shift;
          if ((current & 0x80U) == 0U) { terminated = true; break; }
          shift += 7U;
        }
        if (!terminated) return invalid("LC_FUNCTION_STARTS ULEB128 is truncated");
        if (delta == 0U) break;
        if (delta > std::numeric_limits<std::uint64_t>::max() - address)
          return invalid("LC_FUNCTION_STARTS address overflows");
        address += delta;
        if (address < text->virtualAddress || address >= text->virtualAddress + text->virtualSize)
          return invalid("LC_FUNCTION_STARTS address exceeds __TEXT");
        parsed.functionStarts.push_back(address);
      }
    }
  }

  std::vector<SymbolExport> exports;
  if (parsed.exportsTrie.has_value() && parsed.exportsTrie->size != 0U) {
    const auto &range = *parsed.exportsTrie;
    auto status =
        decodeExportTrie(slice.subspan(static_cast<std::size_t>(range.offset),
                                       static_cast<std::size_t>(range.size)),
                         exports);
    if (!status)
      return status;
  }
  const bool completeLinkeditSummary =
      !options.materializeSymbols && !options.analyzeCallsites && authoritativeChainedImports &&
      parsed.exportsTrie.has_value() && parsed.exportsTrie->size != 0U;
  core::Status status = core::Status::ok();
  if (!completeLinkeditSummary) {
    status = parseSymbolTable(slice, header->endian, parsed, imports, exports,
                              parsed.symbols, options.analyzeCallsites);
    if (!status) return status;
  }
  if (options.analyzeCallsites && parsed.dynamicSymbolTable.has_value()) {
    const auto &table = *parsed.dynamicSymbolTable;
    const std::uint64_t bytes = static_cast<std::uint64_t>(table.indirectSymbolCount) * 4U;
    if (!rangeFits(table.indirectSymbolOffset, bytes, slice.size()))
      return invalid("Mach-O indirect symbol table exceeds selected slice bounds");
    parsed.indirectSymbols.resize(table.indirectSymbolCount);
    for (std::uint32_t index = 0; index < table.indirectSymbolCount; ++index)
      parsed.indirectSymbols[index] = u32(slice, table.indirectSymbolOffset +
                                              static_cast<std::uint64_t>(index) * 4U,
                                          header->endian);
  }
  parsed.imports = std::move(imports);
  parsed.exports = std::move(exports);
  parsed.referencesComplete = options.analyzeCallsites;
  if (options.analyzeCallsites) {
    status = analyzeCallsites(slice, parsed, parsed.references, options.referenceRoots);
    if (!status) return status;
  }
  out = std::move(parsed);
  return core::Status::ok();
}

} // namespace

core::Status parse(std::span<const std::byte> file,
                   const std::filesystem::path &path,
                   const ParseOptions &options, ParsedImage &out) {
  SliceSelection selection;
  auto status = selectSlice(file, options, selection);
  if (!status)
    return status;
  const auto slice = file.subspan(static_cast<std::size_t>(selection.offset),
                                  static_cast<std::size_t>(selection.size));
  return parseThin(slice, path, selection, options, out);
}

core::Status parse(const std::filesystem::path &path,
                   const ParseOptions &options, ParsedImage &out) {
  ReadOnlyFileView mapping;
  auto status = mapping.open(path);
  if (status) return parse(mapping.bytes(), path, options, out);

  // Mapping is a performance fast path. Preserve the historical buffered read
  // as a portability/resource fallback when the OS cannot create a view.
  if (status.code == core::StatusCode::ResourceExhausted ||
      status.code == core::StatusCode::NotFound ||
      status.code == core::StatusCode::InvalidFormat)
    return status;
  std::vector<std::byte> file;
  status = readFile(path, file);
  if (!status) return status;
  return parse(file, path, options, out);
}

} // namespace mosaic::dependency::macho
