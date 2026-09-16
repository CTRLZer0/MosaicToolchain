#include <mosaic/dependency/Engine.h>
#include <mosaic/dependency/SummaryCache.h>

#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "../../src/dependency/src/macho/CallsiteAnalyzer.h"
#include "../../src/dependency/src/macho/DyldBindDecoder.h"

namespace md = mosaic::dependency;
namespace mm = mosaic::dependency::macho;

namespace {

void appendLE32(std::vector<std::uint8_t> &bytes, std::uint32_t value) {
  for (unsigned shift = 0; shift < 32U; shift += 8U)
    bytes.push_back(static_cast<std::uint8_t>(value >> shift));
}

void appendLE64(std::vector<std::uint8_t> &bytes, std::uint64_t value) {
  for (unsigned shift = 0; shift < 64U; shift += 8U)
    bytes.push_back(static_cast<std::uint8_t>(value >> shift));
}

void appendULEB128(std::vector<std::uint8_t> &bytes, std::uint64_t value) {
  do {
    std::uint8_t current = static_cast<std::uint8_t>(value & 0x7fU);
    value >>= 7U;
    if (value != 0U) current |= 0x80U;
    bytes.push_back(current);
  } while (value != 0U);
}

void appendBE32(std::vector<std::uint8_t> &bytes, std::uint32_t value) {
  for (int shift = 24; shift >= 0; shift -= 8)
    bytes.push_back(static_cast<std::uint8_t>(value >> shift));
}

void writeLE32(std::vector<std::uint8_t> &bytes, std::size_t offset,
               std::uint32_t value) {
  for (unsigned index = 0; index < 4U; ++index)
    bytes[offset + index] = static_cast<std::uint8_t>(value >> (index * 8U));
}

std::uint32_t align4(std::uint32_t value) { return (value + 3U) & ~3U; }

std::vector<std::uint8_t> dylibCommand(std::uint32_t command,
                                       const std::string &name) {
  const std::uint32_t size =
      align4(24U + static_cast<std::uint32_t>(name.size()) + 1U);
  std::vector<std::uint8_t> bytes;
  appendLE32(bytes, command);
  appendLE32(bytes, size);
  appendLE32(bytes, 24U);
  appendLE32(bytes, 0U);
  appendLE32(bytes, 0U);
  appendLE32(bytes, 0U);
  bytes.insert(bytes.end(), name.begin(), name.end());
  bytes.push_back(0U);
  bytes.resize(size, 0U);
  return bytes;
}

std::vector<std::uint8_t> rpathCommand(const std::string &path) {
  const std::uint32_t size =
      align4(12U + static_cast<std::uint32_t>(path.size()) + 1U);
  std::vector<std::uint8_t> bytes;
  appendLE32(bytes, 0x8000001cU);
  appendLE32(bytes, size);
  appendLE32(bytes, 12U);
  bytes.insert(bytes.end(), path.begin(), path.end());
  bytes.push_back(0U);
  bytes.resize(size, 0U);
  return bytes;
}

void appendSegment32(std::vector<std::uint8_t> &commands) {
  appendLE32(commands, 0x1U);
  appendLE32(commands, 56U);
  commands.resize(commands.size() + 16U, 0U);
  appendLE32(commands, 0x1000U);
  appendLE32(commands, 0x4000U);
  appendLE32(commands, 0U);
  appendLE32(commands, 0U); // patched file size
  appendLE32(commands, 7U);
  appendLE32(commands, 5U);
  appendLE32(commands, 0U);
  appendLE32(commands, 0U);
}

void appendSegment64(std::vector<std::uint8_t> &commands) {
  appendLE32(commands, 0x19U);
  appendLE32(commands, 72U);
  commands.resize(commands.size() + 16U, 0U);
  appendLE64(commands, 0x100000000ULL);
  appendLE64(commands, 0x4000U);
  appendLE64(commands, 0U);
  appendLE64(commands, 0U); // patched file size
  appendLE32(commands, 7U);
  appendLE32(commands, 5U);
  appendLE32(commands, 0U);
  appendLE32(commands, 0U);
}

void appendIOSVersion(std::vector<std::uint8_t> &commands) {
  appendLE32(commands, 0x25U);
  appendLE32(commands, 16U);
  appendLE32(commands, 0x000a0000U);
  appendLE32(commands, 0x000a0304U);
}

void appendBuildVersion(std::vector<std::uint8_t> &commands) {
  appendLE32(commands, 0x32U);
  appendLE32(commands, 48U);
  appendLE32(commands, 2U);
  appendLE32(commands, 0x000d0200U);
  appendLE32(commands, 0x00120400U);
  appendLE32(commands, 3U);
  appendLE32(commands, 1U);
  appendLE32(commands, 0x000f0100U);
  appendLE32(commands, 2U);
  appendLE32(commands, 0x00060000U);
  appendLE32(commands, 3U);
  appendLE32(commands, 0x000a0201U);
}

void appendSimpleBuildVersion(std::vector<std::uint8_t> &commands,
                              std::uint32_t platform,
                              std::uint32_t minimumOS,
                              std::uint32_t sdk) {
  appendLE32(commands, 0x32U);
  appendLE32(commands, 24U);
  appendLE32(commands, platform);
  appendLE32(commands, minimumOS);
  appendLE32(commands, sdk);
  appendLE32(commands, 0U);
}

void appendSourceVersion(std::vector<std::uint8_t> &commands) {
  constexpr std::uint64_t value =
      (1ULL << 40U) | (2ULL << 30U) | (3ULL << 20U) | (4ULL << 10U) | 5ULL;
  appendLE32(commands, 0x2aU);
  appendLE32(commands, 16U);
  appendLE64(commands, value);
}

std::vector<std::uint8_t> simpleThin(std::uint32_t cpu, std::uint32_t subtype,
                                     bool is64) {
  std::vector<std::uint8_t> commands;
  if (is64)
    appendSegment64(commands);
  else
    appendSegment32(commands);
  appendIOSVersion(commands);

  std::vector<std::uint8_t> image;
  appendLE32(image, is64 ? 0xfeedfacfU : 0xfeedfaceU);
  appendLE32(image, cpu);
  appendLE32(image, subtype);
  appendLE32(image, 6U);
  appendLE32(image, 2U);
  appendLE32(image, static_cast<std::uint32_t>(commands.size()));
  appendLE32(image, 0U);
  if (is64)
    appendLE32(image, 0U);
  image.insert(image.end(), commands.begin(), commands.end());
  const std::size_t headerSize = is64 ? 32U : 28U;
  if (is64) {
    const std::uint64_t size = image.size();
    for (unsigned index = 0; index < 8U; ++index)
      image[headerSize + 48U + index] =
          static_cast<std::uint8_t>(size >> (index * 8U));
  } else {
    writeLE32(image, headerSize + 36U,
              static_cast<std::uint32_t>(image.size()));
  }
  return image;
}

std::vector<std::uint8_t> modernArm64() {
  std::vector<std::uint8_t> commands;
  appendSegment64(commands);
  appendBuildVersion(commands);
  appendSourceVersion(commands);

  std::vector<std::uint8_t> image;
  appendLE32(image, 0xfeedfacfU);
  appendLE32(image, 0x0100000cU);
  appendLE32(image, 0U);
  appendLE32(image, 2U);
  appendLE32(image, 3U);
  appendLE32(image, static_cast<std::uint32_t>(commands.size()));
  appendLE32(image, 0U);
  appendLE32(image, 0U);
  image.insert(image.end(), commands.begin(), commands.end());
  const std::uint64_t size = image.size();
  for (unsigned index = 0; index < 8U; ++index)
    image[32U + 48U + index] = static_cast<std::uint8_t>(size >> (index * 8U));
  return image;
}

std::vector<std::uint8_t> zipperedArm64() {
  std::vector<std::uint8_t> commands;
  appendSegment64(commands);
  appendSimpleBuildVersion(commands, 1U, 0x000c0000U, 0x000d0000U);
  appendSimpleBuildVersion(commands, 6U, 0x000e0000U, 0x000f0000U);

  std::vector<std::uint8_t> image;
  appendLE32(image, 0xfeedfacfU);
  appendLE32(image, 0x0100000cU);
  appendLE32(image, 0U);
  appendLE32(image, 6U);
  appendLE32(image, 3U);
  appendLE32(image, static_cast<std::uint32_t>(commands.size()));
  appendLE32(image, 0U);
  appendLE32(image, 0U);
  image.insert(image.end(), commands.begin(), commands.end());
  const std::uint64_t size = image.size();
  for (unsigned index = 0; index < 8U; ++index)
    image[32U + 48U + index] = static_cast<std::uint8_t>(size >> (index * 8U));
  return image;
}

std::vector<std::uint8_t> exportTrie() {
  const std::string edge = "_rootExport";
  const std::uint8_t childOffset =
      static_cast<std::uint8_t>(2U + edge.size() + 2U);
  std::vector<std::uint8_t> trie{0U, 1U};
  trie.insert(trie.end(), edge.begin(), edge.end());
  trie.push_back(0U);
  trie.push_back(childOffset);
  trie.insert(trie.end(), {2U, 0U, 0U, 0U});
  return trie;
}

std::vector<std::uint8_t> armv7Root() {
  std::vector<std::uint8_t> commands;
  appendSegment32(commands);
  appendIOSVersion(commands);
  for (const auto &command :
       {dylibCommand(0xcU, "/System/Library/Frameworks/UIKit.framework/UIKit"),
        dylibCommand(0xcU, "@rpath/libChild.dylib"),
        rpathCommand("@loader_path/Frameworks")}) {
    commands.insert(commands.end(), command.begin(), command.end());
  }
  const std::size_t dyldOffset = commands.size();
  appendLE32(commands, 0x80000022U);
  appendLE32(commands, 48U);
  for (int index = 0; index < 10; ++index)
    appendLE32(commands, 0U);

  std::vector<std::uint8_t> bind{0x11U, 0x40U};
  const std::string symbol = "_UIApplicationMain";
  bind.insert(bind.end(), symbol.begin(), symbol.end());
  bind.insert(bind.end(), {0U, 0x51U, 0x70U, 0U, 0x90U, 0U});
  const auto trie = exportTrie();

  std::vector<std::uint8_t> image;
  appendLE32(image, 0xfeedfaceU);
  appendLE32(image, 12U);
  appendLE32(image, 9U);
  appendLE32(image, 2U);
  appendLE32(image, 6U);
  appendLE32(image, static_cast<std::uint32_t>(commands.size()));
  appendLE32(image, 0U);
  image.insert(image.end(), commands.begin(), commands.end());
  const std::uint32_t bindOffset = static_cast<std::uint32_t>(image.size());
  image.insert(image.end(), bind.begin(), bind.end());
  const std::uint32_t exportOffset = static_cast<std::uint32_t>(image.size());
  image.insert(image.end(), trie.begin(), trie.end());

  writeLE32(image, 28U + 36U, static_cast<std::uint32_t>(image.size()));
  writeLE32(image, 28U + dyldOffset + 16U, bindOffset);
  writeLE32(image, 28U + dyldOffset + 20U,
            static_cast<std::uint32_t>(bind.size()));
  writeLE32(image, 28U + dyldOffset + 40U, exportOffset);
  writeLE32(image, 28U + dyldOffset + 44U,
            static_cast<std::uint32_t>(trie.size()));
  return image;
}

std::vector<std::uint8_t> armv7WraparoundBind() {
  std::vector<std::uint8_t> commands;
  appendSegment32(commands);
  appendIOSVersion(commands);
  const auto dependency = dylibCommand(0xcU, "/System/Library/Frameworks/UIKit.framework/UIKit");
  commands.insert(commands.end(), dependency.begin(), dependency.end());
  const std::size_t dyldOffset = commands.size();
  appendLE32(commands, 0x80000022U);
  appendLE32(commands, 48U);
  for (int index = 0; index < 10; ++index) appendLE32(commands, 0U);

  std::vector<std::uint8_t> bind{0x11U, 0x40U};
  const std::string symbol = "_UIApplicationMain";
  bind.insert(bind.end(), symbol.begin(), symbol.end());
  bind.insert(bind.end(), {0U, 0x51U, 0x70U});
  appendULEB128(bind, 0x100U);
  bind.push_back(0x80U);
  appendULEB128(bind, 0xffffffffffffff00ULL);
  bind.insert(bind.end(), {0x90U, 0x00U});

  std::vector<std::uint8_t> image;
  appendLE32(image, 0xfeedfaceU); appendLE32(image, 12U); appendLE32(image, 9U);
  appendLE32(image, 2U); appendLE32(image, 4U);
  appendLE32(image, static_cast<std::uint32_t>(commands.size())); appendLE32(image, 0U);
  image.insert(image.end(), commands.begin(), commands.end());
  const std::uint32_t bindOffset = static_cast<std::uint32_t>(image.size());
  image.insert(image.end(), bind.begin(), bind.end());
  writeLE32(image, 28U + 36U, static_cast<std::uint32_t>(image.size()));
  writeLE32(image, 28U + dyldOffset + 16U, bindOffset);
  writeLE32(image, 28U + dyldOffset + 20U, static_cast<std::uint32_t>(bind.size()));
  return image;
}

std::vector<std::uint8_t> armv7ChainedFixups() {
  std::vector<std::uint8_t> commands;
  appendSegment32(commands);
  appendIOSVersion(commands);
  const auto dependency =
      dylibCommand(0xcU, "/System/Library/Frameworks/UIKit.framework/UIKit");
  commands.insert(commands.end(), dependency.begin(), dependency.end());
  const std::size_t chainedCommand = commands.size();
  appendLE32(commands, 0x80000034U);
  appendLE32(commands, 16U);
  appendLE32(commands, 0U); // patched data offset
  appendLE32(commands, 0U); // patched data size

  std::vector<std::uint8_t> payload;
  appendLE32(payload, 0U);   // fixups_version
  appendLE32(payload, 0U);   // starts_offset (unused by dependency summary)
  appendLE32(payload, 28U);  // imports_offset
  appendLE32(payload, 32U);  // symbols_offset
  appendLE32(payload, 1U);   // imports_count
  appendLE32(payload, 1U);   // DYLD_CHAINED_IMPORT
  appendLE32(payload, 0U);   // uncompressed symbol strings
  appendLE32(payload, 1U);   // dylib ordinal 1, strong, name offset 0
  const std::string symbol = "_UIApplicationMain";
  payload.insert(payload.end(), symbol.begin(), symbol.end());
  payload.push_back(0U);

  std::vector<std::uint8_t> image;
  appendLE32(image, 0xfeedfaceU);
  appendLE32(image, 12U);
  appendLE32(image, 9U);
  appendLE32(image, 2U);
  appendLE32(image, 4U);
  appendLE32(image, static_cast<std::uint32_t>(commands.size()));
  appendLE32(image, 0U);
  image.insert(image.end(), commands.begin(), commands.end());
  const std::uint32_t dataOffset = static_cast<std::uint32_t>(image.size());
  image.insert(image.end(), payload.begin(), payload.end());
  writeLE32(image, 28U + 36U, static_cast<std::uint32_t>(image.size()));
  writeLE32(image, 28U + chainedCommand + 8U, dataOffset);
  writeLE32(image, 28U + chainedCommand + 12U,
            static_cast<std::uint32_t>(payload.size()));
  return image;
}

std::vector<std::uint8_t> fatChild() {
  const auto arm64 = simpleThin(0x0100000cU, 0U, true);
  const auto armv7 = simpleThin(12U, 9U, false);
  const std::uint32_t arm64Offset = 0x100U;
  const std::uint32_t armv7Offset =
      align4(arm64Offset + static_cast<std::uint32_t>(arm64.size()));
  std::vector<std::uint8_t> fat;
  appendBE32(fat, 0xcafebabeU);
  appendBE32(fat, 2U);
  appendBE32(fat, 0x0100000cU);
  appendBE32(fat, 0U);
  appendBE32(fat, arm64Offset);
  appendBE32(fat, static_cast<std::uint32_t>(arm64.size()));
  appendBE32(fat, 2U);
  appendBE32(fat, 12U);
  appendBE32(fat, 9U);
  appendBE32(fat, armv7Offset);
  appendBE32(fat, static_cast<std::uint32_t>(armv7.size()));
  appendBE32(fat, 2U);
  fat.resize(arm64Offset, 0U);
  fat.insert(fat.end(), arm64.begin(), arm64.end());
  fat.resize(armv7Offset, 0U);
  fat.insert(fat.end(), armv7.begin(), armv7.end());
  return fat;
}

std::filesystem::path writeFile(const std::filesystem::path &path,
                                const std::vector<std::uint8_t> &bytes) {
  std::filesystem::create_directories(path.parent_path());
  std::ofstream stream(path, std::ios::binary | std::ios::trunc);
  stream.write(reinterpret_cast<const char *>(bytes.data()),
               static_cast<std::streamsize>(bytes.size()));
  assert(stream);
  return path;
}

struct TemporaryTree {
  std::filesystem::path root;
  ~TemporaryTree() {
    std::error_code error;
    std::filesystem::remove_all(root, error);
  }
};

bool hasImport(const md::Image &image, std::string_view name,
               std::string_view provider) {
  return std::any_of(image.imports.begin(), image.imports.end(),
                     [&](const auto &value) {
                       return value.name == name && value.provider == provider;
                     });
}

bool hasExport(const md::Image &image, std::string_view name) {
  return std::any_of(image.exports.begin(), image.exports.end(),
                     [&](const auto &value) { return value.name == name; });
}

} // namespace

int main() {
  {
    const auto bytes = zipperedArm64();
    mm::ParsedImage parsed;
    assert(mm::parse(std::span<const std::byte>(
                         reinterpret_cast<const std::byte*>(bytes.data()), bytes.size()),
                     "/tmp/zippered.dylib", {}, parsed));
    assert(parsed.target.platform == md::Platform::MacOS);
    assert(parsed.build.platformIdentifier == 1U);
    assert((parsed.build.minimumOS == md::Version{12, 0, 0}));
    assert(parsed.build.variants.size() == 2U);
    assert(parsed.build.variants[0].platformIdentifier == 1U);
    assert(parsed.build.variants[1].platformIdentifier == 6U);
    assert((parsed.build.variants[1].minimumOS == md::Version{14, 0, 0}));
    assert((parsed.build.variants[1].sdk == md::Version{15, 0, 0}));
  }

  {
    // 64-bit linkers may encode a backwards bind-address move as an unsigned
    // ULEB delta. dyld applies uintptr_t arithmetic, so the addition wraps.
    std::vector<std::uint8_t> bind{0x11U, 0x40U};
    const std::string symbol = "_Wrapped64";
    bind.insert(bind.end(), symbol.begin(), symbol.end());
    bind.insert(bind.end(), {0U, 0x70U});
    appendULEB128(bind, 0x100U);
    bind.push_back(0x80U);
    appendULEB128(bind, 0xffffffffffffff00ULL);
    bind.insert(bind.end(), {0x90U, 0x00U});

    mm::ParsedImage parsed;
    parsed.pointerSize = 8U;
    parsed.segments.push_back({"__DATA", 0U, 0x1000U, 0U, 0U});
    parsed.dependencies.push_back({"/usr/lib/libWrapped.dylib", false});
    parsed.dyldInfo = mm::DyldInfo{};
    parsed.dyldInfo->bind = mm::DataRange{0U, bind.size()};
    const auto bytes = std::span<const std::byte>(
        reinterpret_cast<const std::byte*>(bind.data()), bind.size());
    std::vector<md::SymbolImport> imports;
    assert(mm::decodeClassicBindings(bytes, parsed, imports));
    assert(imports.size() == 1U);
    assert(imports[0].name == "_Wrapped64");
    assert(imports[0].provider == "/usr/lib/libWrapped.dylib");
  }

  {
    // All three chained import table layouts encode the same dependency
    // semantics. The engine only needs this table for summary planning; walking
    // pointer chains is intentionally unnecessary here.
    for (const std::uint32_t format : {1U, 2U, 3U}) {
      const std::size_t entrySize = format == 1U ? 4U : (format == 2U ? 8U : 16U);
      std::vector<std::uint8_t> payload;
      appendLE32(payload, 0U); // fixups_version
      appendLE32(payload, 0U); // starts_offset
      appendLE32(payload, 28U);
      appendLE32(payload, static_cast<std::uint32_t>(28U + entrySize));
      appendLE32(payload, 1U);
      appendLE32(payload, format);
      appendLE32(payload, 0U); // uncompressed symbols
      if (format == 3U) {
        const std::uint64_t raw = 1ULL | (1ULL << 16U); // dylib #1, weak
        appendLE64(payload, raw);
        appendLE64(payload, 0U);
      } else {
        const std::uint32_t raw = 1U | (1U << 8U); // dylib #1, weak
        appendLE32(payload, raw);
        if (format == 2U) appendLE32(payload, 0U);
      }
      const std::string symbol = "_ChainedImport";
      payload.insert(payload.end(), symbol.begin(), symbol.end());
      payload.push_back(0U);

      mm::ParsedImage parsed;
      parsed.chainedFixups = mm::DataRange{0U, payload.size()};
      parsed.dependencies.push_back({"/usr/lib/libProvider.dylib", false});
      std::vector<md::SymbolImport> imports;
      const auto bytes = std::span<const std::byte>(
          reinterpret_cast<const std::byte *>(payload.data()), payload.size());
      assert(mm::decodeChainedFixupImports(bytes, parsed, imports));
      assert(imports.size() == 1U);
      assert(imports[0].name == symbol);
      assert(imports[0].provider == "/usr/lib/libProvider.dylib");
      assert(imports[0].weak);
    }
  }
  {
    // 0xFF is the special -1 ordinal in the compact 8-bit chained format.
    std::vector<std::uint8_t> payload;
    for (const auto value : {0U, 0U, 28U, 32U, 1U, 1U, 0U}) appendLE32(payload, value);
    appendLE32(payload, 0xffU);
    const std::string symbol = "_FromMainExecutable";
    payload.insert(payload.end(), symbol.begin(), symbol.end());
    payload.push_back(0U);
    mm::ParsedImage parsed;
    parsed.chainedFixups = mm::DataRange{0U, payload.size()};
    std::vector<md::SymbolImport> imports;
    const auto bytes = std::span<const std::byte>(
        reinterpret_cast<const std::byte *>(payload.data()), payload.size());
    assert(mm::decodeChainedFixupImports(bytes, parsed, imports));
    assert(imports.size() == 1U && imports[0].provider == "<main-executable>");
  }
  {
    // Old ARMv7 LC_FUNCTION_STARTS stores the Thumb state in bit zero. Verify
    // that a stripped Thumb-2 BLX call is still attributed to a stable
    // synthetic function and resolved through S_SYMBOL_STUBS/indirect symbols.
    std::vector<std::byte> code(0x20U);
    code[0] = std::byte{0x10}; code[1] = std::byte{0xf3};
    code[2] = std::byte{0x02}; code[3] = std::byte{0xeb};
    mm::ParsedImage parsed;
    parsed.target = {md::BinaryFormat::MachO, md::Platform::IOS, md::Architecture::Armv7};
    mm::Section text;
    text.sectionName = "__text"; text.segmentName = "__TEXT";
    text.address = 0x00c5aba6U; text.size = 4U; text.fileOffset = 0U;
    text.flags = 0x80000400U;
    mm::Section stubs;
    stubs.sectionName = "__picsymbolstub4"; stubs.segmentName = "__TEXT";
    stubs.address = 0x00f6b1acU; stubs.size = 16U; stubs.fileOffset = 4U;
    stubs.flags = 0x80000408U; stubs.reserved1 = 0U; stubs.reserved2 = 16U;
    parsed.sections = {text, stubs};
    parsed.functionStarts = {0x00c5aba7U};
    parsed.indirectSymbols = {1U};
    parsed.symbols.resize(2U);
    parsed.symbols[1].name = "_memchr";
    std::vector<md::ReferenceEdge> edges;
    assert(mm::analyzeCallsites(code, parsed, edges));
    assert(edges.size() == 1U);
    assert(edges[0].from == "@macho:0xc5aba6" && edges[0].to == "_memchr");
    assert(edges[0].kind == md::ReferenceKind::Call && edges[0].count == 1U);
  }
  {
    // Reachability projection must scan local callees reached from the roots
    // while excluding unrelated functions. Full still sees both edges.
    std::vector<std::byte> code(12U);
    const auto put32 = [&](std::size_t offset, std::uint32_t value) {
      for (unsigned byte = 0; byte < 4U; ++byte)
        code[offset + byte] = std::byte((value >> (byte * 8U)) & 0xffU);
    };
    put32(0U, 0x94000001U);  // _entry -> _reachable
    put32(4U, 0xd503201fU);  // nop
    put32(8U, 0x97fffffeU);  // _dead -> _entry
    mm::ParsedImage parsed;
    parsed.target = {md::BinaryFormat::MachO, md::Platform::MacOS, md::Architecture::Arm64};
    mm::Section text;
    text.sectionName = "__text"; text.segmentName = "__TEXT";
    text.address = 0x1000U; text.size = code.size(); text.fileOffset = 0U;
    text.flags = 0x80000400U;
    parsed.sections = {text};
    parsed.functionStarts = {0x1000U, 0x1004U, 0x1008U};
    for (const auto [name, address] :
         std::vector<std::pair<std::string, std::uint64_t>>{{"_entry", 0x1000U},
                                                            {"_reachable", 0x1004U},
                                                            {"_dead", 0x1008U}}) {
      mm::ParsedSymbol symbol;
      symbol.name = name; symbol.value = address; symbol.type = 0x0eU; symbol.section = 1U;
      parsed.symbols.push_back(std::move(symbol));
    }
    std::vector<md::ReferenceEdge> fullEdges;
    assert(mm::analyzeCallsites(code, parsed, fullEdges));
    assert(fullEdges.size() == 2U);
    std::vector<md::ReferenceEdge> reachableEdges;
    const std::vector<std::string> roots{"_entry"};
    assert(mm::analyzeCallsites(code, parsed, reachableEdges, roots));
    assert(reachableEdges.size() == 1U);
    assert(reachableEdges[0].from == "_entry" && reachableEdges[0].to == "_reachable");
  }
  const auto nonce = std::to_string(
      std::chrono::steady_clock::now().time_since_epoch().count());
  TemporaryTree tree{std::filesystem::temp_directory_path() /
                     ("mosaic-toolchain-macho-" + nonce)};
  const auto root = writeFile(tree.root / "App", armv7Root());
  writeFile(tree.root / "Frameworks/libChild.dylib", fatChild());

  auto engine = md::makeDefaultEngine();
  md::InspectionReport report;
  auto status = engine.inspect({root}, report);
  assert(status);
  assert(report.backend == "macho");
  assert(report.failures.empty());
  assert(report.images.size() == 2U);
  assert(report.images[0].target.format == md::BinaryFormat::MachO);
  assert(report.images[0].target.platform == md::Platform::IOS);
  assert(report.images[0].target.architecture == md::Architecture::Armv7);
  assert(report.images[0].build.platformIdentifier == 2U);
  assert((report.images[0].build.minimumOS == md::Version{10U, 0U, 0U}));
  assert((report.images[0].build.sdk == md::Version{10U, 3U, 4U}));
  assert(report.images[0].build.tools.empty());
  assert(report.images[0].dependencies.size() == 2U);
  assert(hasImport(report.images[0], "_UIApplicationMain",
                   "/System/Library/Frameworks/UIKit.framework/UIKit"));
  assert(hasExport(report.images[0], "_rootExport"));
  assert(report.images[1].target.architecture == md::Architecture::Armv7);
  assert(report.images[0].referencesComplete);

  md::InspectionRequest summaryRequest{root, false};
  summaryRequest.detail = md::InspectionDetail::Summary;
  md::InspectionReport summaryReport;
  status = engine.inspect(summaryRequest, summaryReport);
  assert(status && summaryReport.images.size() == 1U);
  assert(!summaryReport.images[0].referencesComplete);
  assert(summaryReport.images[0].references.empty());
  assert(summaryReport.images[0].dependencies.size() == report.images[0].dependencies.size());
  assert(summaryReport.images[0].dependencies[0].name == report.images[0].dependencies[0].name);
  assert(summaryReport.images[0].imports.size() == report.images[0].imports.size());
  assert(summaryReport.images[0].exports.size() == report.images[0].exports.size());

  // Per-image summaries make a closure incrementally reusable. The first run
  // populates root+child, the second is fully hot, and changing only the child
  // must keep the root green while reparsing just that child.
  const auto cacheDirectory = tree.root / "cache";
  md::SummaryCacheStats imageStats;
  md::InspectionRequest cachedRequest{root};
  cachedRequest.incrementalCacheDirectory = cacheDirectory;
  cachedRequest.cacheStats = &imageStats;
  md::InspectionReport cachedReport;
  status = engine.inspect(cachedRequest, cachedReport);
  assert(status && cachedReport.images.size() == 2U);
  assert(imageStats.imageMisses == 2U && imageStats.imageStores == 2U);

  imageStats = {};
  cachedReport = {};
  status = engine.inspect(cachedRequest, cachedReport);
  assert(status && cachedReport.images.size() == 2U);
  assert(imageStats.imageHits == 2U && imageStats.imageMisses == 0U);

  {
    std::ofstream append(tree.root / "Frameworks/libChild.dylib",
                         std::ios::binary | std::ios::app);
    append.put('\0');
    assert(append);
  }
  imageStats = {};
  cachedReport = {};
  status = engine.inspect(cachedRequest, cachedReport);
  assert(status && cachedReport.images.size() == 2U);
  assert(imageStats.imageHits == 1U && imageStats.imageMisses == 1U &&
         imageStats.imageStores == 1U);

  // A prevalidated root fingerprint may be forwarded by an orchestrator. The
  // backend must reuse it only while its stat witness still matches.
  const auto hintedRoot = writeFile(tree.root / "HintedRoot", modernArm64());
  const auto hintCacheDirectory = tree.root / "hint-cache";
  md::SummaryCache hintCache(hintCacheDirectory);
  md::SummaryCacheStats resolveHintStats;
  std::string hintedKey; bool hintedMetadataHit = false; md::ArtifactWitness hintedWitness;
  status = hintCache.resolveContentKey(hintedRoot, hintedKey, hintedMetadataHit,
                                       &resolveHintStats, &hintedWitness);
  assert(status && resolveHintStats.fingerprintHashes == 1U);
  md::InspectionRequest hintedRequest{hintedRoot, false};
  hintedRequest.detail = md::InspectionDetail::Summary;
  hintedRequest.incrementalCacheDirectory = hintCacheDirectory;
  hintedRequest.rootFingerprintHint =
      md::ArtifactFingerprintHint{hintedKey, hintedWitness.size, hintedWitness.writeTime};
  md::SummaryCacheStats hintedStats; hintedRequest.cacheStats = &hintedStats;
  md::InspectionReport hintedReport;
  status = engine.inspect(hintedRequest, hintedReport);
  assert(status && hintedReport.images.size() == 1U);
  assert(hintedStats.fingerprintHintHits == 1U);
  assert(hintedStats.fingerprintHintMisses == 0U && hintedStats.fingerprintHashes == 0U);
  assert(hintedStats.imageMisses == 1U && hintedStats.imageStores == 1U);
  {
    std::ofstream append(hintedRoot, std::ios::binary | std::ios::app);
    append.put('\0'); assert(append);
  }
  hintedStats = {}; hintedReport = {};
  status = engine.inspect(hintedRequest, hintedReport);
  assert(status && hintedReport.images.size() == 1U);
  assert(hintedStats.fingerprintHintHits == 0U && hintedStats.fingerprintHintMisses == 1U);
  assert(hintedStats.fingerprintHashes == 1U);
  assert(hintedStats.imageMisses == 1U && hintedStats.imageStores == 1U);

  const auto wrapRoot = writeFile(tree.root / "Wraparound", armv7WraparoundBind());
  md::InspectionReport wrapReport;
  status = engine.inspect({wrapRoot, false}, wrapReport);
  assert(status && wrapReport.images.size() == 1U);
  assert(hasImport(wrapReport.images[0], "_UIApplicationMain",
                   "/System/Library/Frameworks/UIKit.framework/UIKit"));

  md::InspectionReport fatRoot;
  status = engine.inspect({tree.root / "Frameworks/libChild.dylib"}, fatRoot);
  assert(status && fatRoot.images.size() == 1U);
  assert(fatRoot.images[0].target.architecture == md::Architecture::Arm64);

  md::InspectionRequest preferredChild{tree.root / "Frameworks/libChild.dylib", false};
  preferredChild.preferredArchitecture = md::Architecture::Armv7;
  md::InspectionReport preferredChildReport;
  status = engine.inspect(preferredChild, preferredChildReport);
  assert(status && preferredChildReport.images.size() == 1U);
  assert(preferredChildReport.images[0].target.architecture == md::Architecture::Armv7);

  const auto modern = writeFile(tree.root / "ModernArm64", modernArm64());
  md::InspectionReport modernReport;
  status = engine.inspect({modern, false}, modernReport);
  assert(status && modernReport.images.size() == 1U);
  const auto &modernImage = modernReport.images[0];
  assert(modernImage.target.architecture == md::Architecture::Arm64);
  assert(modernImage.build.platformIdentifier == 2U);
  assert((modernImage.build.minimumOS == md::Version{13U, 2U, 0U}));
  assert((modernImage.build.sdk == md::Version{18U, 4U, 0U}));
  assert((modernImage.build.source == md::SourceVersion{1U, 2U, 3U, 4U, 5U}));
  assert(modernImage.build.tools.size() == 3U);
  assert(modernImage.build.tools[0].identifier == 1U);
  assert((modernImage.build.tools[0].version == md::Version{15U, 1U, 0U}));
  assert(modernImage.build.tools[1].identifier == 2U);
  assert((modernImage.build.tools[1].version == md::Version{6U, 0U, 0U}));
  assert(modernImage.build.tools[2].identifier == 3U);
  assert((modernImage.build.tools[2].version == md::Version{10U, 2U, 1U}));

  auto malformedBuild = modernArm64();
  writeLE32(malformedBuild, 32U + 72U + 20U, 100U);
  const auto malformedBuildPath =
      writeFile(tree.root / "MalformedBuildVersion", malformedBuild);
  md::InspectionReport malformedBuildReport;
  status = engine.inspect({malformedBuildPath, false}, malformedBuildReport);
  assert(!status && status.code == mosaic::core::StatusCode::InvalidFormat);

  const auto chained = writeFile(tree.root / "Chained", armv7ChainedFixups());
  md::InspectionReport chainedReport;
  status = engine.inspect({chained}, chainedReport);
  assert(status);
  assert(chainedReport.images.size() == 1U);
  assert(chainedReport.failures.empty());
  assert(chainedReport.images[0].importsComplete);
  assert(hasImport(chainedReport.images[0], "_UIApplicationMain",
                   "/System/Library/Frameworks/UIKit.framework/UIKit"));

  md::InspectionReport rootOnly;
  status = engine.inspect({root, false}, rootOnly);
  assert(status && rootOnly.images.size() == 1U);

  auto malformedSections = simpleThin(12U, 9U, false);
  writeLE32(malformedSections, 28U + 48U, 1U);
  const auto malformedSectionsPath =
      writeFile(tree.root / "MalformedSections", malformedSections);
  md::InspectionReport malformedReport;
  status = engine.inspect({malformedSectionsPath}, malformedReport);
  assert(!status && status.code == mosaic::core::StatusCode::InvalidFormat);

  const auto completeRoot = armv7Root();
  for (std::size_t divisor = 2U; divisor <= 10U; ++divisor) {
    const std::size_t cut = completeRoot.size() * divisor / 11U;
    std::vector<std::uint8_t> truncated(completeRoot.begin(),
                                        completeRoot.begin() + cut);
    const auto truncatedPath = writeFile(
        tree.root / ("Truncated-" + std::to_string(divisor)), truncated);
    md::InspectionReport truncatedReport;
    status = engine.inspect({truncatedPath}, truncatedReport);
    assert(!status);
  }

  const auto armv6 = writeFile(tree.root / "Armv6", simpleThin(12U, 6U, false));
  md::InspectionReport unsupported;
  unsupported.backend = "preserved";
  status = engine.inspect({armv6}, unsupported);
  assert(!status && status.code == mosaic::core::StatusCode::Unsupported);
  assert(unsupported.backend == "preserved");

  const auto *backend = engine.backend("macho");
  assert(backend != nullptr);
  const auto capabilities = backend->capabilities();
  assert(capabilities.dependencyClosure && capabilities.imports &&
         capabilities.exports);
  assert(std::find(capabilities.architectures.begin(),
                   capabilities.architectures.end(), md::Architecture::Armv7) !=
         capabilities.architectures.end());
  return 0;
}
