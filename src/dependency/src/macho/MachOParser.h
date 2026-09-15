#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <mosaic/core/Status.h>
#include <mosaic/dependency/Model.h>

namespace mosaic::dependency::macho {

struct DataRange {
  std::uint64_t offset = 0;
  std::uint64_t size = 0;
};

struct Segment {
  std::string name;
  std::uint64_t virtualAddress = 0;
  std::uint64_t virtualSize = 0;
  std::uint64_t fileOffset = 0;
  std::uint64_t fileSize = 0;
};

struct Section {
  std::string sectionName;
  std::string segmentName;
  std::uint64_t address = 0;
  std::uint64_t size = 0;
  std::uint64_t fileOffset = 0;
  std::uint32_t flags = 0;
  std::uint32_t reserved1 = 0;
  std::uint32_t reserved2 = 0;
};

struct ParsedSymbol {
  std::string name;
  std::uint64_t value = 0;
  std::uint8_t type = 0;
  std::uint8_t section = 0;
  std::uint16_t description = 0;
};

struct ParsedDependency {
  std::string name;
  bool weak = false;
};

struct SymbolTable {
  std::uint64_t symbolOffset = 0;
  std::uint32_t symbolCount = 0;
  std::uint64_t stringOffset = 0;
  std::uint64_t stringSize = 0;
};

struct DynamicSymbolTable {
  std::uint64_t indirectSymbolOffset = 0;
  std::uint32_t indirectSymbolCount = 0;
};

struct DyldInfo {
  DataRange bind;
  DataRange weakBind;
  DataRange lazyBind;
  DataRange exports;
};

struct ParsedImage {
  std::filesystem::path path;
  std::string identity;
  Target target;
  BuildMetadata build;
  std::uint64_t sliceOffset = 0;
  std::uint64_t sliceSize = 0;
  std::uint8_t pointerSize = 0;
  std::vector<Segment> segments;
  std::vector<Section> sections;
  std::vector<ParsedDependency> dependencies;
  std::vector<std::string> runPaths;
  std::optional<DyldInfo> dyldInfo;
  std::optional<DataRange> exportsTrie;
  std::optional<DataRange> chainedFixups;
  std::optional<DataRange> functionStartsRange;
  std::optional<SymbolTable> symbolTable;
  std::optional<DynamicSymbolTable> dynamicSymbolTable;
  std::vector<std::uint32_t> indirectSymbols;
  std::vector<std::uint64_t> functionStarts;
  std::vector<ParsedSymbol> symbols;
  std::vector<SymbolImport> imports;
  std::vector<SymbolExport> exports;
  std::vector<ReferenceEdge> references;
  bool referencesComplete = true;
  bool importsComplete = true;
  std::string importDiagnostic;
};

struct ParseOptions {
  std::optional<Architecture> preferredArchitecture;
  bool analyzeCallsites = true;
  bool materializeSymbols = true;
  std::span<const std::string> referenceRoots;
};

core::Status parse(std::span<const std::byte> file,
                   const std::filesystem::path &path,
                   const ParseOptions &options, ParsedImage &out);

core::Status parse(const std::filesystem::path &path,
                   const ParseOptions &options, ParsedImage &out);

} // namespace mosaic::dependency::macho
