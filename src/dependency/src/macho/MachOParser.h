#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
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
  std::uint64_t virtualAddress = 0;
  std::uint64_t virtualSize = 0;
  std::uint64_t fileOffset = 0;
  std::uint64_t fileSize = 0;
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
  std::vector<ParsedDependency> dependencies;
  std::vector<std::string> runPaths;
  std::optional<DyldInfo> dyldInfo;
  std::optional<DataRange> exportsTrie;
  std::optional<DataRange> chainedFixups;
  std::optional<SymbolTable> symbolTable;
  std::vector<SymbolImport> imports;
  std::vector<SymbolExport> exports;
  bool importsComplete = true;
  std::string importDiagnostic;
};

struct ParseOptions {
  std::optional<Architecture> preferredArchitecture;
};

core::Status parse(const std::filesystem::path &path,
                   const ParseOptions &options, ParsedImage &out);

} // namespace mosaic::dependency::macho
