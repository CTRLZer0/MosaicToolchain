#pragma once

#include <cstddef>
#include <span>
#include <string>
#include <vector>

#include <mosaic/core/Status.h>
#include <mosaic/dependency/Model.h>

namespace mosaic::dependency::android_detail {

struct ElfInspection {
    Architecture architecture = Architecture::Unknown;
    std::vector<std::string> needed;
    std::vector<SymbolImport> imports;
    std::vector<SymbolExport> exports;
};

core::Status inspectElf(std::span<const std::byte> bytes, ElfInspection& out);

}  // namespace mosaic::dependency::android_detail
