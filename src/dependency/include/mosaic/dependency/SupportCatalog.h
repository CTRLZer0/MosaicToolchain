#pragma once

#include <filesystem>
#include <string>
#include <vector>

#include <mosaic/core/Status.h>

namespace mosaic::dependency {

// Loads runtime-support evidence. Plain files contain one symbol per line.
// MOSAIC-C-ABI catalogs contribute only records with an executable recipe.
core::Status loadSupportedSymbols(const std::filesystem::path& path,
                                  std::vector<std::string>& out);

}  // namespace mosaic::dependency
