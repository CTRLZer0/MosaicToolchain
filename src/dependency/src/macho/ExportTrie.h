#pragma once

#include <span>
#include <vector>

#include <mosaic/core/Status.h>
#include <mosaic/dependency/Model.h>

namespace mosaic::dependency::macho {

core::Status decodeExportTrie(std::span<const std::byte> trie,
                              std::vector<SymbolExport> &out);

} // namespace mosaic::dependency::macho
