#pragma once

#include <span>
#include <vector>

#include <mosaic/core/Status.h>
#include <mosaic/dependency/Model.h>

#include "MachOParser.h"

namespace mosaic::dependency::macho {

core::Status decodeClassicBindings(std::span<const std::byte> slice,
                                   const ParsedImage &image,
                                   std::vector<SymbolImport> &out);
core::Status decodeChainedFixupImports(std::span<const std::byte> slice,
                                        const ParsedImage &image,
                                        std::vector<SymbolImport> &out);

} // namespace mosaic::dependency::macho
