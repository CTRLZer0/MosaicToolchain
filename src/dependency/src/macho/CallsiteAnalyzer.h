#pragma once

#include <cstddef>
#include <span>
#include <vector>

#include <mosaic/core/Status.h>
#include <mosaic/dependency/Model.h>

#include "MachOParser.h"

namespace mosaic::dependency::macho {

core::Status analyzeCallsites(std::span<const std::byte> slice,
                              const ParsedImage& image,
                              std::vector<ReferenceEdge>& out,
                              std::span<const std::string> roots = {});

}  // namespace mosaic::dependency::macho
