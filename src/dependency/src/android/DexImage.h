#pragma once

#include <cstddef>
#include <span>
#include <string>
#include <vector>

#include <mosaic/core/Status.h>

namespace mosaic::dependency::android_detail {

struct DexInspection {
    std::vector<std::string> definedClasses;
    std::vector<std::string> referencedClasses;
};

core::Status inspectDex(std::span<const std::byte> bytes, DexInspection& out);

}  // namespace mosaic::dependency::android_detail
