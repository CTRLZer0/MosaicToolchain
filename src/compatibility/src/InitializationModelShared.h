#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>

#include <mosaic/compatibility/InitializationModel.h>

namespace mosaic::compatibility::detail {

inline constexpr size_t kInitializationMaxField = 4096;
inline constexpr size_t kInitializationMaxLine = 65536;

inline size_t initializationStageIndex(InitializationStage stage) noexcept {
    return static_cast<size_t>(stage);
}

inline uint64_t saturatingAdd(uint64_t left, uint64_t right) noexcept {
    return left > std::numeric_limits<uint64_t>::max() - right
        ? std::numeric_limits<uint64_t>::max() : left + right;
}

}  // namespace mosaic::compatibility::detail
