#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>

#include <mosaic/core/Status.h>

namespace mosaic::dependency::detail {

// Stable SHA-256 based artifact identity. The digest format is deliberately
// platform-independent so native accelerated implementations can be swapped in
// without invalidating caches produced on another host OS.
core::Status fingerprintArtifact(const std::filesystem::path& artifact,
                                 std::string_view domainSalt,
                                 bool includeNormalizedPath,
                                 std::string& out,
                                 std::uint64_t* bytesRead = nullptr);

}  // namespace mosaic::dependency::detail
