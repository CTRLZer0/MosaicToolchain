#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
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

// Computes the exact same stable identity from bytes already resident in
// memory. This lets parsers and the cache share one physical artifact read.
core::Status fingerprintBytes(const std::filesystem::path& artifact,
                              std::span<const std::byte> bytes,
                              std::string_view domainSalt,
                              bool includeNormalizedPath,
                              std::string& out);

}  // namespace mosaic::dependency::detail
