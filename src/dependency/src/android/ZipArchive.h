#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include <mosaic/core/Status.h>

namespace mosaic::dependency::android_detail {

struct ZipEntry {
    std::string name;
    std::uint16_t compressionMethod = 0;
    std::uint32_t crc32 = 0;
    std::uint32_t compressedSize = 0;
    std::uint32_t uncompressedSize = 0;
    std::uint32_t localHeaderOffset = 0;
};

class ZipArchive {
public:
    static core::Status open(const std::filesystem::path& path, ZipArchive& out);
    core::Status mapReadOnly(std::size_t maximumBytes);
    bool mapped() const noexcept { return static_cast<bool>(mapping_); }
    core::Status compressedView(const ZipEntry& entry, std::size_t maximumBytes,
                                std::span<const std::byte>& out) const;
    core::Status readCompressed(const ZipEntry& entry, std::size_t maximumBytes,
                                std::vector<std::byte>& out) const;
    core::Status decode(const ZipEntry& entry, std::span<const std::byte> compressed,
                        std::size_t maximumBytes, std::vector<std::byte>& out) const;
    core::Status read(const ZipEntry& entry, std::size_t maximumBytes,
                      std::vector<std::byte>& out) const;
    const std::vector<ZipEntry>& entries() const noexcept { return entries_; }
    const ZipEntry* find(std::string_view name) const noexcept;

private:
    struct Mapping;
    std::shared_ptr<Mapping> mapping_;
    std::filesystem::path path_;
    std::vector<ZipEntry> entries_;
};

}  // namespace mosaic::dependency::android_detail
