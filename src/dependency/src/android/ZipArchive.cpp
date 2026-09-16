#include "ZipArchive.h"

#include <algorithm>
#include <array>
#include <fstream>
#include <limits>
#include <optional>
#include <system_error>

#include <zlib.h>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace mosaic::dependency::android_detail {

struct ZipArchive::Mapping {
    const std::byte* data = nullptr;
    std::size_t size = 0;
#if defined(_WIN32)
    HANDLE file = INVALID_HANDLE_VALUE;
    HANDLE mapping = nullptr;
    ~Mapping() {
        if (data) UnmapViewOfFile(data);
        if (mapping) CloseHandle(mapping);
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    }
#else
    ~Mapping() {
        if (data && size != 0U) ::munmap(const_cast<std::byte*>(data), size);
    }
#endif
};

namespace {

std::uint16_t u16(std::span<const std::byte> b, std::size_t o) {
    return static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(b[o])) |
           (static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(b[o + 1])) << 8U);
}
std::uint32_t u32(std::span<const std::byte> b, std::size_t o) {
    return static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[o])) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[o + 1])) << 8U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[o + 2])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(b[o + 3])) << 24U);
}
bool within(std::uint64_t offset, std::uint64_t size, std::uint64_t limit) {
    return offset <= limit && size <= limit - offset;
}
core::Status invalid(std::string message) {
    return core::Status::error(core::StatusCode::InvalidFormat, std::move(message));
}
bool safeName(std::string_view name) {
    if (name.empty() || name.front() == '/' || name.find('\\') != std::string_view::npos) return false;
    std::size_t start = 0;
    while (start <= name.size()) {
        const auto end = name.find('/', start);
        const auto part = name.substr(start, end == std::string_view::npos ? name.size() - start : end - start);
        if (part == "..") return false;
        if (end == std::string_view::npos) break;
        start = end + 1;
    }
    return true;
}

}  // namespace

core::Status ZipArchive::open(const std::filesystem::path& path, ZipArchive& out) {
    out = {};
    std::ifstream input(path, std::ios::binary);
    if (!input) return core::Status::error(core::StatusCode::NotFound, "APK archive could not be opened");
    input.seekg(0, std::ios::end);
    const auto end = input.tellg();
    if (end < 22) return invalid("ZIP archive is too small for EOCD");
    const std::uint64_t fileSize = static_cast<std::uint64_t>(end);
    const std::size_t tailSize = static_cast<std::size_t>(std::min<std::uint64_t>(fileSize, 22U + 65535U));
    std::vector<std::byte> tail(tailSize);
    input.seekg(static_cast<std::streamoff>(fileSize - tailSize), std::ios::beg);
    input.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(tail.size()));
    if (static_cast<std::size_t>(input.gcount()) != tail.size()) return invalid("ZIP EOCD tail is truncated");

    std::optional<std::size_t> eocd;
    for (std::size_t i = tail.size() - 22U + 1U; i-- > 0;) {
        if (u32(tail, i) == 0x06054b50U) { eocd = i; break; }
    }
    if (!eocd) return invalid("ZIP EOCD record was not found");
    const auto e = *eocd;
    if (u16(tail, e + 4) != 0 || u16(tail, e + 6) != 0)
        return core::Status::error(core::StatusCode::Unsupported, "multi-disk ZIP archives are unsupported");
    const std::uint16_t entriesDisk = u16(tail, e + 8);
    const std::uint16_t entriesTotal = u16(tail, e + 10);
    const std::uint32_t centralSize = u32(tail, e + 12);
    const std::uint32_t centralOffset = u32(tail, e + 16);
    if (entriesDisk == 0xffffU || entriesTotal == 0xffffU || centralSize == 0xffffffffU || centralOffset == 0xffffffffU)
        return core::Status::error(core::StatusCode::Unsupported, "ZIP64 APK archives are not implemented yet");
    if (entriesDisk != entriesTotal || !within(centralOffset, centralSize, fileSize))
        return invalid("ZIP central directory bounds/count are inconsistent");

    std::vector<std::byte> central(centralSize);
    input.clear();
    input.seekg(static_cast<std::streamoff>(centralOffset), std::ios::beg);
    input.read(reinterpret_cast<char*>(central.data()), static_cast<std::streamsize>(central.size()));
    if (static_cast<std::size_t>(input.gcount()) != central.size()) return invalid("ZIP central directory is truncated");

    std::size_t cursor = 0;
    std::vector<ZipEntry> entries;
    entries.reserve(entriesTotal);
    while (cursor < central.size()) {
        if (!within(cursor, 46, central.size()) || u32(central, cursor) != 0x02014b50U)
            return invalid("ZIP central directory entry header is invalid");
        const std::uint16_t flags = u16(central, cursor + 8);
        const std::uint16_t method = u16(central, cursor + 10);
        const std::uint16_t nameLength = u16(central, cursor + 28);
        const std::uint16_t extraLength = u16(central, cursor + 30);
        const std::uint16_t commentLength = u16(central, cursor + 32);
        const std::uint64_t recordSize = 46ULL + nameLength + extraLength + commentLength;
        if (!within(cursor, recordSize, central.size())) return invalid("ZIP central directory entry is truncated");
        if ((flags & 0x1U) != 0) return core::Status::error(core::StatusCode::Unsupported, "encrypted APK entries are unsupported");
        std::string name(reinterpret_cast<const char*>(central.data() + cursor + 46), nameLength);
        if (!safeName(name)) return invalid("ZIP entry contains an unsafe path");
        entries.push_back({std::move(name), method, u32(central, cursor + 16), u32(central, cursor + 20),
                           u32(central, cursor + 24), u32(central, cursor + 42)});
        cursor += static_cast<std::size_t>(recordSize);
    }
    if (cursor != central.size() || entries.size() != entriesTotal)
        return invalid("ZIP central directory does not match EOCD entry count");
    out.path_ = path;
    out.entries_ = std::move(entries);
    return core::Status::ok();
}

const ZipEntry* ZipArchive::find(std::string_view name) const noexcept {
    const auto it = std::find_if(entries_.begin(), entries_.end(), [name](const ZipEntry& e) { return e.name == name; });
    return it == entries_.end() ? nullptr : &*it;
}

core::Status ZipArchive::mapReadOnly(std::size_t maximumBytes) {
    if (mapping_) return core::Status::ok();
    std::error_code ec;
    const auto rawSize = std::filesystem::file_size(path_, ec);
    if (ec) return core::Status::error(core::StatusCode::NotFound, "APK archive size could not be read");
    if (rawSize == 0U) return invalid("APK archive is empty");
    if (rawSize > maximumBytes)
        return core::Status::error(core::StatusCode::ResourceExhausted,
                                   "APK archive exceeds configured mapping limit");
    const auto size = static_cast<std::size_t>(rawSize);
    auto mapping = std::make_shared<Mapping>();
#if defined(_WIN32)
    mapping->file = CreateFileW(path_.c_str(), GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (mapping->file == INVALID_HANDLE_VALUE)
        return core::Status::error(core::StatusCode::NotFound, "APK archive could not be mapped");
    LARGE_INTEGER mappedSize{};
    if (!GetFileSizeEx(mapping->file, &mappedSize) || mappedSize.QuadPart < 0 ||
        static_cast<std::uint64_t>(mappedSize.QuadPart) != rawSize)
        return invalid("APK archive size changed while preparing mapping");
    mapping->mapping = CreateFileMappingW(mapping->file, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!mapping->mapping)
        return core::Status::error(core::StatusCode::InternalError, "APK file mapping could not be created");
    const auto view = MapViewOfFile(mapping->mapping, FILE_MAP_READ, 0, 0, 0);
    if (!view)
        return core::Status::error(core::StatusCode::InternalError, "APK file mapping view could not be created");
    mapping->data = reinterpret_cast<const std::byte*>(view);
    mapping->size = size;
#else
    const int fd = ::open(path_.c_str(), O_RDONLY);
    if (fd < 0) return core::Status::error(core::StatusCode::NotFound, "APK archive could not be mapped");
    struct stat st{};
    if (::fstat(fd, &st) != 0 || st.st_size < 0 || static_cast<std::uint64_t>(st.st_size) != rawSize) {
        ::close(fd);
        return invalid("APK archive size changed while preparing mapping");
    }
    void* view = ::mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
    ::close(fd);
    if (view == MAP_FAILED)
        return core::Status::error(core::StatusCode::InternalError, "APK file mapping could not be created");
    mapping->data = reinterpret_cast<const std::byte*>(view);
    mapping->size = size;
#endif
    mapping_ = std::move(mapping);
    return core::Status::ok();
}

core::Status ZipArchive::compressedView(const ZipEntry& entry, std::size_t maximumBytes,
                                        std::span<const std::byte>& out) const {
    out = {};
    if (!mapping_)
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "APK archive does not have a read-only mapping");
    if (entry.compressedSize > maximumBytes)
        return core::Status::error(core::StatusCode::ResourceExhausted,
                                   "APK entry exceeds configured compressed limit");
    const std::span<const std::byte> bytes(mapping_->data, mapping_->size);
    if (!within(entry.localHeaderOffset, 30U, bytes.size()) || u32(bytes, entry.localHeaderOffset) != 0x04034b50U)
        return invalid("APK local entry header is invalid");
    const std::uint16_t nameLength = u16(bytes, entry.localHeaderOffset + 26U);
    const std::uint16_t extraLength = u16(bytes, entry.localHeaderOffset + 28U);
    const std::uint64_t dataOffset = static_cast<std::uint64_t>(entry.localHeaderOffset) + 30ULL +
                                     nameLength + extraLength;
    if (!within(dataOffset, entry.compressedSize, bytes.size()))
        return invalid("APK compressed entry data is truncated");
    out = bytes.subspan(static_cast<std::size_t>(dataOffset), entry.compressedSize);
    return core::Status::ok();
}

core::Status ZipArchive::readCompressed(const ZipEntry& entry, std::size_t maximumBytes,
                                        std::vector<std::byte>& out) const {
    out.clear();
    if (entry.compressedSize > maximumBytes)
        return core::Status::error(core::StatusCode::ResourceExhausted,
                                   "APK entry exceeds configured compressed limit");
    std::ifstream input(path_, std::ios::binary);
    if (!input) return core::Status::error(core::StatusCode::NotFound, "APK archive could not be reopened");
    std::array<std::byte, 30> local{};
    input.seekg(static_cast<std::streamoff>(entry.localHeaderOffset), std::ios::beg);
    input.read(reinterpret_cast<char*>(local.data()), static_cast<std::streamsize>(local.size()));
    if (static_cast<std::size_t>(input.gcount()) != local.size() || u32(local, 0) != 0x04034b50U)
        return invalid("APK local entry header is invalid");
    const std::uint16_t nameLength = u16(local, 26);
    const std::uint16_t extraLength = u16(local, 28);
    const std::uint64_t dataOffset = static_cast<std::uint64_t>(entry.localHeaderOffset) + 30ULL + nameLength + extraLength;
    out.resize(entry.compressedSize);
    input.seekg(static_cast<std::streamoff>(dataOffset), std::ios::beg);
    input.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    if (static_cast<std::size_t>(input.gcount()) != out.size()) {
        out.clear();
        return invalid("APK compressed entry data is truncated");
    }
    return core::Status::ok();
}

core::Status ZipArchive::decode(const ZipEntry& entry, std::span<const std::byte> compressed,
                                std::size_t maximumBytes, std::vector<std::byte>& out) const {
    out.clear();
    if (entry.uncompressedSize > maximumBytes)
        return core::Status::error(core::StatusCode::ResourceExhausted,
                                   "APK entry exceeds configured uncompressed limit");
    if (compressed.size() != entry.compressedSize)
        return invalid("APK compressed entry size does not match central directory");
    if (entry.compressionMethod == 0) {
        if (entry.compressedSize != entry.uncompressedSize) return invalid("stored ZIP entry has mismatched sizes");
        out.assign(compressed.begin(), compressed.end());
    } else if (entry.compressionMethod == 8) {
        out.resize(entry.uncompressedSize);
        z_stream stream{};
        stream.next_in = reinterpret_cast<Bytef*>(const_cast<std::byte*>(compressed.data()));
        stream.avail_in = static_cast<uInt>(compressed.size());
        stream.next_out = reinterpret_cast<Bytef*>(out.data());
        stream.avail_out = static_cast<uInt>(out.size());
        if (inflateInit2(&stream, -MAX_WBITS) != Z_OK)
            return invalid("zlib could not initialize raw DEFLATE stream");
        const int result = inflate(&stream, Z_FINISH);
        inflateEnd(&stream);
        if (result != Z_STREAM_END || stream.total_out != entry.uncompressedSize)
            return invalid("APK DEFLATE entry failed to inflate to declared size");
    } else {
        return core::Status::error(core::StatusCode::Unsupported,
                                   "APK entry compression method is unsupported");
    }
    const auto crc = static_cast<std::uint32_t>(::crc32(0L, reinterpret_cast<const Bytef*>(out.data()), static_cast<uInt>(out.size())));
    if (crc != entry.crc32) { out.clear(); return invalid("APK entry CRC32 does not match central directory"); }
    return core::Status::ok();
}

core::Status ZipArchive::read(const ZipEntry& entry, std::size_t maximumBytes,
                              std::vector<std::byte>& out) const {
    constexpr std::size_t kCompressionOverheadAllowance = 1024U * 1024U;
    const std::size_t compressedLimit = maximumBytes > std::numeric_limits<std::size_t>::max() - kCompressionOverheadAllowance
        ? std::numeric_limits<std::size_t>::max()
        : maximumBytes + kCompressionOverheadAllowance;
    if (mapping_) {
        std::span<const std::byte> compressed;
        auto status = compressedView(entry, compressedLimit, compressed);
        if (!status) return status;
        return decode(entry, compressed, maximumBytes, out);
    }
    std::vector<std::byte> compressed;
    auto status = readCompressed(entry, compressedLimit, compressed);
    if (!status) return status;
    return decode(entry, compressed, maximumBytes, out);
}

}  // namespace mosaic::dependency::android_detail
