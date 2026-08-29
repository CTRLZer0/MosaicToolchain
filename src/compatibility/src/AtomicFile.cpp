/*
 * Mosaic — atomic compatibility persistence helper.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: crash-safe same-directory replacement for compatibility state.
 * Changelog:
 * - 2026-08-30: initial POSIX implementation with portable fallback.
 */
#include "AtomicFile.h"

#include <fstream>
#include <string>
#include <vector>

#if defined(__APPLE__) || defined(__unix__)
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace mosaic::compatibility::detail {
namespace {

#if defined(__APPLE__) || defined(__unix__)
bool writeAll(int fd, std::span<const char> bytes) noexcept {
    size_t offset = 0;
    while (offset < bytes.size()) {
        const ssize_t written = ::write(fd, bytes.data() + offset, bytes.size() - offset);
        if (written > 0) {
            offset += static_cast<size_t>(written);
            continue;
        }
        if (written < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}
#endif

}  // namespace

bool writeFileAtomically(const std::filesystem::path& path,
                         std::span<const char> bytes) noexcept {
    if (path.empty() || path.filename().empty()) return false;

#if defined(__APPLE__) || defined(__unix__)
    const std::filesystem::path parent = path.has_parent_path() ? path.parent_path() : ".";
    std::error_code error;
    if (!std::filesystem::is_directory(parent, error) || error) return false;

    std::string temporary = (parent / ("." + path.filename().string() + ".tmp.XXXXXX")).string();
    std::vector<char> mutablePath(temporary.begin(), temporary.end());
    mutablePath.push_back('\0');

    const int fd = ::mkstemp(mutablePath.data());
    if (fd < 0) return false;
    const std::filesystem::path temporaryPath(mutablePath.data());

    bool ok = writeAll(fd, bytes);
    if (ok) ok = ::fsync(fd) == 0;
    if (::close(fd) != 0) ok = false;
    if (ok) ok = ::rename(temporaryPath.c_str(), path.c_str()) == 0;

    if (!ok) {
        std::filesystem::remove(temporaryPath, error);
        return false;
    }

#if defined(O_DIRECTORY)
    const int directoryFd = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY);
    if (directoryFd >= 0) {
        (void)::fsync(directoryFd);
        (void)::close(directoryFd);
    }
#endif
    return true;
#else
    std::filesystem::path temporary = path;
    temporary += ".tmp";
    {
        std::ofstream stream(temporary, std::ios::binary | std::ios::trunc);
        if (!stream) return false;
        if (!bytes.empty()) stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        if (!stream) return false;
        stream.flush();
        if (!stream) return false;
    }

    std::error_code error;
    std::filesystem::rename(temporary, path, error);
    if (!error) return true;
    error.clear();
    std::filesystem::remove(path, error);
    error.clear();
    std::filesystem::rename(temporary, path, error);
    if (!error) return true;
    std::filesystem::remove(temporary, error);
    return false;
#endif
}

}  // namespace mosaic::compatibility::detail
