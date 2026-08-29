/*
 * Mosaic — hot-loadable compatibility support pack.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: versioned, memory-map-friendly .mosaicpack codec shared by the
 * runtime and Compatibility Studio.
 * Changelog:
 * - 2026-08-30: add explicit resource limits and structural hardening errors.
 * - 2026-08-29: add deterministic directory loading for runtime hot updates.
 * - 2026-08-29: initial binary format, integrity validation and registry bridge.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <vector>

#include <mosaic/compatibility/ShimRegistry.h>

namespace mosaic::compatibility {

inline constexpr char kSupportPackExtension[] = ".mosaicpack";
inline constexpr uint16_t kSupportPackFormatMajor = 1;
inline constexpr uint16_t kSupportPackFormatMinor = 0;
inline constexpr size_t kSupportPackMaxBytes = 64 * 1024 * 1024;
inline constexpr uint32_t kSupportPackMaxSections = 64;
inline constexpr uint32_t kSupportPackMaxDescriptors = 65536;
inline constexpr size_t kSupportPackMaxStringBytes = 64 * 1024;

enum class SupportPackError {
    None,
    Io,
    TooSmall,
    TooLarge,
    BadMagic,
    UnsupportedVersion,
    UnsupportedFlags,
    MalformedLayout,
    OverlappingSections,
    InvalidStringOffset,
    InvalidDescriptor,
    DuplicateComponent,
    IntegrityMismatch,
};

struct SupportPackDirectoryResult {
    size_t loaded = 0;
    size_t rejected = 0;
};

/// Decoded compatibility data. The on-disk representation is deliberately a
/// compact table plus one string pool; decoding happens once at install/load
/// time and then feeds the existing ShimRegistry hot path.
class SupportPack {
public:
    SupportPack() = default;
    explicit SupportPack(std::vector<ShimDescriptor> descriptors)
        : descriptors_(std::move(descriptors)) {}

    static std::vector<std::byte> encode(std::span<const ShimDescriptor> descriptors);
    static bool decode(std::span<const std::byte> bytes, SupportPack& out,
                       SupportPackError* error = nullptr);
    static bool load(const std::filesystem::path& path, SupportPack& out,
                     SupportPackError* error = nullptr);

    /// Loads *.mosaicpack files in lexical filename order. Later packs override
    /// earlier descriptors via ShimRegistry::registerShim, giving source/update
    /// layers deterministic precedence without changing the legacy router.
    static SupportPackDirectoryResult applyDirectory(const std::filesystem::path& directory,
                                                     ShimRegistry& registry);

    /// Applies pack entries as data-driven overrides. This intentionally uses
    /// the legacy registry API so existing shim routing remains the single
    /// source of truth after a support update is installed.
    void applyTo(ShimRegistry& registry) const;

    const std::vector<ShimDescriptor>& descriptors() const noexcept { return descriptors_; }

private:
    std::vector<ShimDescriptor> descriptors_;
};

const char* supportPackErrorName(SupportPackError error) noexcept;

}  // namespace mosaic::compatibility
