/*
 * Mosaic — portable compatibility support project codec.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: dependency-free .mosaicproj schema used by desktop, CLI and mobile.
 * Changelog:
 * - 2026-08-30: add explicit per-field bounds and text validation contracts.
 * - 2026-08-30: initial portable JSON codec and validation.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include <mosaic/compatibility/ShimRegistry.h>

namespace mosaic::compatibility {

inline constexpr uint32_t kSupportProjectFormatVersion = 1;
inline constexpr size_t kSupportProjectMaxBytes = 16 * 1024 * 1024;
inline constexpr size_t kSupportProjectMaxShims = 65536;
inline constexpr size_t kSupportProjectMaxNameBytes = 512;
inline constexpr size_t kSupportProjectMaxIdentifierBytes = 512;
inline constexpr size_t kSupportProjectMaxVersionBytes = 128;
inline constexpr size_t kSupportProjectMaxSdkBytes = 256;
inline constexpr size_t kSupportProjectMaxCategoryBytes = 256;
inline constexpr size_t kSupportProjectMaxComponentBytes = 512;
inline constexpr size_t kSupportProjectMaxInstallNameBytes = 4096;
inline constexpr size_t kSupportProjectMaxNotesBytes = 64 * 1024;

enum class SupportProjectError {
    None,
    Io,
    TooLarge,
    MalformedJson,
    UnsupportedVersion,
    InvalidField,
    DuplicateComponent,
};

struct SupportProjectDocument {
    uint32_t formatVersion = kSupportProjectFormatVersion;
    std::string name;
    std::string identifier;
    std::string version = "1.0.0";
    std::string minimumMosaicVersion = "0.1.0";
    std::vector<ShimDescriptor> shims;
};

class SupportProjectCodec {
public:
    static bool decode(std::string_view json, SupportProjectDocument& out,
                       SupportProjectError* error = nullptr);
    static std::string encode(const SupportProjectDocument& project);
    static bool validate(const SupportProjectDocument& project,
                         SupportProjectError* error = nullptr);
    static bool load(const std::filesystem::path& path, SupportProjectDocument& out,
                     SupportProjectError* error = nullptr);
    static bool save(const std::filesystem::path& path, const SupportProjectDocument& project,
                     SupportProjectError* error = nullptr);
};

const char* supportProjectErrorName(SupportProjectError error) noexcept;
const char* supportProjectImplementationName(ShimImplementation implementation) noexcept;
const char* supportProjectMaturityName(ShimMaturity maturity) noexcept;
bool parseSupportProjectImplementation(std::string_view value, ShimImplementation& out) noexcept;
bool parseSupportProjectMaturity(std::string_view value, ShimMaturity& out) noexcept;

}  // namespace mosaic::compatibility
