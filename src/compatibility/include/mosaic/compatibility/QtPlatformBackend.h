/*
 * Mosaic — Qt platform backend selection model.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: version-family detection and fail-closed selection for Mosaic Qt QPA.
 */
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace mosaic::compatibility {

struct QtVersion {
    uint16_t major = 0;
    uint16_t minor = 0;
    uint16_t patch = 0;

    constexpr bool valid() const noexcept { return major != 0; }
    constexpr auto operator<=>(const QtVersion&) const = default;
};

struct QtPlatformBackendPlan {
    QtVersion version;
    std::string family;
    std::string pluginKey;
    std::string relativePluginPath;
    bool supportedFamily = false;
    bool packagedFacadeAvailable = false;

    constexpr bool ready() const noexcept {
        return supportedFamily && packagedFacadeAvailable;
    }
};

/// Parses the first dotted Qt-style semantic version in a string. This accepts
/// values such as "6.8.3", "Qt 6.8.3" and "libQt6Core.6.8.3.dylib".
std::optional<QtVersion> parseQtVersion(std::string_view text);

/// Decodes Mach-O dylib_command::dylib.current_version (A.B.C = 16/8/8 bits).
QtVersion decodeMachODylibVersion(uint32_t packed) noexcept;

/// QPA private ABI is minor-version scoped. Returns "6.8", "6.9", ...
/// for supported Qt 6 families and an empty string for unsupported versions.
std::string qtQpaFamily(QtVersion version);

/// Returns the package-relative plugin path for a family. The package layout is
/// deliberately versioned so multiple Qt minor ABIs can coexist in one runner.
std::string qtQpaPluginRelativePath(std::string_view family);

/// Selects Mosaic QPA only when the exact minor family is supported and a
/// facade for that family is present in the packaged runner.
QtPlatformBackendPlan planQtPlatformBackend(
    QtVersion version,
    const std::vector<std::string>& packagedFamilies);

/// Recognizes the Cocoa platform plugin identity without application-specific
/// paths. Used by bundle preparation to decide whether a Qt platform override
/// is relevant at all.
bool isQtCocoaPlatformPluginPath(std::string_view path) noexcept;

}  // namespace mosaic::compatibility
