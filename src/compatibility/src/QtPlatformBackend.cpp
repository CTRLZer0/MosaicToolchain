/*
 * Mosaic — Qt platform backend selection model.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#include <mosaic/compatibility/QtPlatformBackend.h>

#include <algorithm>
#include <charconv>
#include <cctype>

namespace mosaic::compatibility {
namespace {

bool parseComponent(std::string_view text, size_t& cursor, uint16_t& value) {
    const size_t begin = cursor;
    while (cursor < text.size() && std::isdigit(static_cast<unsigned char>(text[cursor]))) {
        ++cursor;
    }
    if (cursor == begin) return false;
    unsigned int parsed = 0;
    const auto result = std::from_chars(text.data() + begin, text.data() + cursor, parsed);
    if (result.ec != std::errc{} || parsed > 0xffffu) return false;
    value = static_cast<uint16_t>(parsed);
    return true;
}

bool familyPackaged(std::string_view family, const std::vector<std::string>& packaged) {
    return std::any_of(packaged.begin(), packaged.end(), [family](const std::string& candidate) {
        return candidate == family;
    });
}

}  // namespace

std::optional<QtVersion> parseQtVersion(std::string_view text) {
    for (size_t index = 0; index < text.size(); ++index) {
        if (!std::isdigit(static_cast<unsigned char>(text[index]))) continue;
        size_t cursor = index;
        QtVersion version;
        if (!parseComponent(text, cursor, version.major) || cursor >= text.size() || text[cursor] != '.') {
            continue;
        }
        ++cursor;
        if (!parseComponent(text, cursor, version.minor)) continue;
        if (cursor < text.size() && text[cursor] == '.') {
            ++cursor;
            if (!parseComponent(text, cursor, version.patch)) continue;
        }
        if (version.valid()) return version;
    }
    return std::nullopt;
}

QtVersion decodeMachODylibVersion(uint32_t packed) noexcept {
    return QtVersion{
        static_cast<uint16_t>((packed >> 16u) & 0xffffu),
        static_cast<uint16_t>((packed >> 8u) & 0xffu),
        static_cast<uint16_t>(packed & 0xffu),
    };
}

std::string qtQpaFamily(QtVersion version) {
    if (version.major != 6) return {};
    // Qt 6.5 LTS onward uses the QPA contracts exercised by the shared Mosaic
    // implementation. Keep every minor explicit: QPA is private ABI and a new
    // Qt release must never silently inherit the nearest facade.
    switch (version.minor) {
        case 5:
        case 6:
        case 7:
        case 8:
        case 9:
        case 10:
        case 11:
            return "6." + std::to_string(version.minor);
        default:
            return {};
    }
}

std::string qtQpaPluginRelativePath(std::string_view family) {
    if (family.empty()) return {};
    return "MosaicQtQPA/" + std::string(family) + "/platforms/libqmosaic.dylib";
}

QtPlatformBackendPlan planQtPlatformBackend(
    QtVersion version,
    const std::vector<std::string>& packagedFamilies) {
    QtPlatformBackendPlan plan;
    plan.version = version;
    plan.family = qtQpaFamily(version);
    plan.pluginKey = "mosaic";
    plan.supportedFamily = !plan.family.empty();
    if (!plan.supportedFamily) return plan;
    plan.relativePluginPath = qtQpaPluginRelativePath(plan.family);
    plan.packagedFacadeAvailable = familyPackaged(plan.family, packagedFamilies);
    return plan;
}

bool isQtCocoaPlatformPluginPath(std::string_view path) noexcept {
    if (path.empty()) return false;
    const auto slash = path.find_last_of('/');
    const auto name = slash == std::string_view::npos ? path : path.substr(slash + 1);
    return name == "libqcocoa.dylib" || name == "qcocoa.dylib" ||
           name == "libqcocoa.so" || name == "qcocoa";
}

}  // namespace mosaic::compatibility
