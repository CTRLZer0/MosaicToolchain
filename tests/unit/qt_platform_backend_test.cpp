/*
 * Mosaic — Qt platform backend selection contracts.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#include <mosaic/compatibility/QtPlatformBackend.h>

#include <iostream>
#include <string>
#include <vector>

using namespace mosaic::compatibility;

namespace {
int fail(const char* message) {
    std::cerr << "qt_platform_backend_test: " << message << '\n';
    return 1;
}
}  // namespace

int main() {
    const auto plain = parseQtVersion("6.8.3");
    const auto decorated = parseQtVersion("libQt6Core.6.10.2.dylib");
    if (!plain || *plain != QtVersion{6, 8, 3}) return fail("plain Qt version parsing failed");
    if (!decorated || *decorated != QtVersion{6, 10, 2}) return fail("decorated Qt version parsing failed");
    if (parseQtVersion("Qt six eight").has_value()) return fail("invalid version was accepted");

    // Mach-O dylib current_version uses A.B.C packed as 16/8/8 bits.
    if (decodeMachODylibVersion(0x00060803u) != QtVersion{6, 8, 3})
        return fail("Mach-O current_version decoding failed");

    for (uint16_t minor = 5; minor <= 11; ++minor) {
        const std::string expected = "6." + std::to_string(minor);
        if (qtQpaFamily({6, minor, 0}) != expected)
            return fail("Qt 6.5-6.11 family coverage is incomplete");
    }
    if (!qtQpaFamily({6, 4, 3}).empty()) return fail("pre-6.5 Qt was incorrectly accepted");
    if (!qtQpaFamily({6, 12, 0}).empty()) return fail("unknown Qt minor was approximated");
    if (!qtQpaFamily({5, 15, 17}).empty()) return fail("Qt 5 was incorrectly accepted");

    const std::vector<std::string> packaged{"6.5", "6.8", "6.10"};
    const auto ready65 = planQtPlatformBackend({6, 5, 3}, packaged);
    if (!ready65.ready() || ready65.pluginKey != "mosaic" ||
        ready65.relativePluginPath != "MosaicQtQPA/6.5/platforms/libqmosaic.dylib") {
        return fail("packaged Qt 6.5 facade did not become ready");
    }

    const auto ready68 = planQtPlatformBackend({6, 8, 3}, packaged);
    if (!ready68.ready() || ready68.pluginKey != "mosaic" ||
        ready68.relativePluginPath != "MosaicQtQPA/6.8/platforms/libqmosaic.dylib") {
        return fail("packaged Qt 6.8 facade did not become ready");
    }

    const auto missing66 = planQtPlatformBackend({6, 6, 2}, packaged);
    if (!missing66.supportedFamily || missing66.packagedFacadeAvailable || missing66.ready())
        return fail("missing Qt 6.6 facade did not fail closed");

    const auto missing67 = planQtPlatformBackend({6, 7, 3}, packaged);
    if (!missing67.supportedFamily || missing67.packagedFacadeAvailable || missing67.ready())
        return fail("missing Qt 6.7 facade did not fail closed");

    const auto missing69 = planQtPlatformBackend({6, 9, 2}, packaged);
    if (!missing69.supportedFamily || missing69.packagedFacadeAvailable || missing69.ready())
        return fail("missing Qt 6.9 facade did not fail closed");

    const auto unsupported = planQtPlatformBackend({7, 0, 0}, packaged);
    if (unsupported.supportedFamily || unsupported.ready() || !unsupported.relativePluginPath.empty())
        return fail("unsupported Qt family produced a route");

    if (!isQtCocoaPlatformPluginPath("Contents/PlugIns/platforms/libqcocoa.dylib") ||
        !isQtCocoaPlatformPluginPath("qcocoa.dylib") ||
        isQtCocoaPlatformPluginPath("libqxcb.so")) {
        return fail("qcocoa identity recognition is incorrect");
    }

    std::cout << "Qt QPA selection contracts: ok\n";
    return 0;
}
