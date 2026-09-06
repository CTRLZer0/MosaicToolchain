/*
 * Mosaic — graphics dependency routing contracts.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#include <mosaic/compatibility/ShimRegistry.h>

#include <iostream>
#include <string_view>

using namespace mosaic::compatibility;

namespace {
int fail(const char* message) {
    std::cerr << "graphics_routing_test: " << message << '\n';
    return 1;
}

bool routesTo(const ShimRegistry& registry,
              std::string_view installName,
              std::string_view expected) {
    const auto replacement = registry.replacementForInstallName(installName);
    return replacement.has_value() && *replacement == expected;
}
}  // namespace

int main() {
    const ShimRegistry registry = ShimRegistry::makeBuiltIn();

    if (!routesTo(registry,
                  "/System/Library/Frameworks/OpenGL.framework/Versions/A/OpenGL",
                  "@rpath/M8.framework/M8")) {
        return fail("OpenGL framework identity no longer routes to the OpenGL shim");
    }

    if (!routesTo(registry,
                  "/usr/lib/swift/libswiftCoreGraphics.dylib",
                  "@rpath/MSCG.framework/MSCG")) {
        return fail("macOS libswiftCoreGraphics no longer routes to its native-augmented facade");
    }

    for (const std::string_view installName : {
             std::string_view("/Library/Frameworks/Vulkan.framework/Versions/A/Vulkan"),
             std::string_view("@rpath/libvulkan.dylib"),
             std::string_view("/usr/local/lib/libvulkan.1.dylib")}) {
        if (!routesTo(registry, installName, "@rpath/MVK.framework/MVK")) {
            return fail("a common Vulkan loader identity did not route to MVK.framework");
        }
    }

    const auto* vulkan = registry.resolve("Vulkan");
    const auto* versioned = registry.resolve("libvulkan.1");
    if (vulkan == nullptr || versioned == nullptr ||
        vulkan->category != "graphics" ||
        vulkan->implementation != ShimImplementation::MosaicReimplementation ||
        vulkan->maturity != ShimMaturity::FunctionalSubset ||
        versioned->runtimeInstallName != vulkan->runtimeInstallName) {
        return fail("Vulkan shim descriptors are inconsistent");
    }

    std::cout << "graphics routing contracts: ok\n";
    return 0;
}
