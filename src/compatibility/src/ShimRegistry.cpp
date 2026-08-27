/*
 * Mosaic — SDK compatibility shim registry.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: default SDK/category mappings used by dependency inspection.
 * Changelog:
 * - 2026-08-27: initial category-aware registry.
 */
#include <mosaic/compatibility/ShimRegistry.h>

#include <algorithm>

namespace mosaic::compatibility {

ShimRegistry ShimRegistry::makeDefault() {
    ShimRegistry registry;
    const auto add = [&registry](std::string category, std::string component,
                                 std::string runtimeInstallName,
                                 ShimImplementation implementation,
                                 std::string notes) {
        registry.registerShim({"apple-ios", std::move(category), std::move(component),
                               std::move(runtimeInstallName), implementation, std::move(notes)});
    };

    for (const auto component : {"Foundation", "CoreFoundation", "CoreGraphics", "QuartzCore",
                                 "Metal", "Security", "Network", "CFNetwork", "AVFoundation",
                                 "UIKit", "CoreText", "CoreVideo"}) {
        add("system", component, component, ShimImplementation::NativeForwarded,
            "Forwarded to the matching Apple host framework.");
    }
    add("appkit", "AppKit", "@rpath/MosaicAppKitCompat.framework/MosaicAppKitCompat",
        ShimImplementation::MosaicReimplementation, "AppKit surface backed by Mosaic.");
    for (const auto component : {"Cocoa", "CoreServices", "Carbon"}) {
        add("desktop-services", component, "@rpath/MC.framework/MC",
            ShimImplementation::CompatibilityFallback,
            "Desktop API surface is currently a compatibility fallback.");
    }
    add("graphics", "OpenGL", "@rpath/M8.framework/M8",
        ShimImplementation::MosaicReimplementation, "Legacy OpenGL surface routed to the graphics backend.");
    add("hardware", "IOKit", "@rpath/MI.framework/MI",
        ShimImplementation::CompatibilityFallback,
        "Hardware API surface is currently a compatibility fallback.");
    add("audio", "AudioUnit", "@rpath/MH.framework/MH",
        ShimImplementation::MosaicReimplementation, "AudioUnit calls routed to AudioToolbox where available.");
    add("media", "CoreMediaIO", "@rpath/MQ.framework/MQ",
        ShimImplementation::CompatibilityFallback,
        "Capture API surface is currently a compatibility fallback with no devices.");
    add("input", "HIToolbox", "@rpath/MHIT.framework/MHIT",
        ShimImplementation::CompatibilityFallback,
        "HIToolbox API surface is currently a compatibility fallback.");
    return registry;
}

void ShimRegistry::registerShim(ShimDescriptor descriptor) {
    const auto existing = std::find_if(descriptors_.begin(), descriptors_.end(),
                                       [&](const auto& item) {
        return item.component == descriptor.component;
    });
    if (existing == descriptors_.end()) {
        descriptors_.push_back(std::move(descriptor));
    } else {
        *existing = std::move(descriptor);
    }
}

const ShimDescriptor* ShimRegistry::resolve(std::string_view component) const {
    const auto found = std::find_if(descriptors_.begin(), descriptors_.end(),
                                    [&](const auto& item) {
        return item.component == component;
    });
    return found == descriptors_.end() ? nullptr : &*found;
}

const char* shimImplementationName(ShimImplementation implementation) {
    switch (implementation) {
        case ShimImplementation::NativeForwarded: return "Native forwarded";
        case ShimImplementation::MosaicReimplementation: return "Mosaic reimplementation";
        case ShimImplementation::CompatibilityFallback: return "Compatibility fallback";
    }
    return "Unknown";
}

}  // namespace mosaic::compatibility
