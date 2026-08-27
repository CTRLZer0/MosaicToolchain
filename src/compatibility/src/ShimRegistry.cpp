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
            ShimImplementation::MosaicReimplementation, "Desktop API surface provided by Mosaic.");
    }
    add("graphics", "OpenGL", "@rpath/M8.framework/M8",
        ShimImplementation::MosaicReimplementation, "Legacy OpenGL surface routed to the graphics backend.");
    add("hardware", "IOKit", "@rpath/MI.framework/MI",
        ShimImplementation::MosaicReimplementation, "Hardware API surface exposed by the IOKit shim.");
    add("audio", "AudioUnit", "@rpath/MH.framework/MH",
        ShimImplementation::MosaicReimplementation, "AudioUnit calls routed to AudioToolbox where available.");
    add("media", "CoreMediaIO", "@rpath/MQ.framework/MQ",
        ShimImplementation::MosaicReimplementation, "Capture API surface with safe unavailable-device behavior.");
    add("input", "HIToolbox", "@rpath/MHIT.framework/MHIT",
        ShimImplementation::MosaicReimplementation, "Keyboard/input surface backed by host input events.");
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
    }
    return "Unknown";
}

}  // namespace mosaic::compatibility
