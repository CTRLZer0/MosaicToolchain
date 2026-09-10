/*
 * Mosaic — Dependency Engine runtime route contracts.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#include <mosaic/runtime/FrameworkRouteResolver.h>

#include <cassert>
#include <string_view>

using mosaic::compatibility::ShimRegistry;
using mosaic::routing::FrameworkRouter;
using mosaic::runtime::resolveFrameworkRoute;

namespace {

void requireRoute(const FrameworkRouter& overrides,
                  const ShimRegistry& registry,
                  std::string_view installName,
                  std::string_view target,
                  bool forwardsToHost) {
    const auto route = resolveFrameworkRoute(overrides, registry, installName);
    assert(route);
    assert(route->targetInstallName == target);
    assert(route->forwardsToHost == forwardsToHost);
}

}  // namespace

int main() {
    const auto registry = ShimRegistry::makeBuiltIn();
    FrameworkRouter overrides;

    requireRoute(overrides, registry,
                 "/System/Library/Frameworks/AppKit.framework/AppKit",
                 "@rpath/MosaicAppKitCompat.framework/MosaicAppKitCompat", false);
    requireRoute(overrides, registry,
                 "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
                 "@rpath/MosaicAppKitCompat.framework/MosaicAppKitCompat", false);
    requireRoute(overrides, registry,
                 "/System/Library/Frameworks/Foundation.framework/Foundation",
                 "@rpath/MY.framework/MY", false);
    requireRoute(overrides, registry,
                 "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",
                 "@rpath/MS.framework/MS", false);
    requireRoute(overrides, registry,
                 "/usr/lib/libSystem.B.dylib",
                 "@rpath/MSys.framework/MSys", false);

    requireRoute(overrides, registry,
                 "/System/Library/Frameworks/ImageIO.framework/ImageIO",
                 "/System/Library/Frameworks/ImageIO.framework/ImageIO", true);

    overrides.addRoute("/System/Library/Frameworks/AppKit.framework/AppKit",
                       {"@test/AppKit", false});
    requireRoute(overrides, registry,
                 "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit",
                 "@test/AppKit", false);

    assert(!resolveFrameworkRoute(overrides, registry,
                                  "@rpath/Unknown.framework/Unknown"));
    return 0;
}
