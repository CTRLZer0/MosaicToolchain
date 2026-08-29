/*
 * Mosaic — support pack contracts.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#include <mosaic/compatibility/SupportPack.h>

#include <cstddef>
#include <iostream>
#include <vector>

using namespace mosaic::compatibility;

namespace {

int fail(const char* message) {
    std::cerr << "support_pack_test: " << message << '\n';
    return 1;
}

}  // namespace

int main() {
    const std::vector<ShimDescriptor> descriptors = {
        {"apple-ios", "appkit", "AppKit", "@rpath/MosaicAppKitHot.framework/MosaicAppKitHot",
         ShimImplementation::MosaicReimplementation, ShimMaturity::FunctionalSubset,
         "Loaded from a support pack without rebuilding the host."},
        {"apple-ios", "graphics", "OpenGL", "@rpath/M8.framework/M8",
         ShimImplementation::MosaicReimplementation, ShimMaturity::Implemented,
         "Promotes the OpenGL provider maturity independently from the app release."},
    };

    const auto bytes = SupportPack::encode(descriptors);
    if (bytes.size() <= 64) return fail("encoder returned an empty or header-only pack");

    SupportPack decoded;
    SupportPackError error = SupportPackError::None;
    if (!SupportPack::decode(bytes, decoded, &error)) return fail(supportPackErrorName(error));
    if (decoded.descriptors().size() != descriptors.size()) return fail("descriptor count changed");
    if (decoded.descriptors()[0].runtimeInstallName != descriptors[0].runtimeInstallName) {
        return fail("string table round-trip failed");
    }

    auto registry = ShimRegistry::makeDefault();
    decoded.applyTo(registry);
    const auto replacement = registry.replacementForInstallName(
        "/System/Library/Frameworks/AppKit.framework/AppKit");
    if (!replacement || *replacement != descriptors[0].runtimeInstallName) {
        return fail("pack did not override the legacy registry");
    }

    auto corrupted = bytes;
    corrupted.back() ^= std::byte{1};
    SupportPack rejected;
    error = SupportPackError::None;
    if (SupportPack::decode(corrupted, rejected, &error) ||
        error != SupportPackError::IntegrityMismatch) {
        return fail("payload corruption was not rejected by integrity validation");
    }

    std::vector<std::byte> truncated(bytes.begin(), bytes.begin() + 32);
    error = SupportPackError::None;
    if (SupportPack::decode(truncated, rejected, &error) || error != SupportPackError::TooSmall) {
        return fail("truncated header was not rejected");
    }

    std::cout << "support pack contracts: ok\n";
    return 0;
}
