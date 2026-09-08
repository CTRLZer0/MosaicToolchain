/*
 * Mosaic — SDK compatibility shim registry.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: default SDK/category mappings used by dependency inspection and
 * guest install-name routing.
 * Changelog:
 * - 2026-08-30: route SwiftUI through a native augmentation facade for verified symbol bridging.
 * - 2026-08-30: fail closed WebGPU install-name routing until the verified facade is enabled.
 * - 2026-08-30: register the generated WebGPU facade identity for packaging-gated routing.
 * - 2026-08-30: route common Vulkan loader identities through the MoltenVK-backed shim.
 * - 2026-08-29: split the compiled baseline from the runtime overlay view for tooling reuse.
 * - 2026-08-29: layer validated .mosaicpack overrides from MOSAIC_SUPPORT_PACK_DIR.
 * - 2026-08-29: classify Network, SystemConfiguration and DNS-SD as native network providers.
 * - 2026-08-28: avoid provider install-name copies on successful routing lookups.
 * - 2026-08-28: index components for allocation-free O(1)-average hot-path lookup.
 * - 2026-08-28: centralize mobile install-name policy and expose shim maturity.
 * - 2026-08-27: initial category-aware registry.
 */
#include <mosaic/compatibility/ShimRegistry.h>
#include <mosaic/compatibility/SupportPack.h>

#include <cstdlib>

namespace mosaic::compatibility {

namespace {

std::string_view providerFromInstallName(std::string_view installName) {
    const auto framework = installName.find(".framework/");
    if (framework != std::string_view::npos) {
        const auto slash = installName.rfind('/', framework);
        const auto begin = slash == std::string_view::npos ? 0 : slash + 1;
        return installName.substr(begin, framework - begin);
    }

    const auto slash = installName.rfind('/');
    const auto begin = slash == std::string_view::npos ? 0 : slash + 1;
    auto component = installName.substr(begin);
    constexpr std::string_view kDylibSuffix = ".dylib";
    if (component.size() > kDylibSuffix.size() && component.ends_with(kDylibSuffix)) {
        component.remove_suffix(kDylibSuffix.size());
    }
    return component;
}

bool environmentFlagEnabled(const char* name) {
    const char* value = std::getenv(name);
    if (value == nullptr || value[0] == '\0') return false;
    const std::string_view flag(value);
    return flag == "1" || flag == "true" || flag == "yes" || flag == "on";
}

}  // namespace

std::string_view shimRuntimeProviderName(std::string_view installName) noexcept {
    return providerFromInstallName(installName);
}

ShimRegistry ShimRegistry::makeBuiltIn() {
    ShimRegistry registry;
    const auto add = [&registry](std::string category, std::string component,
                                 std::string runtimeInstallName,
                                 ShimImplementation implementation,
                                 ShimMaturity maturity,
                                 std::string notes) {
        registry.registerShim({"apple-ios", std::move(category), std::move(component),
                               std::move(runtimeInstallName), implementation, maturity,
                               std::move(notes)});
    };

    // Pure forwarding: no install-name rewrite is requested. The runtime name
    // remains descriptive for compatibility reports while platform-specific
    // canonicalization stays a generic loader concern.
    for (const auto component : {"QuartzCore", "AVFoundation", "UIKit",
                                 "CoreImage", "CoreMedia", "IOSurface", "ImageIO"}) {
        add("system", component, component, ShimImplementation::NativeForwarded,
            ShimMaturity::Implemented,
            "Forwarded to the matching Apple host framework.");
    }
    for (const auto component : {"Network", "SystemConfiguration", "libdns_sd"}) {
        add("network", component, component, ShimImplementation::NativeForwarded,
            ShimMaturity::Implemented,
            "Forwarded to Apple's native iOS networking service provider.");
    }
    add("extensions", "PlugInKit", "PlugInKit",
        ShimImplementation::NativeForwarded, ShimMaturity::Implemented,
        "Forwards the versioned macOS private-framework identity to iOS PlugInKit.");
    add("network", "NetworkStatistics", "NetworkStatistics",
        ShimImplementation::NativeForwarded, ShimMaturity::Implemented,
        "Forwards macOS NStat consumers to the native iOS NetworkStatistics provider.");
    add("diagnostics", "kperf", "kperf",
        ShimImplementation::NativeForwarded, ShimMaturity::Implemented,
        "Forwards macOS kernel-performance consumers to the native iOS kperf provider when present.");
    add("diagnostics", "ktrace", "ktrace",
        ShimImplementation::NativeForwarded, ShimMaturity::Implemented,
        "Forwards macOS ktrace file/timestamp consumers to the native iOS ktrace provider when present.");
    add("archive", "StreamingZip", "StreamingZip",
        ShimImplementation::NativeForwarded, ShimMaturity::Implemented,
        "Forwards macOS streaming-archive consumers to the native iOS StreamingZip provider.");
    add("diagnostics", "LoggingSupport", "LoggingSupport",
        ShimImplementation::NativeForwarded, ShimMaturity::Implemented,
        "Forwards macOS unified-logging consumers to the native iOS LoggingSupport provider.");
    add("diagnostics", "CrashReporterSupport", "CrashReporterSupport",
        ShimImplementation::NativeForwarded, ShimMaturity::Implemented,
        "Forwards crash-report path sanitization to the native iOS CrashReporterSupport provider.");
    add("foundation", "DataDetectorsCore", "DataDetectorsCore",
        ShimImplementation::NativeForwarded, ShimMaturity::Implemented,
        "Forwards URL/range data detection to the native iOS DataDetectorsCore provider.");
    add("feedback", "Feedback", "Feedback",
        ShimImplementation::NativeForwarded, ShimMaturity::Implemented,
        "Forwards Feedback form/draft UI to the native iOS Feedback provider when present.");

    // Native augmentation is the preferred shim shape: re-export the iOS
    // framework and add only the typed macOS symbols that are genuinely absent.
    add("media", "VideoToolbox", "@rpath/MVT.framework/MVT",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports native iOS codecs; desktop professional workflow registration is a no-op because macOS Media Extensions are unavailable.");
    add("foundation", "CoreFoundation", "@rpath/MS.framework/MS",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports CoreFoundation and adds typed macOS-only symbols.");
    add("network", "CFNetwork", "@rpath/CFN.framework/CFN",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports CFNetwork and adds missing desktop proxy/data symbols; URL loading remains native.");
    add("graphics", "CoreGraphics", "@rpath/MT.framework/MT",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports CoreGraphics and supplies the supported desktop display surface.");
    add("foundation", "Foundation", "@rpath/MY.framework/MY",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports Foundation and provides selected macOS-only classes and symbols.");
    add("ui", "SwiftUI", "@rpath/MSUI.framework/MSUI",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports native iOS SwiftUI and provides a stable image for verified macOS-only Swift symbol bridges.");
    add("swift-runtime", "libswiftCore", "@rpath/MSR.framework/MSR",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports Apple iOS libswiftCore and supplies only verified macOS-only stdlib entrypoints through a compact load-command-safe provider identity.");
    add("swift-runtime", "libswiftCoreGraphics", "@rpath/MSCG.framework/MSCG",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports Apple iOS libswiftCoreGraphics and adds verified macOS-only CoreGraphics Swift overlay APIs.");
    add("security", "Security", "@rpath/MU.framework/MU",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports Security and provides selected desktop authorization/keychain APIs.");
    add("graphics", "Metal", "@rpath/MW.framework/MW",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports Metal and fills guest-visible desktop symbol gaps.");
    add("graphics", "CoreVideo", "@rpath/MV.framework/MV",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports CoreVideo and provides the supported CVDisplayLink compatibility surface.");
    add("graphics", "CoreText", "@rpath/MX.framework/MX",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports CoreText and adds missing macOS exports.");
    add("authentication", "AuthenticationServices", "@rpath/NU.framework/NU",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports AuthenticationServices and adds missing macOS exports.");
    add("authentication", "AuthKit", "AuthKit",
        ShimImplementation::NativeForwarded, ShimMaturity::Implemented,
        "Forwards Apple-account management to the native iOS AuthKit provider.");
    add("lifecycle", "login", "@rpath/MLOGIN.framework/MLOGIN",
        ShimImplementation::MosaicReimplementation, ShimMaturity::FunctionalSubset,
        "Maps macOS loginwindow screen-saver policy to a successful no-op on iOS, where that desktop surface does not exist.");
    add("loader", "SoftLinking", "@rpath/MSL.framework/MSL",
        ShimImplementation::MosaicReimplementation, ShimMaturity::FunctionalSubset,
        "Implements descriptor-based soft dlopen against native iOS framework paths and reports malloc-owned loader errors.");
    add("device-services", "RemoteServiceDiscovery", "@rpath/MRS.framework/MRS",
        ShimImplementation::MosaicReimplementation, ShimMaturity::FunctionalSubset,
        "Provides a typed empty remote-device discovery backend when no host discovery controller is available.");
    add("authentication", "SafariServices", "@rpath/NV.framework/NV",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports SafariServices and adds missing macOS exports.");
    add("authentication", "LocalAuthenticationEmbeddedUI", "@rpath/NW.framework/NW",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports the iOS framework and adds guest-visible macOS exports.");
    add("location", "CoreLocation", "@rpath/NX.framework/NX",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports CoreLocation and supplies missing macOS data symbols.");
    add("graphics", "ColorSync", "@rpath/ColorSync.framework/ColorSync",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Provides a distinct re-export identity for macOS ColorSync imports.");
    add("hardware", "IOKit", "@rpath/MI.framework/MI",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports IOKit and provides the supported desktop IODisplay surface.");
    add("audio", "AudioUnit", "@rpath/MH.framework/MH",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Routes the guest AudioUnit identity to the native AudioToolbox implementation.");
    add("system", "libSystem.B", "@rpath/MSys.framework/MSys",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports libSystem and layers Mosaic process, DNS, socket-policy and dynamic-loading compatibility.");

    // Mosaic-owned implementations.
    add("graphics", "OpenCL", "@rpath/MCL.framework/MCL",
        ShimImplementation::MosaicReimplementation, ShimMaturity::FunctionalSubset,
        "Khronos OpenCL ICD loader; reports no platforms when no signed compute provider is installed, allowing CPU fallback.");
    for (const auto component : {"libcurl", "libcurl.4"}) {
        add("network", component, "@rpath/MCu.framework/MCu",
            ShimImplementation::MosaicReimplementation, ShimMaturity::FunctionalSubset,
            "Upstream libcurl built for iOS with native Secure Transport TLS; desktop protocols depend on the configured build features.");
    }
    add("appkit", "AppKit", "@rpath/MosaicAppKitCompat.framework/MosaicAppKitCompat",
        ShimImplementation::MosaicReimplementation, ShimMaturity::FunctionalSubset,
        "AppKit surface translated through Mosaic and native UIKit presentation.");
    add("appkit", "libswiftAppKit", "@rpath/MC.framework/MC",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Routes the macOS Swift AppKit overlay to Mosaic's typed AppKit bridge.");
    add("graphics", "OpenGL", "@rpath/M8.framework/M8",
        ShimImplementation::MosaicReimplementation, ShimMaturity::FunctionalSubset,
        "Legacy OpenGL surface routed through Mosaic's graphics compatibility backend.");
    for (const auto component : {"Vulkan", "libvulkan", "libvulkan.1"}) {
        add("graphics", component, "@rpath/MVK.framework/MVK",
            ShimImplementation::MosaicReimplementation, ShimMaturity::FunctionalSubset,
            "Vulkan loader ABI routed to an optional MoltenVK-to-Metal backend; unsupported entry points remain explicit.");
    }
    add("graphics", "WebGPU", "@rpath/MWG.framework/MWG",
        ShimImplementation::MosaicReimplementation, ShimMaturity::FunctionalSubset,
        "Standard WebGPU C ABI routed through the generated MWG facade to an optional Dawn-to-Metal provider; mobile packaging gates this route on a verified generated export set.");

    // Desktop frameworks that currently exist primarily to keep the loader and
    // application bootstrap moving. These must remain visibly classified as
    // fallbacks until their guest-observable behavior is implemented.
    const auto fallback = [&add](std::string component, std::string runtimeInstallName,
                                 std::string category = "desktop-services") {
        add(std::move(category), std::move(component), std::move(runtimeInstallName),
            ShimImplementation::CompatibilityFallback, ShimMaturity::Fallback,
            "Desktop API surface is present as a compatibility fallback; behavior is incomplete.");
    };
    fallback("Cocoa", "@rpath/M0.framework/M0", "appkit");
    fallback("ApplicationServices", "@rpath/M1.framework/M1");
    fallback("Carbon", "@rpath/M2.framework/M2");
    fallback("CoreWLAN", "@rpath/M3.framework/M3", "network");
    fallback("DiskArbitration", "@rpath/M4.framework/M4", "storage");
    fallback("DiskManagement", "@rpath/MDM.framework/MDM", "storage");
    fallback("FeatureFlags", "@rpath/MFF.framework/MFF", "system");
    fallback("UniversalAccess", "@rpath/MUA.framework/MUA", "accessibility");
    fallback("AppleSystemInfo", "@rpath/MASI.framework/MASI", "system");
    fallback("AssertionServices", "@rpath/MARS.framework/MARS", "lifecycle");
    fallback("AssetCacheServices", "@rpath/MACS.framework/MACS", "network");
    fallback("CoreAnalytics", "@rpath/MCAN.framework/MCAN", "telemetry");
    fallback("DiskImages", "@rpath/MDI.framework/MDI", "storage");
    fallback("MobileAsset", "@rpath/MMA.framework/MMA", "assets");
    fallback("SecurityFoundation", "@rpath/MSF.framework/MSF", "security");
    fallback("libdtrace", "@rpath/MDT.framework/MDT", "diagnostics");
    fallback("ArgumentParserInternal", "@rpath/MAP.framework/MAP", "cli");
    fallback("AuthKitUI", "@rpath/MAKU.framework/MAKU", "authentication");
    fallback("IconServices", "@rpath/MIS.framework/MIS", "icons");
    fallback("OSAnalytics", "@rpath/MOA.framework/MOA", "diagnostics");
    fallback("PackageKit", "@rpath/MPK.framework/MPK", "packages");
    fallback("QuickLookUI", "@rpath/MQL.framework/MQL", "quicklook");
    fallback("SignpostSupport", "@rpath/MSP.framework/MSP", "diagnostics");
    fallback("SignpostCollection", "@rpath/MSC.framework/MSC", "diagnostics");
    fallback("ViewBridge", "@rpath/MVB.framework/MVB", "appkit");
    fallback("ForceFeedback", "@rpath/M5.framework/M5", "input");
    fallback("IOBluetooth", "@rpath/M6.framework/M6", "hardware");
    fallback("OpenDirectory", "@rpath/M7.framework/M7", "directory-services");
    fallback("Quartz", "@rpath/M9.framework/M9", "graphics");
    fallback("ScreenCaptureKit", "@rpath/MA.framework/MA", "media");
    fallback("SecurityInterface", "@rpath/MB.framework/MB", "security");
    fallback("ServiceManagement", "@rpath/MD.framework/MD", "system");
    add("desktop-services", "CoreServices", "@rpath/MJ.framework/MJ",
        ShimImplementation::NativeAugmented, ShimMaturity::FunctionalSubset,
        "Re-exports native iOS CoreServices and augments desktop-only APIs through Mosaic.");
    fallback("libsandbox.1", "@rpath/MK.framework/MK", "system");
    fallback("libcups.2", "@rpath/ME.framework/ME", "printing");
    fallback("libpmenergy", "@rpath/MF.framework/MF", "power");
    fallback("libpmsample", "@rpath/MG.framework/MG", "power");

    add("media", "CoreMediaIO", "@rpath/MQ.framework/MQ",
        ShimImplementation::CompatibilityFallback, ShimMaturity::StubOnly,
        "CoreMediaIO is currently a no-device typed stub surface.");
    add("input", "HIToolbox", "@rpath/MHIT.framework/MHIT",
        ShimImplementation::CompatibilityFallback, ShimMaturity::FunctionalSubset,
        "Implements the TIS/CFBundle surface required by supported desktop input clients.");

    return registry;
}

ShimRegistry ShimRegistry::makeDefault() {
    ShimRegistry registry = makeBuiltIn();

    // The mobile launcher and host tools already consume makeDefault(). This
    // hook therefore layers support updates into the existing registry without
    // app-specific routing branches or a second shim subsystem. The launcher
    // owns installation/source policy and exposes only its validated directory.
    if (const char* directory = std::getenv("MOSAIC_SUPPORT_PACK_DIR");
        directory != nullptr && directory[0] != '\0') {
        SupportPack::applyDirectory(directory, registry);
    }
    return registry;
}

void ShimRegistry::rebuildProviderIndex() {
    providerIndex_.clear();
    providerIndex_.reserve(descriptors_.size());
    for (size_t index = 0; index < descriptors_.size(); ++index) {
        const auto provider = shimRuntimeProviderName(descriptors_[index].runtimeInstallName);
        if (!provider.empty()) providerIndex_.try_emplace(std::string(provider), index);
    }
}

void ShimRegistry::registerShim(ShimDescriptor descriptor) {
    if (const auto found = componentIndex_.find(descriptor.component);
        found != componentIndex_.end()) {
        descriptors_[found->second] = std::move(descriptor);
        // A support-pack overlay may change runtimeInstallName. Rebuild the
        // provider index so rewritten provider identities cannot go stale.
        rebuildProviderIndex();
        return;
    }

    const size_t index = descriptors_.size();
    descriptors_.push_back(std::move(descriptor));
    componentIndex_.emplace(descriptors_[index].component, index);
    const auto provider = shimRuntimeProviderName(descriptors_[index].runtimeInstallName);
    if (!provider.empty()) providerIndex_.try_emplace(std::string(provider), index);
}

const ShimDescriptor* ShimRegistry::resolve(std::string_view component) const {
    const auto found = componentIndex_.find(component);
    if (found == componentIndex_.end() || found->second >= descriptors_.size()) return nullptr;
    return &descriptors_[found->second];
}

const ShimDescriptor* ShimRegistry::resolveProvider(std::string_view provider) const {
    if (const auto* descriptor = resolve(provider); descriptor != nullptr) return descriptor;
    const auto found = providerIndex_.find(provider);
    if (found == providerIndex_.end() || found->second >= descriptors_.size()) return nullptr;
    return &descriptors_[found->second];
}

const ShimDescriptor* ShimRegistry::resolveInstallName(std::string_view installName) const {
    return resolveProvider(providerFromInstallName(installName));
}

ResolvedInstallName ShimRegistry::replacementForInstallName(std::string_view installName) const {
    const auto component = providerFromInstallName(installName);
    if (component == "WebGPU" && !environmentFlagEnabled("MOSAIC_WEBGPU_FACADE_READY")) {
        return {};
    }

    const auto* descriptor = resolve(component);
    if (descriptor == nullptr ||
        descriptor->implementation == ShimImplementation::NativeForwarded ||
        descriptor->runtimeInstallName.empty()) {
        return {};
    }
    return ResolvedInstallName(&descriptor->runtimeInstallName);
}

const char* shimImplementationName(ShimImplementation implementation) {
    switch (implementation) {
        case ShimImplementation::NativeForwarded: return "Native forwarded";
        case ShimImplementation::NativeAugmented: return "Native augmented";
        case ShimImplementation::MosaicReimplementation: return "Mosaic reimplementation";
        case ShimImplementation::CompatibilityFallback: return "Compatibility fallback";
    }
    return "Unknown";
}

const char* shimMaturityName(ShimMaturity maturity) {
    switch (maturity) {
        case ShimMaturity::Implemented: return "Implemented";
        case ShimMaturity::FunctionalSubset: return "Functional subset";
        case ShimMaturity::Fallback: return "Fallback";
        case ShimMaturity::StubOnly: return "Stub only";
    }
    return "Unknown";
}

}  // namespace mosaic::compatibility
