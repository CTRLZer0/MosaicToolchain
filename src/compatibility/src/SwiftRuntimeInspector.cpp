/*
 * Mosaic — Swift runtime compatibility inspection.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: dependency/section classification for Swift and SwiftUI guests.
 * Changelog:
 * - 2026-08-30: initial dependency and __swift5_* inspection.
 */
#include <mosaic/compatibility/SwiftRuntimeInspector.h>

#include <algorithm>
#include <string_view>

namespace mosaic::compatibility {
namespace {

void appendUnique(std::vector<std::string>& values, const std::string& value) {
    if (std::find(values.begin(), values.end(), value) == values.end()) {
        values.push_back(value);
    }
}

std::string_view basename(std::string_view path) {
    const auto slash = path.find_last_of('/');
    return slash == std::string_view::npos ? path : path.substr(slash + 1);
}

bool isSwiftRuntimeLibrary(std::string_view installName) {
    const auto name = basename(installName);
    return name.starts_with("libswift") && name.ends_with(".dylib");
}

bool isFramework(std::string_view installName, std::string_view framework) {
    const std::string marker = "/" + std::string(framework) + ".framework/" +
                               std::string(framework);
    return installName.find(marker) != std::string_view::npos ||
           basename(installName) == framework;
}

bool isPrivateFramework(std::string_view installName) {
    return installName.find("/System/Library/PrivateFrameworks/") !=
           std::string_view::npos;
}

}  // namespace

void SwiftRuntimeProfile::merge(const SwiftRuntimeProfile& other) {
    usesSwift = usesSwift || other.usesSwift;
    usesSwiftUI = usesSwiftUI || other.usesSwiftUI;
    usesConcurrency = usesConcurrency || other.usesConcurrency;
    usesObservation = usesObservation || other.usesObservation;
    usesAppKitInterop = usesAppKitInterop || other.usesAppKitInterop;
    requiresStrictVersionGate = requiresStrictVersionGate || other.requiresStrictVersionGate;
    for (const auto& value : other.runtimeLibraries) appendUnique(runtimeLibraries, value);
    for (const auto& value : other.metadataSections) appendUnique(metadataSections, value);
    for (const auto& value : other.privateFrameworkDependencies) {
        appendUnique(privateFrameworkDependencies, value);
    }
}

SwiftRuntimeProfile SwiftRuntimeInspector::inspect(const loader::ImageInfo& image) const {
    SwiftRuntimeProfile profile;

    for (const auto& dependency : image.dependencies) {
        const std::string_view installName(dependency);
        if (isSwiftRuntimeLibrary(installName)) {
            profile.usesSwift = true;
            appendUnique(profile.runtimeLibraries, dependency);
            const auto name = basename(installName);
            if (name == "libswift_Concurrency.dylib" ||
                name == "libswiftConcurrency.dylib") {
                profile.usesConcurrency = true;
            }
            if (name.find("Observation") != std::string_view::npos) {
                profile.usesObservation = true;
            }
        }
        if (isFramework(installName, "SwiftUI") ||
            isFramework(installName, "SwiftUICore")) {
            profile.usesSwift = true;
            profile.usesSwiftUI = true;
        }
        if (isFramework(installName, "Observation")) {
            profile.usesSwift = true;
            profile.usesObservation = true;
        }
        if (isFramework(installName, "AppKit")) {
            profile.usesAppKitInterop = true;
        }
        if (isPrivateFramework(installName) &&
            (installName.find("SwiftUI") != std::string_view::npos ||
             installName.find("AttributeGraph") != std::string_view::npos)) {
            appendUnique(profile.privateFrameworkDependencies, dependency);
        }
    }

    for (const auto& segment : image.segments) {
        for (const auto& section : segment.sections) {
            if (std::string_view(section.name).starts_with("__swift5_")) {
                profile.usesSwift = true;
                appendUnique(profile.metadataSections, section.name);
            }
        }
    }

    // SwiftUI and private Swift implementation frameworks are version-sensitive
    // even when source-level APIs appear identical across macOS and iOS.
    profile.requiresStrictVersionGate =
        profile.usesSwiftUI || !profile.privateFrameworkDependencies.empty();
    return profile;
}

}  // namespace mosaic::compatibility
