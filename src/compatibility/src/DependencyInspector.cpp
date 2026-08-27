// Mosaic — dependency classification for compatibility reports.
// SPDX-License-Identifier: AGPL-3.0-only
#include <mosaic/compatibility/DependencyInspector.h>

#include <array>
#include <filesystem>
#include <optional>

namespace mosaic::compatibility {

namespace {

constexpr std::array<std::string_view, 12> kNativeForwardedFrameworks{
    "Foundation", "CoreFoundation", "CoreGraphics", "QuartzCore", "Metal",
    "Security", "Network", "CFNetwork", "AVFoundation", "UIKit", "CoreText",
    "CoreVideo",
};
constexpr std::array<std::string_view, 6> kMosaicImplementedFrameworks{
    "AppKit", "Cocoa", "IOKit", "OpenGL", "CoreServices", "Carbon",
};

bool startsWith(std::string_view value, std::string_view prefix) {
    return value.size() >= prefix.size() && value.substr(0, prefix.size()) == prefix;
}

std::string frameworkComponent(std::string_view installName) {
    const auto framework = installName.find(".framework/");
    if (framework != std::string_view::npos) {
        const auto slash = installName.rfind('/', framework);
        const auto begin = slash == std::string_view::npos ? 0 : slash + 1;
        return std::string(installName.substr(begin, framework - begin));
    }
    const auto slash = installName.rfind('/');
    const auto begin = slash == std::string_view::npos ? 0 : slash + 1;
    auto component = std::string(installName.substr(begin));
    if (component.size() > 6 && component.ends_with(".dylib")) {
        component.resize(component.size() - 6);
    }
    return component;
}

template <typename Collection>
bool contains(std::string_view value, const Collection& values) {
    for (const auto candidate : values) {
        if (value == candidate) return true;
    }
    return false;
}

std::optional<std::filesystem::path> embeddedPath(const std::filesystem::path& bundle,
                                                  std::string_view installName) {
    std::string relative;
    if (startsWith(installName, "@rpath/")) {
        relative = std::string(installName.substr(7));
    } else if (startsWith(installName, "@loader_path/")) {
        relative = std::string(installName.substr(13));
    } else {
        return std::nullopt;
    }

    const std::array<std::filesystem::path, 5> roots{
        bundle / "Contents" / "Frameworks", bundle / "Frameworks",
        bundle / "Contents" / "MacOS", bundle / "Contents" / "Resources", bundle,
    };
    for (const auto& root : roots) {
        const auto candidate = root / relative;
        std::error_code error;
        if (std::filesystem::is_regular_file(candidate, error)) return candidate;
    }
    return std::nullopt;
}

}  // namespace

core::Status DependencyInspector::inspect(const std::string& bundlePath,
                                          const std::vector<std::string>& installNames,
                                          std::vector<DependencyRecord>& out) const {
    std::error_code error;
    const auto bundle = std::filesystem::weakly_canonical(bundlePath, error);
    if (error || !std::filesystem::is_directory(bundle, error)) {
        return core::Status::error(core::StatusCode::NotFound,
                                   "application bundle directory not found: " + bundlePath);
    }

    std::vector<DependencyRecord> records;
    records.reserve(installNames.size());
    for (const auto& installName : installNames) {
        DependencyRecord record;
        record.installName = installName;
        const auto component = frameworkComponent(installName);

        if (const auto path = embeddedPath(bundle, installName); path.has_value()) {
            record.resolvedPath = path->string();
            record.disposition = DependencyDisposition::Embedded;
            record.reason = "Dependency is supplied by the application bundle and may require preparation.";
        } else if (startsWith(installName, "@rpath/") || startsWith(installName, "@loader_path/")) {
            record.disposition = DependencyDisposition::Missing;
            record.reason = "The install name is relative to the bundle but no matching file was found.";
        } else if (contains(component, kMosaicImplementedFrameworks)) {
            record.disposition = DependencyDisposition::MosaicImplemented;
            record.reason = "Mosaic provides a compatibility implementation for this framework.";
        } else if (contains(component, kNativeForwardedFrameworks)) {
            record.disposition = DependencyDisposition::NativeForwarded;
            record.reason = "The framework is forwarded to an equivalent native host service.";
        } else if (startsWith(installName, "/System/Library/") ||
                   startsWith(installName, "/usr/lib/")) {
            record.disposition = DependencyDisposition::HostProvided;
            record.reason = "The dependency uses a system install name and is expected from the host.";
        } else {
            record.disposition = DependencyDisposition::Unsupported;
            record.reason = "No generic Mosaic provider or safe bundle resolution is known for this install name.";
        }
        records.push_back(std::move(record));
    }
    out = std::move(records);
    return core::Status::ok();
}

const char* dependencyDispositionName(DependencyDisposition disposition) {
    switch (disposition) {
        case DependencyDisposition::HostProvided: return "Host provided";
        case DependencyDisposition::NativeForwarded: return "Native forwarded";
        case DependencyDisposition::MosaicImplemented: return "Mosaic implemented";
        case DependencyDisposition::Embedded: return "Embedded";
        case DependencyDisposition::Missing: return "Missing";
        case DependencyDisposition::Unsupported: return "Unsupported";
        case DependencyDisposition::PreparationRequired: return "Preparation required";
    }
    return "Unknown";
}

}  // namespace mosaic::compatibility
