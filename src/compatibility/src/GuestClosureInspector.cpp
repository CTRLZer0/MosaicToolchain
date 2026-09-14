/*
 * Mosaic — cross-platform guest Mach-O closure inspection.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#include <mosaic/compatibility/GuestClosureInspector.h>

#include <mosaic/loader/MachODependencyGraph.h>
#include <mosaic/loader/MachO32Exports.h>
#include <mosaic/loader/MachO32Imports.h>
#include <mosaic/loader/MachO32Inspector.h>
#include <mosaic/loader/MachOFixupDiscovery.h>
#include <mosaic/loader/MappedImage.h>
#include <mosaic/platform/Path.h>
#include <mosaic/process/ApplicationBundle.h>

#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <set>
#include <tuple>
#include <utility>

namespace mosaic::compatibility {
namespace {

bool isMachOFile(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    std::array<unsigned char, 4> magic{};
    if (!stream.read(reinterpret_cast<char*>(magic.data()), magic.size())) return false;
    static constexpr std::array<std::array<unsigned char, 4>, 8> magics{{
        {{0xfe, 0xed, 0xfa, 0xce}}, {{0xce, 0xfa, 0xed, 0xfe}},
        {{0xfe, 0xed, 0xfa, 0xcf}}, {{0xcf, 0xfa, 0xed, 0xfe}},
        {{0xca, 0xfe, 0xba, 0xbe}}, {{0xbe, 0xba, 0xfe, 0xca}},
        {{0xca, 0xfe, 0xba, 0xbf}}, {{0xbf, 0xba, 0xfe, 0xca}},
    }};
    return std::find(magics.begin(), magics.end(), magic) != magics.end();
}
std::string providerForOrdinal(const loader::ImageInfo& image, int32_t ordinal) {
    if (ordinal > 0) {
        const auto index = static_cast<std::size_t>(ordinal - 1);
        if (index < image.dependencies.size()) return image.dependencies[index];
        return "@invalid-ordinal";
    }
    switch (ordinal) {
        case 0: return "@self";
        case -1: return "@main-executable";
        case -2: return "@flat-lookup";
        case -3: return "@weak-lookup";
        default: return "@special-ordinal:" + std::to_string(ordinal);
    }
}

void appendDetailedImports(const loader::ImageInfo& image,
                           const loader::ChainedFixupsInfo& fixups,
                           GuestClosureImage& output) {
    std::set<std::tuple<std::string, int32_t, int64_t, bool>> seen;
    for (const auto& imported : fixups.imports) {
        const auto key = std::make_tuple(imported.name, imported.libraryOrdinal,
                                         imported.addend, imported.weakImport);
        if (!seen.insert(key).second) continue;
        output.imports.push_back({imported.name,
                                  providerForOrdinal(image, imported.libraryOrdinal),
                                  imported.libraryOrdinal, imported.addend,
                                  imported.weakImport});
    }
}

void appendFallbackImports(const loader::ImageInfo& image, GuestClosureImage& output) {
    std::set<std::string> seen;
    for (const auto& name : image.importedSymbols) {
        if (!seen.insert(name).second) continue;
        output.imports.push_back({name, "@unknown", 0, 0, false});
    }
}

core::Status inspectOne(const std::filesystem::path& path,
                        GuestClosureReport& report,
                        loader::ImageInfo* inspectedInfo = nullptr) {
    loader::MachOLoader loader;
    loader::ImageInfo info;
    auto status = loader.inspectImage(path.string(), info);
    if (!status) {
        // The primary loader intentionally targets modern 64-bit Mach-O. The
        // Dependency Engine is architecture-neutral, so retry historical iOS
        // images through the bounded ARM32 inspector instead of discarding the
        // image from the closure.
        status = loader::MachO32Inspector().inspectImage(path.string(), info);
        if (!status) {
            report.failures.push_back({path.string(), status.message});
            return core::Status::ok();
        }
    }

    if (loader::is32BitArchitecture(info.architecture)) {
        status = loader::MachO32Exports::decode(path.string(), info);
        if (!status) {
            report.failures.push_back({path.string(), status.message});
        }
    }

    if (inspectedInfo != nullptr) *inspectedInfo = info;

    GuestClosureImage image;
    image.path = path.string();
    image.installName = info.installName;
    image.architecture = info.architecture;
    image.type = info.type;
    image.dependencies = info.dependencies;
    image.runPaths = info.runPaths;
    image.exports = info.exports;

    if (loader::is32BitArchitecture(info.architecture)) {
        std::vector<loader::ImportedSymbol> imports;
        status = loader::MachO32Imports::decode(path.string(), info, imports);
        if (!status) {
            report.failures.push_back({path.string(), status.message});
            appendFallbackImports(info, image);
        } else {
            loader::ChainedFixupsInfo fixups;
            fixups.imports = std::move(imports);
            appendDetailedImports(info, fixups, image);
            image.fixupDiscoveryComplete = true;
        }
    } else if (info.chainedFixups.has_value() || info.dyldInfo.has_value()) {
        loader::MappedImage mapped;
        status = loader.materializeImage(path.string(), 0, mapped);
        if (!status) {
            report.failures.push_back({path.string(), status.message});
            appendFallbackImports(info, image);
        } else {
            loader::ChainedFixupsInfo fixups;
            status = loader::MachOFixupDiscovery().discover(mapped, fixups);
            if (!status) {
                report.failures.push_back({path.string(), status.message});
                appendFallbackImports(info, image);
            } else {
                appendDetailedImports(info, fixups, image);
                image.fixupDiscoveryComplete = true;
            }
        }
    } else {
        appendFallbackImports(info, image);
        image.fixupDiscoveryComplete = info.importedSymbols.empty();
    }

    report.images.push_back(std::move(image));
    return core::Status::ok();
}


bool isSafeSeedRelativePath(const std::filesystem::path& relative) {
    if (relative.empty() || relative.is_absolute()) return false;
    for (const auto& component : relative) {
        if (component == "..") return false;
    }
    return true;
}

std::filesystem::path canonicalPath(const std::filesystem::path& path) {
    std::error_code error;
    auto canonical = std::filesystem::weakly_canonical(path, error);
    if (error) return {};
    return platform::hostFilesystemPath(canonical);
}

bool pathIsWithin(const std::filesystem::path& root,
                  const std::filesystem::path& candidate) {
#if defined(_WIN32)
    const auto rootNative = root.lexically_normal().native();
    const auto candidateNative = candidate.lexically_normal().native();
    if (candidateNative.size() <= rootNative.size() ||
        !candidateNative.starts_with(rootNative)) return false;
    if (!rootNative.empty() &&
        (rootNative.back() == L'\\' || rootNative.back() == L'/')) return true;
    const auto boundary = candidateNative[rootNative.size()];
    return boundary == L'\\' || boundary == L'/';
#else
    const auto [rootEnd, candidateEnd] =
        std::mismatch(root.begin(), root.end(), candidate.begin(), candidate.end());
    (void)candidateEnd;
    return rootEnd == root.end() && candidate != root;
#endif
}

}  // namespace

core::Status GuestClosureInspector::inspect(const std::string& guestPath,
                                            GuestClosureReport& out) const {
    GuestClosureReport report;
    const std::filesystem::path displayRoot =
        std::filesystem::absolute(guestPath).lexically_normal();
    const std::filesystem::path root = platform::hostFilesystemPath(displayRoot);
    report.rootPath = displayRoot.string();

    std::error_code error;
    const auto status = std::filesystem::symlink_status(root, error);
    if (error || (!std::filesystem::is_regular_file(status) &&
                  !std::filesystem::is_directory(status))) {
        return core::Status::error(core::StatusCode::NotFound,
                                   "guest closure root does not exist");
    }
    std::vector<std::filesystem::path> candidates;
    if (std::filesystem::is_regular_file(status)) {
        report.visitedFiles = 1;
        if (!isMachOFile(root)) {
            return core::Status::error(core::StatusCode::InvalidFormat,
                                       "guest closure root is not a Mach-O image");
        }
        candidates.push_back(root);
    } else {
        const auto options = std::filesystem::directory_options::skip_permission_denied;
        std::filesystem::recursive_directory_iterator iterator(root, options, error);
        const std::filesystem::recursive_directory_iterator end;
        for (; iterator != end; iterator.increment(error)) {
            if (error) {
                report.failures.push_back({iterator->path().string(), error.message()});
                error.clear();
                continue;
            }
            std::error_code entryError;
            const auto entryStatus = iterator->symlink_status(entryError);
            if (entryError || !std::filesystem::is_regular_file(entryStatus)) continue;
            if (++report.visitedFiles > options_.maximumVisitedFiles) {
                return core::Status::error(core::StatusCode::ResourceExhausted,
                                           "guest closure exceeds file safety limit");
            }
            if (!isMachOFile(iterator->path())) continue;
            if (candidates.size() >= options_.maximumImages) {
                return core::Status::error(core::StatusCode::ResourceExhausted,
                                           "guest closure exceeds Mach-O image safety limit");
            }
            candidates.push_back(iterator->path());
        }
    }

    std::sort(candidates.begin(), candidates.end());
    for (const auto& candidate : candidates) {
        auto inspectStatus = inspectOne(candidate, report);
        if (!inspectStatus) return inspectStatus;
    }

    if (report.images.empty()) {
        return core::Status::error(core::StatusCode::InvalidFormat,
                                   "guest closure contains no supported Mach-O images");
    }

    out = std::move(report);
    return core::Status::ok();
}


core::Status GuestClosureInspector::inspectSeeded(
    const std::string& guestPath,
    std::span<const std::string> seedRelativePaths,
    GuestClosureReport& out) const {
    if (seedRelativePaths.empty()) {
        return core::Status::error(core::StatusCode::InvalidFormat,
                                   "seeded guest closure needs at least one image");
    }

    GuestClosureReport report;
    const auto displayRoot = std::filesystem::absolute(guestPath).lexically_normal();
    const auto root = platform::hostFilesystemPath(displayRoot);
    report.rootPath = displayRoot.string();
    const auto canonicalRoot = canonicalPath(root);
    if (canonicalRoot.empty()) {
        return core::Status::error(core::StatusCode::NotFound,
                                   "seeded guest closure root does not exist");
    }

    process::ApplicationInfo application;
    std::string mainExecutable;
    if (const auto applicationStatus = process::ApplicationBundle().inspect(
            displayRoot.string(), application); applicationStatus) {
        mainExecutable = platform::hostFilesystemPath(application.executablePath).string();
    }

    struct PendingImage {
        std::filesystem::path path;
        std::string executablePath;
        bool seed = false;
    };
    std::vector<PendingImage> pending;
    std::set<std::string> scheduled;

    auto schedule = [&](const std::filesystem::path& path,
                              std::string executablePath,
                              bool seed) mutable -> bool {
        const auto canonical = canonicalPath(path);
        if (canonical.empty() || !pathIsWithin(canonicalRoot, canonical)) return false;
        const auto key = canonical.string();
        if (!scheduled.insert(key).second) return true;
        pending.push_back({canonical, std::move(executablePath), seed});
        return true;
    };

    for (const auto& relativeString : seedRelativePaths) {
        const std::filesystem::path relative(relativeString);
        if (!isSafeSeedRelativePath(relative)) {
            report.failures.push_back({relativeString, "unsafe seeded closure path"});
            continue;
        }
        const auto candidate = platform::hostFilesystemPath(canonicalRoot / relative);
        std::error_code error;
        if (!std::filesystem::is_regular_file(candidate, error) || error) {
            report.failures.push_back({relativeString,
                "seeded closure image is missing: candidate=" + candidate.string() +
                " error=" + error.message()});
            continue;
        }
        if (!schedule(candidate, mainExecutable, true)) {
            const auto canonical = canonicalPath(candidate);
            report.failures.push_back({relativeString,
                "seeded closure image escapes root after canonicalization: root=" +
                canonicalRoot.string() + " candidate=" + canonical.string()});
        }
    }

    while (!pending.empty()) {
        PendingImage current = std::move(pending.back());
        pending.pop_back();
        if (++report.visitedFiles > options_.maximumVisitedFiles ||
            report.images.size() >= options_.maximumImages) {
            return core::Status::error(core::StatusCode::ResourceExhausted,
                                       "seeded guest closure exceeds safety limit");
        }

        loader::ImageInfo info;
        const auto before = report.images.size();
        auto status = inspectOne(current.path, report, &info);
        if (!status) return status;
        if (report.images.size() == before) continue;
        if (current.seed) ++report.seedImages;
        else ++report.expandedImages;

        std::string executableContext = current.executablePath;
        if (info.type == loader::ImageType::Executable) {
            executableContext = current.path.string();
        }
        loader::MachODependencyResolver resolver({
            .executablePath = executableContext,
            .searchRoots = {},
            .allowAbsoluteSystemPaths = false,
        });
        for (const auto& dependency : info.dependencies) {
            if (loader::isMachOSystemInstallName(dependency)) continue;
            const auto resolved = resolver.resolve(info, dependency);
            if (!resolved.has_value()) continue;
            const auto resolvedPath = platform::hostFilesystemPath(*resolved);
            const auto canonical = canonicalPath(resolvedPath);
            if (canonical.empty() || !pathIsWithin(canonicalRoot, canonical)) continue;
            schedule(canonical, executableContext, false);
        }
    }

    if (report.images.empty()) {
        std::string message = "seeded guest closure contains no supported Mach-O images";
        if (!report.failures.empty()) {
            message += ": " + report.failures.front().path + ": " + report.failures.front().message;
        }
        return core::Status::error(core::StatusCode::InvalidFormat, std::move(message));
    }
    out = std::move(report);
    return core::Status::ok();
}

}  // namespace mosaic::compatibility
