#include <mosaic/dependency/Builtins.h>
#include <mosaic/dependency/SummaryCache.h>

#include <algorithm>
#include <atomic>
#include <array>
#include <cstddef>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <thread>
#include <queue>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "macho/MachOFile.h"
#include "macho/MachOParser.h"

namespace mosaic::dependency {
namespace {

bool hasPrefix(std::string_view value, std::string_view prefix) {
  return value.size() >= prefix.size() &&
         value.compare(0U, prefix.size(), prefix) == 0;
}

bool isSystemInstallName(std::string_view value) {
  return hasPrefix(value, "/System/Library/") || hasPrefix(value, "/usr/lib/");
}

std::string tailAfterPrefix(std::string_view value, std::string_view prefix) {
  if (!hasPrefix(value, prefix))
    return {};
  std::size_t cursor = prefix.size();
  while (cursor < value.size() && value[cursor] == '/')
    ++cursor;
  return std::string(value.substr(cursor));
}

std::optional<std::filesystem::path>
canonicalFile(const std::filesystem::path &value) {
  std::error_code error;
  if (!std::filesystem::is_regular_file(value, error) || error)
    return std::nullopt;
  auto canonical = std::filesystem::weakly_canonical(value, error);
  if (error)
    canonical = value.lexically_normal();
  return canonical;
}

struct DependencyResolution {
  bool external = false;
  std::optional<std::filesystem::path> path;
  std::vector<std::filesystem::path> probes;
};

std::optional<std::filesystem::path>
resolveRunPath(std::string_view value, const Image &importer,
               const std::filesystem::path &executableDirectory) {
  const auto loaderDirectory = importer.path.parent_path();
  if (hasPrefix(value, "@loader_path")) {
    return loaderDirectory / tailAfterPrefix(value, "@loader_path");
  }
  if (hasPrefix(value, "@executable_path")) {
    return executableDirectory / tailAfterPrefix(value, "@executable_path");
  }
  if (!value.empty() && value.front() == '/')
    return std::filesystem::path(value);
  if (!value.empty() && value.front() != '@')
    return loaderDirectory / std::string(value);
  return std::nullopt;
}

DependencyResolution
resolveDependency(const Image &importer,
                  std::string_view dependency,
                  const std::filesystem::path &executableDirectory) {
  if (isSystemInstallName(dependency))
    return {true, std::nullopt, {}};

  std::vector<std::filesystem::path> candidates;
  const auto loaderDirectory = importer.path.parent_path();
  if (hasPrefix(dependency, "@loader_path")) {
    candidates.push_back(loaderDirectory /
                         tailAfterPrefix(dependency, "@loader_path"));
  } else if (hasPrefix(dependency, "@executable_path")) {
    candidates.push_back(executableDirectory /
                         tailAfterPrefix(dependency, "@executable_path"));
  } else if (hasPrefix(dependency, "@rpath")) {
    const std::string suffix = tailAfterPrefix(dependency, "@rpath");
    bool hasSystemCandidate = false;
    for (const auto &runPath : importer.dependencySearchPaths) {
      const auto base = resolveRunPath(runPath, importer, executableDirectory);
      if (!base.has_value())
        continue;
      const auto candidate = *base / suffix;
      hasSystemCandidate =
          hasSystemCandidate || isSystemInstallName(candidate.string());
      candidates.push_back(candidate);
    }
    std::vector<std::filesystem::path> probes;
    for (const auto &candidate : candidates) {
      probes.push_back(candidate);
      const auto resolved = canonicalFile(candidate);
      if (resolved.has_value())
        return {false, resolved, std::move(probes)};
    }
    if (hasSystemCandidate)
      return {true, std::nullopt, std::move(probes)};
    return {false, std::nullopt, std::move(probes)};
  } else if (!dependency.empty() && dependency.front() == '/') {
    candidates.emplace_back(dependency);
  } else if (!dependency.empty() && dependency.front() != '@') {
    candidates.push_back(loaderDirectory / std::string(dependency));
  }

  std::vector<std::filesystem::path> probes;
  for (const auto &candidate : candidates) {
    probes.push_back(candidate);
    const auto resolved = canonicalFile(candidate);
    if (resolved.has_value())
      return {false, resolved, std::move(probes)};
  }
  return {false, std::nullopt, std::move(probes)};
}

Image normalize(macho::ParsedImage&& parsed, bool materializeReferenceStrings) {
  Image image;
  image.path = std::move(parsed.path);
  image.identity = std::move(parsed.identity);
  image.target = parsed.target;
  image.imports = std::move(parsed.imports);
  image.exports = std::move(parsed.exports);
  image.referencesComplete = parsed.referencesComplete;
  image.build = std::move(parsed.build);
  image.dependencies.reserve(parsed.dependencies.size());
  for (auto &dependency : parsed.dependencies) {
    image.dependencies.push_back({std::move(dependency.name), dependency.weak});
  }
  image.dependencySearchPaths = std::move(parsed.runPaths);
  image.importsComplete = parsed.importsComplete;
  image.importDiagnostic = std::move(parsed.importDiagnostic);
  if (!parsed.references.empty()) {
    buildCompactImageReferences(parsed.references, image.compactReferences);
    if (materializeReferenceStrings)
      image.references = std::move(parsed.references);
  }
  return image;
}

std::string imageQueryKey(std::optional<Architecture> preferredArchitecture,
                          InspectionDetail detail) {
  std::string key = "macho-image-summary-v3;arch=";
  key += preferredArchitecture.has_value() ? architectureName(*preferredArchitecture) : "auto";
  key += detail == InspectionDetail::Full ? ";refs=1" : ";refs=0";
  key += detail == InspectionDetail::Summary ? ";symbols=0" : ";symbols=1";
  return key;
}

core::Status loadOrParseImage(const std::filesystem::path& path,
                              std::optional<Architecture> preferredArchitecture,
                              const InspectionRequest& request, Image& image) {
  const auto queryKey = imageQueryKey(preferredArchitecture, request.detail);
  macho::ParseOptions parseOptions;
  parseOptions.preferredArchitecture = preferredArchitecture;
  parseOptions.analyzeCallsites = request.detail == InspectionDetail::Full;
  parseOptions.materializeSymbols = request.detail != InspectionDetail::Summary;

  if (request.incrementalCacheDirectory.empty()) {
    macho::ParsedImage parsed;
    auto status = macho::parse(path, parseOptions, parsed);
    if (!status) return status;
    image = normalize(std::move(parsed), request.materializeReferenceStrings);
    return core::Status::ok();
  }

  SummaryCache cache(request.incrementalCacheDirectory);
  bool rootHintEligible = false;
  if (request.rootFingerprintHint.has_value() &&
      !request.rootFingerprintHint->contentKey.empty()) {
    const auto rootCanonical = canonicalFile(request.root);
    const auto imageCanonical = canonicalFile(path);
    rootHintEligible = rootCanonical.has_value() && imageCanonical.has_value() &&
                       *rootCanonical == *imageCanonical;
  }
  // A warm invocation stays metadata-only. On a fingerprint miss, read the
  // artifact once and share that immutable snapshot between hashing and parsing.
  for (unsigned attempt = 0; attempt < 2U; ++attempt) {
    ArtifactWitness witness;
    auto status = cache.witnessArtifact(path, witness);
    if (!status) return status;

    std::string artifactKey;
    bool metadataHit = false;
    if (rootHintEligible) {
      const auto& hint = *request.rootFingerprintHint;
      if (witness.size == hint.size && witness.writeTime == hint.writeTime) {
        artifactKey = hint.contentKey;
        metadataHit = true;
        if (request.cacheStats) ++request.cacheStats->fingerprintHintHits;
      } else {
        rootHintEligible = false;
        if (request.cacheStats) ++request.cacheStats->fingerprintHintMisses;
      }
    }
    if (!metadataHit) {
      status = cache.lookupContentKey(path, witness, artifactKey, metadataHit,
                                      request.cacheStats);
      if (!status) return status;
    }
    if (metadataHit) {
      bool imageHit = false;
      status = cache.loadImageByKey(artifactKey, queryKey, image, imageHit,
                                    request.cacheStats, request.materializeReferenceStrings);
      if (!status || imageHit) return status;
    }

    macho::ReadOnlyFileMapping mapping;
    std::vector<std::byte> fallbackBytes;
    std::span<const std::byte> bytes;
    status = macho::ReadOnlyFileMapping::open(path, mapping);
    if (status) {
      bytes = mapping.bytes();
    } else {
      if (status.code == core::StatusCode::ResourceExhausted ||
          status.code == core::StatusCode::NotFound ||
          status.code == core::StatusCode::InvalidFormat)
        return status;
      status = macho::readFile(path, fallbackBytes);
      if (!status) return status;
      bytes = fallbackBytes;
    }

    ArtifactWitness afterRead;
    status = cache.witnessArtifact(path, afterRead);
    if (!status) return status;
    if (!(afterRead == witness)) continue;

    if (!metadataHit) {
      status = cache.resolveContentKeyFromBytes(path, witness, bytes, artifactKey,
                                                request.cacheStats);
      if (!status) {
        if (attempt == 0U) continue;
        return status;
      }
      ArtifactWitness afterHash;
      status = cache.witnessArtifact(path, afterHash);
      if (!status) return status;
      if (!(afterHash == witness)) continue;
      bool imageHit = false;
      status = cache.loadImageByKey(artifactKey, queryKey, image, imageHit,
                                    request.cacheStats, request.materializeReferenceStrings);
      if (!status || imageHit) return status;
    }

    macho::ParsedImage parsed;
    status = macho::parse(bytes, path, parseOptions, parsed);
    if (!status) return status;
    ArtifactWitness afterParse;
    status = cache.witnessArtifact(path, afterParse);
    if (!status) return status;
    if (!(afterParse == witness)) continue;
    image = normalize(std::move(parsed), request.materializeReferenceStrings);
    (void)cache.storeImageByKey(artifactKey, queryKey, image, request.cacheStats);
    return core::Status::ok();
  }
  return core::Status::error(core::StatusCode::InternalError,
                             "Mach-O artifact changed repeatedly while snapshotting");
}


core::Status materializeReachabilityProjection(
    InspectionReport& report, std::span<const std::string> roots,
    Architecture architecture, bool materializeReferenceStrings) {
  if (roots.empty() || report.images.empty()) return core::Status::ok();

  std::unordered_map<std::string, std::vector<std::size_t>> exporters;
  for (std::size_t imageIndex = 0; imageIndex < report.images.size(); ++imageIndex) {
    for (const auto& symbol : report.images[imageIndex].exports) {
      if (!symbol.name.empty()) exporters[symbol.name].push_back(imageIndex);
    }
  }

  std::vector<std::unordered_set<std::string>> imageRoots(report.images.size());
  std::vector<bool> queued(report.images.size(), false);
  std::queue<std::size_t> pending;
  const auto schedule = [&](std::size_t imageIndex, std::string_view symbol) {
    if (symbol.empty()) return;
    if (!imageRoots[imageIndex].emplace(symbol).second) return;
    if (!queued[imageIndex]) {
      queued[imageIndex] = true;
      pending.push(imageIndex);
    }
  };
  for (const auto& root : roots) schedule(0U, root);

  while (!pending.empty()) {
    const auto imageIndex = pending.front();
    pending.pop();
    queued[imageIndex] = false;

    std::vector<std::string> localRoots(imageRoots[imageIndex].begin(),
                                        imageRoots[imageIndex].end());
    std::sort(localRoots.begin(), localRoots.end());
    macho::ParsedImage parsed;
    macho::ParseOptions options;
    options.preferredArchitecture = architecture;
    options.analyzeCallsites = true;
    options.materializeSymbols = true;
    options.referenceRoots = localRoots;
    auto status = macho::parse(report.images[imageIndex].path, options, parsed);
    if (!status) return status;

    auto& projected = report.images[imageIndex];
    projected.references = std::move(parsed.references);
    projected.compactReferences = {};
    if (!projected.references.empty()) buildCompactImageReferences(projected);
    // Reachability is deliberately a partial reference projection. The query
    // key carries its roots, so it can never masquerade as Full.
    projected.referencesComplete = false;
    forEachImageReference(projected, [&](ReferenceView edge) {
      const auto found = exporters.find(std::string(edge.to));
      if (found == exporters.end()) return;
      for (const auto provider : found->second) schedule(provider, edge.to);
    });
    if (!materializeReferenceStrings) projected.references.clear();
  }
  return core::Status::ok();
}


struct ImageLoadResult {
  core::Status status;
  Image image;
  SummaryCacheStats stats;
};

std::vector<ImageLoadResult> loadImagesParallel(
    const std::vector<std::filesystem::path>& paths, Architecture architecture,
    const InspectionRequest& request) {
  std::vector<ImageLoadResult> results(paths.size());
  if (paths.empty()) return results;
  std::size_t workers = request.maximumParallelism;
  if (workers == 0U) {
    // Parsing large binaries is often memory-bandwidth heavy. Auto mode only
    // introduces concurrency when a frontier has enough aggregate work to
    // amortize thread/cache contention; explicit --jobs always wins.
    constexpr std::uint64_t kBytesPerAutoWorker = 64ULL * 1024ULL * 1024ULL;
    std::uint64_t totalBytes = 0U;
    for (const auto& path : paths) {
      std::error_code ec;
      const auto size = std::filesystem::file_size(path, ec);
      if (!ec) totalBytes += static_cast<std::uint64_t>(size);
    }
    const auto hardware = std::max(1U, std::thread::hardware_concurrency());
    const auto useful = std::max<std::uint64_t>(1U,
        (totalBytes + kBytesPerAutoWorker - 1U) / kBytesPerAutoWorker);
    workers = std::min<std::size_t>({paths.size(), static_cast<std::size_t>(hardware),
                                     static_cast<std::size_t>(useful), 4U});
  }
  workers = std::max<std::size_t>(1U, std::min(workers, paths.size()));
  std::atomic<std::size_t> next{0U};
  std::vector<std::thread> threads;
  threads.reserve(workers);
  for (std::size_t worker = 0; worker < workers; ++worker) {
    threads.emplace_back([&] {
      for (;;) {
        const auto index = next.fetch_add(1U, std::memory_order_relaxed);
        if (index >= paths.size()) break;
        InspectionRequest localRequest = request;
        localRequest.cacheStats = request.cacheStats != nullptr ? &results[index].stats : nullptr;
        results[index].status = loadOrParseImage(paths[index], architecture, localRequest,
                                                 results[index].image);
      }
    });
  }
  // Join before returning: moving `results` while workers still hold references
  // to its elements would race with writes into the moved-from allocation.
  for (auto& thread : threads) thread.join();
  return results;
}

bool looksLikeMachO(std::span<const std::byte> prefix) {
  if (prefix.size() < 4U)
    return false;
  const auto byte = [&](std::size_t index) {
    return std::to_integer<unsigned char>(prefix[index]);
  };
  const std::array<std::array<unsigned char, 4>, 8> magics{{
      {{0xceU, 0xfaU, 0xedU, 0xfeU}},
      {{0xcfU, 0xfaU, 0xedU, 0xfeU}},
      {{0xfeU, 0xedU, 0xfaU, 0xceU}},
      {{0xfeU, 0xedU, 0xfaU, 0xcfU}},
      {{0xcaU, 0xfeU, 0xbaU, 0xbeU}},
      {{0xcaU, 0xfeU, 0xbaU, 0xbfU}},
      {{0xbeU, 0xbaU, 0xfeU, 0xcaU}},
      {{0xbfU, 0xbaU, 0xfeU, 0xcaU}},
  }};
  return std::any_of(magics.begin(), magics.end(), [&](const auto &magic) {
    return byte(0U) == magic[0] && byte(1U) == magic[1] &&
           byte(2U) == magic[2] && byte(3U) == magic[3];
  });
}

class MachOBackend final : public Backend {
public:
  std::string_view id() const noexcept override { return "macho"; }

  BackendCapabilities capabilities() const override {
    return {{BinaryFormat::MachO},
            {Platform::MacOS, Platform::IOS},
            {Architecture::Armv7, Architecture::Armv7s, Architecture::Arm64,
             Architecture::Arm64e, Architecture::X86, Architecture::X86_64},
            true,
            true,
            true};
  }

  int probe(const InspectionRequest &,
            std::span<const std::byte> prefix) const noexcept override {
    return looksLikeMachO(prefix) ? 100 : 0;
  }

  core::Status inspect(const InspectionRequest &request,
                       InspectionReport &report) const override {
    if (request.maximumImages == 0U) {
      return core::Status::error(
          core::StatusCode::InvalidArgument,
          "Mach-O inspection maximumImages must be greater than zero");
    }
    const auto root = canonicalFile(request.root);
    if (!root.has_value()) {
      return core::Status::error(
          core::StatusCode::NotFound,
          "Mach-O inspection root is not a regular file");
    }

    Image rootImage;
    auto status = loadOrParseImage(*root, request.preferredArchitecture, request, rootImage);
    if (!status) return status;
    const Architecture rootArchitecture = rootImage.target.architecture;
    const Platform rootPlatform = rootImage.target.platform;
    const auto executableDirectory = root->parent_path();

    InspectionReport inspected;
    inspected.backend = std::string(id());
    inspected.root = *root;
    inspected.images.push_back(std::move(rootImage));
    if (!inspected.images.front().importsComplete) {
      inspected.failures.push_back(
          {inspected.images.front().path, inspected.images.front().importDiagnostic});
    }

    std::map<std::filesystem::path, std::size_t> indexes;
    indexes.emplace(*root, 0U);
    std::size_t frontierBegin = 0U;
    while (request.expandClosure && frontierBegin < inspected.images.size()) {
      const std::size_t frontierEnd = inspected.images.size();
      std::vector<std::filesystem::path> pending;
      std::map<std::filesystem::path, bool> scheduled;
      for (std::size_t next = frontierBegin; next < frontierEnd; ++next) {
        const auto dependencies = inspected.images[next].dependencies;
        for (const auto &dependency : dependencies) {
          const auto resolution = resolveDependency(
              inspected.images[next], dependency.name, executableDirectory);
          for (const auto& probe : resolution.probes) {
            std::error_code probeError;
            const bool present = std::filesystem::is_regular_file(probe, probeError) && !probeError;
            inspected.inputs.push_back({probe, present ? InputObservationKind::File
                                                       : InputObservationKind::MissingFile});
          }
          if (resolution.external) continue;
          if (!resolution.path.has_value()) {
            if (!dependency.weak) {
              inspected.failures.push_back(
                  {inspected.images[next].path,
                   "required Mach-O dependency could not be resolved: " + dependency.name});
            }
            continue;
          }
          if (indexes.contains(*resolution.path) || scheduled.contains(*resolution.path)) continue;
          scheduled.emplace(*resolution.path, true);
          pending.push_back(*resolution.path);
        }
      }

      auto results = loadImagesParallel(pending, rootArchitecture, request);
      for (std::size_t i = 0; i < pending.size(); ++i) {
        if (request.cacheStats != nullptr) request.cacheStats->merge(results[i].stats);
        if (!results[i].status) {
          inspected.failures.push_back({pending[i], results[i].status.message});
          continue;
        }
        auto &child = results[i].image;
        if (rootPlatform != Platform::Unknown && child.target.platform != Platform::Unknown &&
            child.target.platform != rootPlatform) {
          inspected.failures.push_back(
              {pending[i], "Mach-O dependency platform is incompatible with the root image"});
          continue;
        }
        if (inspected.images.size() >= request.maximumImages) {
          return core::Status::error(core::StatusCode::ResourceExhausted,
                                     "Mach-O dependency closure exceeds maximumImages");
        }
        const std::size_t index = inspected.images.size();
        indexes.emplace(pending[i], index);
        inspected.images.push_back(std::move(child));
        if (!inspected.images.back().importsComplete) {
          inspected.failures.push_back(
              {inspected.images.back().path, inspected.images.back().importDiagnostic});
        }
      }
      frontierBegin = frontierEnd;
    }

    if (request.detail == InspectionDetail::Reachability) {
      status = materializeReachabilityProjection(inspected, request.referenceRoots,
                                                 rootArchitecture, request.materializeReferenceStrings);
      if (!status) return status;
    }

    report = std::move(inspected);
    return core::Status::ok();
  }
};

} // namespace

std::unique_ptr<Backend> makeMachOBackend() {
  return std::make_unique<MachOBackend>();
}

} // namespace mosaic::dependency
