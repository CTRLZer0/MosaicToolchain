/*
 * Mosaic — portable compatibility intelligence engine.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: incremental analysis cache, semantic contract state, support-pack
 * layering and evidence-driven suggestion orchestration shared by frontends.
 * Changelog:
 * - 2026-08-30: load semantic contracts from the same hot support-pack pass as shim routing.
 * - 2026-08-30: coordinate trust-gated semantic contracts alongside runtime evidence.
 * - 2026-08-30: initial engine-first implementation.
 */
#include <mosaic/compatibility/CompatibilityEngine.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <system_error>
#include <utility>

namespace mosaic::compatibility {
namespace {

constexpr uint64_t kFnvOffsetBasis = 14695981039346656037ULL;
constexpr uint64_t kFnvPrime = 1099511628211ULL;
constexpr size_t kFingerprintEntryLimit = 4096;

void hashBytes(uint64_t& hash, std::string_view value) {
    for (const unsigned char byte : value) {
        hash ^= byte;
        hash *= kFnvPrime;
    }
}

template <typename T>
void hashValue(uint64_t& hash, const T& value) {
    const auto* bytes = reinterpret_cast<const unsigned char*>(&value);
    for (size_t i = 0; i < sizeof(T); ++i) {
        hash ^= bytes[i];
        hash *= kFnvPrime;
    }
}

void hashPathMetadata(uint64_t& hash, const std::filesystem::path& path,
                      const std::filesystem::path& base) {
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    if (error) return;

    const auto relative = path.lexically_relative(base).generic_string();
    hashBytes(hash, relative);
    const auto type = static_cast<unsigned>(status.type());
    hashValue(hash, type);

    error.clear();
    if (std::filesystem::is_regular_file(status)) {
        const uintmax_t size = std::filesystem::file_size(path, error);
        if (!error) hashValue(hash, size);
    }
    error.clear();
    const auto writeTime = std::filesystem::last_write_time(path, error);
    if (!error) {
        const auto ticks = writeTime.time_since_epoch().count();
        hashValue(hash, ticks);
    }
}

void hashTree(uint64_t& hash, const std::filesystem::path& root,
              const std::filesystem::path& base, size_t& visited) {
    std::error_code error;
    if (!std::filesystem::exists(root, error) || error) return;
    hashPathMetadata(hash, root, base);
    if (!std::filesystem::is_directory(root, error) || error) return;

    std::filesystem::recursive_directory_iterator iterator(
        root, std::filesystem::directory_options::skip_permission_denied, error);
    const std::filesystem::recursive_directory_iterator end;
    while (!error && iterator != end && visited < kFingerprintEntryLimit) {
        hashPathMetadata(hash, iterator->path(), base);
        ++visited;
        iterator.increment(error);
    }
    hashValue(hash, visited);
}

std::string cacheKeyFor(const std::filesystem::path& path) {
    std::error_code error;
    const auto canonical = std::filesystem::weakly_canonical(path, error);
    return error ? path.lexically_normal().string() : canonical.string();
}

bool suggestionLess(const CompatibilitySuggestion& lhs,
                    const CompatibilitySuggestion& rhs) {
    if (lhs.confidence != rhs.confidence) return lhs.confidence > rhs.confidence;
    if (lhs.evidenceCount != rhs.evidenceCount) return lhs.evidenceCount > rhs.evidenceCount;
    if (lhs.component != rhs.component) return lhs.component < rhs.component;
    return lhs.subject < rhs.subject;
}

void mergeSuggestions(std::vector<CompatibilitySuggestion>& destination,
                      std::vector<CompatibilitySuggestion> source) {
    for (auto& candidate : source) {
        const auto duplicate = std::find_if(destination.begin(), destination.end(),
                                            [&](const auto& current) {
            return current.kind == candidate.kind &&
                   current.component == candidate.component &&
                   current.subject == candidate.subject;
        });
        if (duplicate == destination.end()) {
            destination.push_back(std::move(candidate));
            continue;
        }
        duplicate->confidence = std::max(duplicate->confidence, candidate.confidence);
        duplicate->evidenceCount = std::max(duplicate->evidenceCount, candidate.evidenceCount);
        if (duplicate->rationale.size() < candidate.rationale.size()) {
            duplicate->rationale = std::move(candidate.rationale);
        }
    }
    std::sort(destination.begin(), destination.end(), suggestionLess);
}

}  // namespace

CompatibilityEngine::CompatibilityEngine(CompatibilityEngineOptions options)
    : options_(std::move(options)), registry_(ShimRegistry::makeDefault()) {}

core::Status CompatibilityEngine::initialize() {
    CompatibilityDatabase database;
    if (!options_.profileDirectory.empty()) {
        const auto status = database.loadDirectory(options_.profileDirectory.string());
        if (!status) return status;
    }

    ShimRegistry registry = ShimRegistry::makeDefault();
    SemanticContractRegistry semanticRegistry;
    SupportPackDirectoryResult packResult;
    if (!options_.supportPackDirectory.empty()) {
        packResult = SupportPack::applyDirectory(options_.supportPackDirectory, registry,
                                                 &semanticRegistry);
    }

    std::lock_guard lock(mutex_);
    database_ = std::move(database);
    registry_ = std::move(registry);
    semanticRegistry_ = std::move(semanticRegistry);
    cache_.clear();
    stamp_ = 0;
    stats_.cacheEntries = 0;
    stats_.packsLoaded = packResult.loaded;
    stats_.packsRejected = packResult.rejected;
    stats_.knowledgeEntries = knowledge_.entries().size();
    stats_.semanticContracts = semanticRegistry_.size();
    return core::Status::ok();
}

core::Status CompatibilityEngine::reloadSupportPacks() {
    ShimRegistry registry = ShimRegistry::makeDefault();
    SemanticContractRegistry semanticRegistry;
    SupportPackDirectoryResult packResult;
    if (!options_.supportPackDirectory.empty()) {
        packResult = SupportPack::applyDirectory(options_.supportPackDirectory, registry,
                                                 &semanticRegistry);
    }

    std::lock_guard lock(mutex_);
    registry_ = std::move(registry);
    semanticRegistry_ = std::move(semanticRegistry);
    cache_.clear();
    stamp_ = 0;
    stats_.cacheEntries = 0;
    stats_.packsLoaded = packResult.loaded;
    stats_.packsRejected = packResult.rejected;
    stats_.semanticContracts = semanticRegistry_.size();
    return core::Status::ok();
}

core::Status CompatibilityEngine::analyze(const std::string& bundlePath,
                                          CompatibilityEngineResult& out) {
    const std::filesystem::path bundle(bundlePath);
    const std::string cacheKey = cacheKeyFor(bundle);
    const uint64_t fingerprint = fingerprintBundle(bundle);

    CompatibilityDatabase databaseSnapshot;
    ShimRegistry registrySnapshot;
    CompatibilityReport cachedReport;
    bool cacheHit = false;
    {
        std::lock_guard lock(mutex_);
        ++stats_.analyses;
        ++stamp_;
        if (options_.enableCache && options_.cacheCapacity != 0) {
            const auto found = cache_.find(cacheKey);
            if (found != cache_.end() && found->second.fingerprint == fingerprint &&
                fingerprint != 0) {
                found->second.stamp = stamp_;
                cachedReport = found->second.report;
                ++stats_.cacheHits;
                cacheHit = true;
            }
        }
        if (!cacheHit) {
            ++stats_.cacheMisses;
            databaseSnapshot = database_;
            registrySnapshot = registry_;
        } else {
            registrySnapshot = registry_;
        }
    }

    CompatibilityReport report;
    if (cacheHit) {
        report = std::move(cachedReport);
    } else {
        CompatibilityAnalyzer analyzer(&databaseSnapshot, registrySnapshot);
        const auto status = analyzer.analyze(bundlePath, report);
        if (!status) return status;

        if (options_.enableCache && options_.cacheCapacity != 0 && fingerprint != 0) {
            std::lock_guard lock(mutex_);
            cache_[cacheKey] = CacheEntry{fingerprint, report, ++stamp_};
            trimCacheLocked();
            stats_.cacheEntries = cache_.size();
        }
    }

    std::vector<CompatibilitySuggestion> suggestions;
    std::vector<CompatibilityKnowledgeEntry> knowledgeSnapshot;
    appendStaticSuggestions(report, suggestions);
    {
        std::lock_guard lock(mutex_);
        mergeSuggestions(suggestions, knowledge_.suggestions(registry_));
        knowledgeSnapshot = knowledge_.entries();
        stats_.knowledgeEntries = knowledge_.entries().size();
        stats_.semanticContracts = semanticRegistry_.size();
        stats_.cacheEntries = cache_.size();
    }

    out.prediction = predict(report, knowledgeSnapshot);
    out.report = std::move(report);
    out.suggestions = std::move(suggestions);
    out.fingerprint = fingerprint;
    out.cacheHit = cacheHit;
    return core::Status::ok();
}

bool CompatibilityEngine::ingestLogLine(std::string_view line) {
    std::lock_guard lock(mutex_);
    const bool learned = knowledge_.ingestLogLine(line);
    const bool traced = initializationTrace_.active() && initializationTrace_.ingestLogLine(line);
    if (learned) {
        ++stats_.learnedLines;
        stats_.knowledgeEntries = knowledge_.entries().size();
    }
    if (traced) ++stats_.initializationTraceLines;
    return learned || traced;
}

void CompatibilityEngine::beginInitializationRun(std::string applicationId, bool headless) {
    std::lock_guard lock(mutex_);
    initializationTrace_.begin(std::move(applicationId), headless);
}

bool CompatibilityEngine::finishInitializationRun(
    std::optional<InitializationOutcome> outcome, InitializationRun* completedRun) {
    std::lock_guard lock(mutex_);
    if (!initializationTrace_.active()) return false;
    InitializationRun run = initializationTrace_.finish(outcome);
    if (completedRun != nullptr) *completedRun = run;
    if (!initializationModels_.observe(run)) return false;
    stats_.initializationModelApplications = initializationModels_.applications().size();
    stats_.initializationModelRuns = initializationModels_.totalRuns();
    return true;
}

InitializationRun CompatibilityEngine::initializationTraceSnapshot() const {
    std::lock_guard lock(mutex_);
    return initializationTrace_.snapshot();
}

std::vector<InitializationModelMatch> CompatibilityEngine::initializationMatches(size_t limit) const {
    std::lock_guard lock(mutex_);
    if (!initializationTrace_.active()) return {};
    return initializationModels_.nearest(initializationTrace_.snapshot(), limit);
}

std::vector<InitializationNextPrediction> CompatibilityEngine::initializationPredictions(
    size_t limit, size_t neighborLimit) const {
    std::lock_guard lock(mutex_);
    if (!initializationTrace_.active()) return {};
    return initializationModels_.predictNext(initializationTrace_.snapshot(), limit, neighborLimit);
}

bool CompatibilityEngine::loadInitializationModels(const std::filesystem::path& path) {
    InitializationModelDatabase loaded;
    if (!loaded.load(path)) return false;
    std::lock_guard lock(mutex_);
    initializationModels_ = std::move(loaded);
    stats_.initializationModelApplications = initializationModels_.applications().size();
    stats_.initializationModelRuns = initializationModels_.totalRuns();
    return true;
}

bool CompatibilityEngine::saveInitializationModels(const std::filesystem::path& path) const {
    std::lock_guard lock(mutex_);
    return initializationModels_.save(path);
}

void CompatibilityEngine::clearInitializationModels() {
    std::lock_guard lock(mutex_);
    initializationModels_.clear();
    initializationTrace_.clear();
    stats_.initializationModelApplications = 0;
    stats_.initializationModelRuns = 0;
}

InitializationModelDatabase CompatibilityEngine::initializationModelsSnapshot() const {
    std::lock_guard lock(mutex_);
    return initializationModels_;
}

bool CompatibilityEngine::loadKnowledge(const std::filesystem::path& path) {
    CompatibilityKnowledgeBase loaded;
    if (!loaded.load(path)) return false;
    std::lock_guard lock(mutex_);
    knowledge_ = std::move(loaded);
    stats_.knowledgeEntries = knowledge_.entries().size();
    return true;
}

bool CompatibilityEngine::saveKnowledge(const std::filesystem::path& path) const {
    std::lock_guard lock(mutex_);
    return knowledge_.save(path);
}

void CompatibilityEngine::clearKnowledge() {
    std::lock_guard lock(mutex_);
    knowledge_.clear();
    stats_.knowledgeEntries = 0;
}

void CompatibilityEngine::clearCache() {
    std::lock_guard lock(mutex_);
    cache_.clear();
    stats_.cacheEntries = 0;
}

bool CompatibilityEngine::installSemanticContract(SemanticContract contract,
                                                  std::string* error) {
    std::lock_guard lock(mutex_);
    const bool installed = semanticRegistry_.install(std::move(contract), error);
    stats_.semanticContracts = semanticRegistry_.size();
    return installed;
}

void CompatibilityEngine::clearSemanticContracts() {
    std::lock_guard lock(mutex_);
    semanticRegistry_.clear();
    stats_.semanticContracts = 0;
}

CompatibilityEngineStats CompatibilityEngine::stats() const {
    std::lock_guard lock(mutex_);
    auto result = stats_;
    result.cacheEntries = cache_.size();
    result.knowledgeEntries = knowledge_.entries().size();
    result.semanticContracts = semanticRegistry_.size();
    result.initializationModelApplications = initializationModels_.applications().size();
    result.initializationModelRuns = initializationModels_.totalRuns();
    return result;
}

ShimRegistry CompatibilityEngine::registrySnapshot() const {
    std::lock_guard lock(mutex_);
    return registry_;
}

SemanticContractRegistry CompatibilityEngine::semanticRegistrySnapshot() const {
    std::lock_guard lock(mutex_);
    return semanticRegistry_;
}

std::vector<CompatibilityKnowledgeEntry> CompatibilityEngine::knowledgeSnapshot() const {
    std::lock_guard lock(mutex_);
    return knowledge_.entries();
}

uint64_t CompatibilityEngine::fingerprintBundle(const std::filesystem::path& bundlePath) {
    std::error_code error;
    if (!std::filesystem::is_directory(bundlePath, error) || error) return 0;
    const auto canonical = std::filesystem::weakly_canonical(bundlePath, error);
    const auto& base = error ? bundlePath : canonical;

    uint64_t hash = kFnvOffsetBasis;
    hashBytes(hash, base.generic_string());
    size_t visited = 0;
    hashPathMetadata(hash, base / "Contents" / "Info.plist", base);
    hashTree(hash, base / "Contents" / "MacOS", base, visited);
    hashTree(hash, base / "Contents" / "Frameworks", base, visited);
    hashTree(hash, base / "Frameworks", base, visited);
    return hash;
}

void CompatibilityEngine::appendStaticSuggestions(
    const CompatibilityReport& report,
    std::vector<CompatibilitySuggestion>& suggestions) {
    for (const auto& dependency : report.dependencyRecords) {
        CompatibilitySuggestion suggestion;
        suggestion.component = dependency.category.empty() ? "unknown" : dependency.category;
        suggestion.subject = dependency.installName;
        suggestion.evidenceCount = 1;
        suggestion.automatic = false;
        switch (dependency.disposition) {
            case DependencyDisposition::Missing:
            case DependencyDisposition::Unsupported:
                suggestion.kind = CompatibilitySuggestionKind::DependencyProvider;
                suggestion.confidence = dependency.disposition == DependencyDisposition::Missing ? 0.78 : 0.68;
                suggestion.rationale = "Static Mach-O analysis found a dependency without a usable generic provider. Prefer a registry/support-pack mapping over an application-specific workaround.";
                suggestions.push_back(std::move(suggestion));
                break;
            case DependencyDisposition::CompatibilityFallback:
                suggestion.kind = CompatibilitySuggestionKind::FallbackReplacement;
                suggestion.confidence = 0.64;
                suggestion.rationale = "The application depends on a compatibility fallback. Runtime evidence can promote this into a typed implementation when the required behavior is known.";
                suggestions.push_back(std::move(suggestion));
                break;
            default:
                break;
        }
    }
    if (report.processSemantics.usesProcessPrimitives()) {
        CompatibilitySuggestion suggestion;
        suggestion.kind = CompatibilitySuggestionKind::ProcessBackend;
        suggestion.component = "process";
        suggestion.subject = processExecutionStrategyName(report.processSemantics.strategy);
        suggestion.evidenceCount = report.processSemantics.importedProcessSymbols.size();
        suggestion.automatic = report.processSemantics.strategy == ProcessExecutionStrategy::Brokered;
        switch (report.processSemantics.strategy) {
            case ProcessExecutionStrategy::Brokered:
                suggestion.confidence = 0.94;
                suggestion.rationale = "Static Mach-O imports can be serviced through the reusable command-broker/process-worker path.";
                break;
            case ProcessExecutionStrategy::ForkExecRewrite:
                suggestion.confidence = 0.86;
                suggestion.rationale = "Static imports indicate a likely fork/exec/wait handoff. Prefer an AOT/control-flow rewrite into the generic process broker instead of an application-specific fork shim.";
                break;
            case ProcessExecutionStrategy::GuestProcessClone:
                suggestion.confidence = 0.78;
                suggestion.rationale = "fork/vfork usage is not statically reducible to spawn; use an explicit guest process-state clone backend when this path is exercised.";
                break;
            case ProcessExecutionStrategy::None:
                break;
        }
        suggestions.push_back(std::move(suggestion));
    }
    std::sort(suggestions.begin(), suggestions.end(), suggestionLess);
}

CompatibilityPrediction CompatibilityEngine::predict(
    const CompatibilityReport& report,
    const std::vector<CompatibilityKnowledgeEntry>& knowledge) {
    CompatibilityPrediction prediction;
    int score = 100;

    if (report.state == CompatibilityState::Unsupported) {
        prediction.blockers.emplace_back("application profile is unsupported");
        score -= 35;
    } else if (report.state == CompatibilityState::PreparationRequired) {
        prediction.risks.emplace_back("application still requires preparation");
        score -= 12;
    } else if (report.state == CompatibilityState::Experimental) {
        prediction.risks.emplace_back("application profile remains experimental");
        score -= 8;
    }
    if (!report.hasEntryPoint) {
        prediction.blockers.emplace_back("guest entry point is unavailable");
        score -= 40;
    }

    for (const auto& dependency : report.dependencyRecords) {
        switch (dependency.disposition) {
            case DependencyDisposition::Missing:
                prediction.blockers.push_back("missing dependency: " + dependency.installName);
                score -= 18;
                break;
            case DependencyDisposition::Unsupported:
                prediction.blockers.push_back("unsupported dependency: " + dependency.installName);
                score -= 22;
                break;
            case DependencyDisposition::PreparationRequired:
                prediction.risks.push_back("dependency requires preparation: " + dependency.installName);
                score -= 6;
                break;
            case DependencyDisposition::CompatibilityFallback:
                prediction.risks.push_back("compatibility fallback may require semantic verification: " +
                                           dependency.installName);
                score -= 5;
                break;
            default:
                break;
        }
    }

    switch (report.processSemantics.strategy) {
        case ProcessExecutionStrategy::None:
            break;
        case ProcessExecutionStrategy::Brokered:
            prediction.risks.emplace_back("application uses brokerable subprocess primitives");
            score -= 2;
            break;
        case ProcessExecutionStrategy::ForkExecRewrite:
            prediction.risks.emplace_back("fork/exec usage requires the process rewrite pass");
            score -= 6;
            break;
        case ProcessExecutionStrategy::GuestProcessClone:
            prediction.risks.emplace_back("application may require guest process-state cloning");
            score -= 12;
            break;
    }

    uint64_t runtimeSignals = 0;
    for (const auto& entry : knowledge) {
        runtimeSignals = runtimeSignals > std::numeric_limits<uint64_t>::max() - entry.hits
            ? std::numeric_limits<uint64_t>::max() : runtimeSignals + entry.hits;
        switch (entry.kind) {
            case RuntimeObservationKind::LaunchSuccess:
                prediction.runtimeSuccessEvidence += entry.hits;
                break;
            case RuntimeObservationKind::LaunchFailure:
            case RuntimeObservationKind::Crash:
                prediction.runtimeFailureEvidence += entry.hits;
                break;
            case RuntimeObservationKind::SemanticExecutionFault:
                prediction.runtimeFailureEvidence += entry.hits;
                prediction.risks.emplace_back("semantic contract execution faults were observed");
                score -= 10;
                break;
            case RuntimeObservationKind::MissingSemanticContract:
                prediction.risks.emplace_back("exercised APIs are missing semantic contracts");
                score -= 7;
                break;
            case RuntimeObservationKind::FallbackHit:
                prediction.risks.emplace_back("runtime exercised compatibility fallback behavior");
                score -= 4;
                break;
            default:
                break;
        }
    }
    if (prediction.runtimeFailureEvidence > prediction.runtimeSuccessEvidence) {
        prediction.risks.emplace_back("runtime failure evidence currently outweighs successful launches");
        score -= 12;
    } else if (prediction.runtimeSuccessEvidence > prediction.runtimeFailureEvidence &&
               prediction.runtimeSuccessEvidence != 0) {
        score += 5;
    }

    prediction.readinessScore = static_cast<uint32_t>(std::clamp(score, 0, 100));
    double confidence = 0.35;
    if (!report.dependencyRecords.empty()) confidence += 0.10;
    if (report.hasEntryPoint) confidence += 0.10;
    if (!report.processSemantics.importedProcessSymbols.empty()) confidence += 0.05;
    if (runtimeSignals != 0) {
        confidence += std::min(0.28, std::log2(static_cast<double>(runtimeSignals) + 1.0) * 0.055);
    }
    if (prediction.runtimeSuccessEvidence != 0) confidence += 0.08;
    prediction.confidence = std::min(0.98, confidence);

    if (!prediction.blockers.empty()) {
        prediction.outcome = CompatibilityPredictionOutcome::Blocked;
    } else if (prediction.runtimeSuccessEvidence > prediction.runtimeFailureEvidence &&
               prediction.readinessScore >= 70) {
        prediction.outcome = CompatibilityPredictionOutcome::RuntimeObserved;
    } else if (prediction.readinessScore >= 80) {
        prediction.outcome = CompatibilityPredictionOutcome::StaticReady;
    } else {
        prediction.outcome = CompatibilityPredictionOutcome::Risky;
    }
    return prediction;
}

const char* compatibilityPredictionOutcomeName(CompatibilityPredictionOutcome outcome) noexcept {
    switch (outcome) {
        case CompatibilityPredictionOutcome::Blocked: return "blocked";
        case CompatibilityPredictionOutcome::Risky: return "risky";
        case CompatibilityPredictionOutcome::StaticReady: return "static-ready";
        case CompatibilityPredictionOutcome::RuntimeObserved: return "runtime-observed";
    }
    return "risky";
}

void CompatibilityEngine::trimCacheLocked() {
    if (!options_.enableCache || options_.cacheCapacity == 0) {
        cache_.clear();
        return;
    }
    while (cache_.size() > options_.cacheCapacity) {
        auto victim = cache_.end();
        uint64_t oldestStamp = std::numeric_limits<uint64_t>::max();
        for (auto iterator = cache_.begin(); iterator != cache_.end(); ++iterator) {
            if (iterator->second.stamp < oldestStamp) {
                oldestStamp = iterator->second.stamp;
                victim = iterator;
            }
        }
        if (victim == cache_.end()) break;
        cache_.erase(victim);
    }
}

}  // namespace mosaic::compatibility
