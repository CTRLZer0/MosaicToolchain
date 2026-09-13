// Mosaic — initialization trace parsing and recording.
// SPDX-License-Identifier: AGPL-3.0-only
#include <mosaic/compatibility/InitializationModel.h>

#include "InitializationModelShared.h"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <optional>
#include <string>
#include <string_view>
#include <span>

namespace mosaic::compatibility {
namespace {

using detail::initializationStageIndex;
using detail::kInitializationMaxField;
using detail::kInitializationMaxLine;
using detail::saturatingAdd;

std::string trim(std::string_view value, size_t limit = kInitializationMaxField) {
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t' ||
                              value.front() == '\r' || value.front() == '\n')) {
        value.remove_prefix(1);
    }
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t' ||
                              value.back() == '\r' || value.back() == '\n')) {
        value.remove_suffix(1);
    }
    if (value.size() > limit) value = value.substr(0, limit);
    std::string result(value);
    for (char& c : result) {
        const unsigned char byte = static_cast<unsigned char>(c);
        if (byte < 0x20 || byte == 0x7f) c = ' ';
    }
    return result;
}

size_t findInsensitive(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) return 0;
    if (needle.size() > haystack.size()) return std::string_view::npos;
    for (size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        bool matched = true;
        for (size_t j = 0; j < needle.size(); ++j) {
            const char a = haystack[i + j] >= 'A' && haystack[i + j] <= 'Z'
                ? static_cast<char>(haystack[i + j] - 'A' + 'a') : haystack[i + j];
            const char b = needle[j] >= 'A' && needle[j] <= 'Z'
                ? static_cast<char>(needle[j] - 'A' + 'a') : needle[j];
            if (a != b) {
                matched = false;
                break;
            }
        }
        if (matched) return i;
    }
    return std::string_view::npos;
}

std::optional<std::string> tokenField(std::string_view line, std::string_view key) {
    const size_t position = line.find(key);
    if (position == std::string_view::npos) return std::nullopt;
    const size_t begin = position + key.size();
    const size_t end = line.find(' ', begin);
    return trim(line.substr(begin, end == std::string_view::npos ? line.size() - begin : end - begin));
}

std::string componentFromInstallName(std::string_view installName) {
    const auto framework = installName.find(".framework/");
    if (framework != std::string_view::npos) {
        const auto slash = installName.rfind('/', framework);
        const auto begin = slash == std::string_view::npos ? 0 : slash + 1;
        return trim(installName.substr(begin, framework - begin));
    }
    const auto slash = installName.rfind('/');
    std::string_view component = slash == std::string_view::npos
        ? installName : installName.substr(slash + 1);
    if (component.ends_with(".dylib")) component.remove_suffix(6);
    return trim(component);
}

std::string canonicalLoadIdentity(std::string_view installName) {
    const auto framework = installName.find(".framework/");
    if (framework != std::string_view::npos) {
        const auto slash = installName.rfind('/', framework);
        const auto begin = slash == std::string_view::npos ? 0 : slash + 1;
        const auto executableBegin = framework + std::string_view(".framework/").size();
        std::string result(installName.substr(begin, executableBegin - begin));
        const auto executableEnd = installName.find('/', executableBegin);
        result.append(installName.substr(
            executableBegin, executableEnd == std::string_view::npos
                ? installName.size() - executableBegin : executableEnd - executableBegin));
        return trim(result);
    }
    const auto slash = installName.rfind('/');
    return trim(slash == std::string_view::npos ? installName : installName.substr(slash + 1));
}

std::string providerComponent(std::string_view provider) {
    if (provider.starts_with("@mosaic/")) return trim(provider.substr(8));
    const std::string component = componentFromInstallName(provider);
    return component.empty() ? trim(provider) : component;
}

std::optional<std::string> fieldUntil(std::string_view line, std::string_view key,
                                      std::span<const std::string_view> terminators) {
    const size_t position = line.find(key);
    if (position == std::string_view::npos) return std::nullopt;
    const size_t begin = position + key.size();
    size_t end = line.size();
    for (const auto terminator : terminators) {
        const size_t found = line.find(terminator, begin);
        if (found != std::string_view::npos) end = std::min(end, found);
    }
    return trim(line.substr(begin, end - begin));
}

bool parseObjCSignature(std::string_view line, std::string& component, std::string& selector) {
    size_t start = line.find("-[");
    if (start == std::string_view::npos) start = line.find("+[");
    if (start == std::string_view::npos) return false;
    const size_t end = line.find(']', start + 2);
    if (end == std::string_view::npos) return false;
    const std::string_view body = line.substr(start + 2, end - start - 2);
    const size_t separator = body.find(' ');
    if (separator == std::string_view::npos) return false;
    component = trim(body.substr(0, separator));
    selector = trim(body.substr(separator + 1));
    return !component.empty() && !selector.empty();
}


}  // namespace

void InitializationTraceRecorder::clear() {
    active_ = false;
    headless_ = false;
    applicationId_.clear();
    applicationVersion_.clear();
    outcome_ = InitializationOutcome::Unknown;
    stage_ = InitializationStage::Bootstrap;
    nextOrdinal_ = 0;
    events_.clear();
    eventIndex_.clear();
}

void InitializationTraceRecorder::begin(std::string applicationId, bool headless) {
    clear();
    applicationId_ = trim(applicationId);
    if (applicationId_.empty()) applicationId_ = "unknown";
    headless_ = headless;
    active_ = true;
    observe(InitializationEventKind::ProcessStart, "application", "start",
            InitializationStage::Bootstrap);
}

void InitializationTraceRecorder::advanceStage(InitializationStage stage) noexcept {
    if (initializationStageIndex(stage) > initializationStageIndex(stage_)) stage_ = stage;
}

bool InitializationTraceRecorder::observe(InitializationEventKind kind,
                                           std::string component,
                                           std::string subject,
                                           std::optional<InitializationStage> stage) {
    if (!active_ || events_.size() >= kInitializationModelMaxEventsPerRun) return false;
    component = trim(component);
    subject = trim(subject);
    if (component.empty()) component = "unknown";
    if (stage.has_value()) advanceStage(*stage);

    InitializationEvent candidate{kind, stage_, std::move(component), std::move(subject),
                                  nextOrdinal_, 1};
    const std::string key = initializationEventKey(candidate);
    if (const auto found = eventIndex_.find(key); found != eventIndex_.end()) {
        auto& event = events_[found->second];
        event.occurrences = saturatingAdd(event.occurrences, 1);
        return true;
    }
    eventIndex_.emplace(key, events_.size());
    events_.push_back(std::move(candidate));
    ++nextOrdinal_;
    return true;
}

bool InitializationTraceRecorder::ingestLogLine(std::string_view line) {
    if (!active_) return false;
    if (line.size() > kInitializationMaxLine) line = line.substr(0, kInitializationMaxLine);

    if (line.find("[MosaicInit]") != std::string_view::npos) {
        const auto event = tokenField(line, "event=");
        if (!event.has_value()) return false;
        const auto path = tokenField(line, "path=").value_or("");
        const auto provider = tokenField(line, "provider=").value_or("");
        const auto symbol = tokenField(line, "symbol=").value_or("");
        const auto count = tokenField(line, "count=").value_or("");
        if (*event == "application-info") {
            const auto bundle = tokenField(line, "bundle=");
            const auto version = tokenField(line, "version=");
            if (bundle.has_value() && !bundle->empty()) applicationId_ = *bundle;
            if (version.has_value()) applicationVersion_ = *version;
            return bundle.has_value();
        }
        if (*event == "process-start") {
            return observe(InitializationEventKind::ProcessStart, "application", "start",
                           InitializationStage::Bootstrap);
        }
        if (*event == "image-load") {
            return observe(InitializationEventKind::ImageLoad,
                           componentFromInstallName(path), canonicalLoadIdentity(path),
                           InitializationStage::RuntimeImages);
        }
        if (*event == "provider-first-bind") {
            const std::string normalized = providerComponent(
                provider.empty() ? std::string_view(path) : std::string_view(provider));
            return observe(InitializationEventKind::ProviderBind, normalized, normalized,
                           InitializationStage::RuntimeImages);
        }
        if (*event == "initializer-enter" || *event == "initializer-complete") {
            std::string subject = *event;
            if (!count.empty()) subject += ":" + count;
            return observe(InitializationEventKind::Initializer,
                           componentFromInstallName(path),
                           canonicalLoadIdentity(path) + ":" + subject,
                           InitializationStage::Initializers);
        }
        if (*event == "probe-complete") {
            advanceStage(InitializationStage::Stable);
            outcome_ = InitializationOutcome::InitializationReady;
            return observe(InitializationEventKind::Milestone, "application",
                           "initialization-ready", InitializationStage::Stable);
        }
        if (*event == "guest-main") {
            return observe(InitializationEventKind::Milestone, "application", "guest-main",
                           InitializationStage::GuestMain);
        }
        if (*event == "main-return") {
            advanceStage(InitializationStage::Stable);
            outcome_ = headless_ ? InitializationOutcome::HeadlessReady
                                 : InitializationOutcome::Succeeded;
            return observe(InitializationEventKind::Milestone, "application", "main-return",
                           InitializationStage::Stable);
        }
        if (*event == "stable") {
            advanceStage(InitializationStage::Stable);
            if (outcome_ == InitializationOutcome::Unknown) {
                outcome_ = headless_ ? InitializationOutcome::HeadlessReady
                                     : InitializationOutcome::Succeeded;
            }
            return observe(InitializationEventKind::Milestone, "application", "stable",
                           InitializationStage::Stable);
        }
    }

    if (line.find("[MosaicDynamicLoad]") != std::string_view::npos) {
        const auto event = tokenField(line, "event=");
        constexpr std::array<std::string_view, 2> pathTerminators{" resolved=", " mode="};
        const auto path = fieldUntil(line, "path=", pathTerminators);
        if (!event.has_value() || !path.has_value() ||
            (*event != "loaded" && *event != "dyld-image" && *event != "failed")) {
            return false;
        }
        const std::string identity = canonicalLoadIdentity(*path);
        if (*event == "failed") {
            return observe(InitializationEventKind::Failure,
                           componentFromInstallName(*path), "dynamic-load:" + identity);
        }
        return observe(InitializationEventKind::DynamicLoad,
                       componentFromInstallName(*path), identity,
                       InitializationStage::RuntimeImages);
    }

    if (line.find("[MosaicGeneratedFallback]") != std::string_view::npos) {
        const auto provider = tokenField(line, "provider=").value_or("generated");
        const auto symbol = tokenField(line, "symbol=").value_or(trim(line));
        return observe(InitializationEventKind::Fallback, provider, symbol);
    }

    const auto windowsSelectorMarker =
        findInsensitive(line, "objc_msgSend unhandled Windows host selector ");
    if (windowsSelectorMarker != std::string_view::npos) {
        constexpr std::string_view marker = "objc_msgSend unhandled Windows host selector ";
        std::string_view remainder = line.substr(windowsSelectorMarker + marker.size());
        const size_t separator = findInsensitive(remainder, " for ");
        std::string selector = trim(remainder.substr(0, separator));
        std::string component = separator == std::string_view::npos
            ? std::string("objc") : trim(remainder.substr(separator + 5));
        if (selector.empty()) selector = trim(line);
        if (component.empty()) component = "objc";
        (void)observe(InitializationEventKind::SemanticUse, component,
                      "missing:" + selector);
        return observe(InitializationEventKind::Failure, component,
                       "selector:" + selector);
    }

    if (findInsensitive(line, "[mosaicsemantic]") != std::string_view::npos) {
        const bool executed = findInsensitive(line, "executed contract") != std::string_view::npos;
        const bool missing = findInsensitive(line, "missing semantic contract") != std::string_view::npos;
        const bool fault = findInsensitive(line, "execution fault") != std::string_view::npos;
        if (!executed && !missing && !fault) return false;
        std::string component;
        std::string selector;
        if (!parseObjCSignature(line, component, selector)) {
            component = "semantic";
            selector = trim(line);
        }
        if (fault) {
            observe(InitializationEventKind::SemanticUse, component, "fault:" + selector);
            return observe(InitializationEventKind::Failure, component,
                           "semantic-fault:" + selector);
        }
        if (missing) {
            return observe(InitializationEventKind::SemanticUse, component,
                           "missing:" + selector);
        }
        return observe(InitializationEventKind::SemanticUse, component, selector);
    }

    if (findInsensitive(line, "ui-health-ack") != std::string_view::npos) {
        advanceStage(InitializationStage::Interactive);
        return observe(InitializationEventKind::Milestone, "ui", "ui-health",
                       InitializationStage::Interactive);
    }
    if (findInsensitive(line, "guest frame received") != std::string_view::npos ||
        findInsensitive(line, "guest metal surface received") != std::string_view::npos) {
        advanceStage(InitializationStage::Interactive);
        return observe(InitializationEventKind::Milestone, "ui", "first-surface",
                       InitializationStage::Interactive);
    }
    if (findInsensitive(line, "launch completed") != std::string_view::npos ||
        findInsensitive(line, "guest launched") != std::string_view::npos) {
        const bool interactive = initializationStageIndex(stage_) >= initializationStageIndex(InitializationStage::Interactive);
        advanceStage(InitializationStage::Stable);
        outcome_ = interactive ? InitializationOutcome::UiReady
                               : (headless_ ? InitializationOutcome::HeadlessReady
                                            : InitializationOutcome::Succeeded);
        return observe(InitializationEventKind::Milestone, "application", "launch-complete",
                       InitializationStage::Stable);
    }
    if (findInsensitive(line, "segmentation fault") != std::string_view::npos ||
        findInsensitive(line, "unhandled exception") != std::string_view::npos ||
        findInsensitive(line, "fatal signal") != std::string_view::npos ||
        findInsensitive(line, "abort trap") != std::string_view::npos) {
        outcome_ = InitializationOutcome::Crashed;
        return observe(InitializationEventKind::Failure, "application", "crash");
    }
    if (findInsensitive(line, "launch failed") != std::string_view::npos ||
        findInsensitive(line, "guest terminated") != std::string_view::npos) {
        outcome_ = InitializationOutcome::Failed;
        return observe(InitializationEventKind::Failure, "application", "launch-failed");
    }
    return false;
}

InitializationRun InitializationTraceRecorder::snapshot() const {
    InitializationRun run;
    run.applicationId = applicationId_;
    run.applicationVersion = applicationVersion_;
    run.headless = headless_;
    run.outcome = outcome_;
    run.events = events_;
    return run;
}

InitializationRun InitializationTraceRecorder::finish(
    std::optional<InitializationOutcome> outcome) {
    if (outcome.has_value()) outcome_ = *outcome;
    if (outcome_ == InitializationOutcome::Unknown && headless_ &&
        initializationStageIndex(stage_) >= initializationStageIndex(InitializationStage::Stable)) {
        outcome_ = InitializationOutcome::HeadlessReady;
    }
    InitializationRun run = snapshot();
    clear();
    return run;
}


}  // namespace mosaic::compatibility
