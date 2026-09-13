/*
 * Mosaic — portable compatibility learning engine.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: generic runtime-log evidence aggregation and candidate generation.
 * Changelog:
 * - 2026-08-30: classify semantic contract absence/execution failures as first-class evidence.
 * - 2026-08-30: bound persistence, preserve 64-bit evidence and sanitize runtime text.
 * - 2026-08-30: initial implementation.
 */
#include <mosaic/compatibility/CompatibilityLearning.h>

#include "AtomicFile.h"
#include "TextValidation.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <fstream>
#include <limits>
#include <span>

namespace mosaic::compatibility {
namespace {

constexpr std::string_view kKnowledgeHeader = "MOSAIC-KNOWLEDGE\t1";
constexpr size_t kMaxCapturedLine = 4096;
constexpr size_t kMaxCapturedField = 1024;

char lowerAscii(char c) {
    return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
}

size_t findInsensitive(std::string_view haystack, std::string_view needle) {
    if (needle.empty()) return 0;
    if (needle.size() > haystack.size()) return std::string_view::npos;
    for (size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        size_t j = 0;
        for (; j < needle.size(); ++j) {
            if (lowerAscii(haystack[i + j]) != lowerAscii(needle[j])) break;
        }
        if (j == needle.size()) return i;
    }
    return std::string_view::npos;
}

size_t utf8SequenceLength(unsigned char lead) {
    if (lead <= 0x7f) return 1;
    if ((lead & 0xe0) == 0xc0) return 2;
    if ((lead & 0xf0) == 0xe0) return 3;
    if ((lead & 0xf8) == 0xf0) return 4;
    return 0;
}

std::string sanitizeUtf8(std::string_view value, size_t maxLength) {
    std::string out;
    out.reserve(std::min(value.size(), maxLength));
    size_t offset = 0;
    while (offset < value.size() && out.size() < maxLength) {
        const unsigned char lead = static_cast<unsigned char>(value[offset]);
        if (lead == 0) {
            out.push_back('?');
            ++offset;
            continue;
        }
        const size_t length = utf8SequenceLength(lead);
        if (length == 0 || length > value.size() - offset || length > maxLength - out.size()) {
            out.push_back('?');
            ++offset;
            continue;
        }
        const std::string_view sequence = value.substr(offset, length);
        if (!detail::isValidUtf8(sequence)) {
            out.push_back('?');
            ++offset;
            continue;
        }
        out.append(sequence);
        offset += length;
    }
    return out;
}

std::string trimCopy(std::string_view value, size_t maxLength = kMaxCapturedField) {
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t' ||
                              value.front() == '\r' || value.front() == '\n')) {
        value.remove_prefix(1);
    }
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t' ||
                              value.back() == '\r' || value.back() == '\n')) {
        value.remove_suffix(1);
    }
    return sanitizeUtf8(value, maxLength);
}

std::string componentFromInstallName(std::string_view installName) {
    const auto framework = installName.find(".framework/");
    if (framework != std::string_view::npos) {
        const auto slash = installName.rfind('/', framework);
        const auto begin = slash == std::string_view::npos ? 0 : slash + 1;
        return trimCopy(installName.substr(begin, framework - begin));
    }
    const auto slash = installName.rfind('/');
    auto component = slash == std::string_view::npos ? installName : installName.substr(slash + 1);
    constexpr std::string_view dylib = ".dylib";
    if (component.size() > dylib.size() && component.ends_with(dylib)) component.remove_suffix(dylib.size());
    return trimCopy(component);
}

bool parseObjCSignature(std::string_view line, std::string& component, std::string& selector) {
    size_t start = line.find("-[");
    if (start == std::string_view::npos) start = line.find("+[");
    if (start == std::string_view::npos) return false;
    const size_t end = line.find(']', start + 2);
    if (end == std::string_view::npos) return false;
    const std::string_view signature = line.substr(start + 2, end - start - 2);
    const size_t separator = signature.find(' ');
    if (separator == std::string_view::npos) return false;
    component = trimCopy(signature.substr(0, separator));
    selector = trimCopy(signature.substr(separator + 1));
    return !component.empty() && !selector.empty();
}

std::string firstLogicalLine(std::string_view value) {
    const size_t end = value.find_first_of("\r\n");
    if (end != std::string_view::npos) value = value.substr(0, end);
    return trimCopy(value);
}

std::string canonicalDependencySubject(std::string_view value) {
    // Runtime bridges may deliver several dyld lines in one output chunk.  The
    // dependency identity is only the first logical line after the marker; the
    // following Referenced-from/Reason/backtrace lines are evidence detail, not
    // part of the install-name.  Keeping this canonical also migrates knowledge
    // persisted by older builds when it is loaded below.
    return firstLogicalLine(value);
}

std::string tailAfter(std::string_view line, size_t marker, size_t markerLength) {
    if (marker == std::string_view::npos || marker + markerLength > line.size()) return {};
    return trimCopy(line.substr(marker + markerLength));
}

double confidenceFor(uint64_t hits, double base) {
    const double evidence = std::log2(static_cast<double>(hits) + 1.0) * 0.085;
    return std::min(0.98, base + evidence);
}

std::string escapeField(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (const char c : value) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '\t': out += "\\t"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

bool splitEscaped(std::string_view line, std::vector<std::string>& fields) {
    fields.clear();
    fields.emplace_back();
    bool escaped = false;
    for (const char c : line) {
        if (escaped) {
            switch (c) {
                case 't': fields.back().push_back('\t'); break;
                case 'n': fields.back().push_back('\n'); break;
                case 'r': fields.back().push_back('\r'); break;
                case '\\': fields.back().push_back('\\'); break;
                default: return false;
            }
            escaped = false;
        } else if (c == '\\') {
            escaped = true;
        } else if (c == '\t') {
            fields.emplace_back();
        } else {
            fields.back().push_back(c);
        }
    }
    return !escaped;
}

bool parseObservationKind(std::string_view value, RuntimeObservationKind& out) {
    for (const auto kind : {RuntimeObservationKind::MissingDependency,
                            RuntimeObservationKind::MissingSymbol,
                            RuntimeObservationKind::MissingSelector,
                            RuntimeObservationKind::MissingSemanticContract,
                            RuntimeObservationKind::SemanticExecutionFault,
                            RuntimeObservationKind::FallbackHit,
                            RuntimeObservationKind::DynamicLoad,
                            RuntimeObservationKind::LaunchSuccess,
                            RuntimeObservationKind::LaunchFailure,
                            RuntimeObservationKind::Crash}) {
        if (value == runtimeObservationKindName(kind)) {
            out = kind;
            return true;
        }
    }
    return false;
}

bool validStoredField(std::string_view value) {
    return detail::isValidTextField(value, kMaxCapturedField, true);
}

}  // namespace

void CompatibilityKnowledgeBase::clear() {
    entries_.clear();
    index_.clear();
    totalEvidence_ = 0;
}

std::string CompatibilityKnowledgeBase::makeKey(RuntimeObservationKind kind,
                                                 std::string_view component,
                                                 std::string_view subject) {
    std::string key;
    key.reserve(1 + component.size() + 1 + subject.size());
    key.push_back(static_cast<char>(kind));
    key.append(component);
    key.push_back('\0');
    key.append(subject);
    return key;
}

void CompatibilityKnowledgeBase::observe(RuntimeObservation observation) {
    if (observation.weight == 0) return;
    observation.component = sanitizeUtf8(observation.component, kMaxCapturedField);
    observation.subject = sanitizeUtf8(observation.subject, kMaxCapturedField);
    observation.detail = sanitizeUtf8(observation.detail, kMaxCapturedField);
    if (observation.component.empty()) observation.component = "unknown";

    const std::string key = makeKey(observation.kind, observation.component, observation.subject);
    const auto found = index_.find(key);
    if (found != index_.end()) {
        auto& entry = entries_[found->second];
        const uint64_t add = observation.weight;
        entry.hits = entry.hits > std::numeric_limits<uint64_t>::max() - add
                         ? std::numeric_limits<uint64_t>::max()
                         : entry.hits + add;
        if (entry.detail.empty() && !observation.detail.empty()) entry.detail = std::move(observation.detail);
    } else if (entries_.size() < kCompatibilityKnowledgeMaxEntries) {
        const size_t index = entries_.size();
        entries_.push_back({observation.kind, std::move(observation.component),
                            std::move(observation.subject), std::move(observation.detail),
                            observation.weight});
        index_.emplace(key, index);
    } else {
        return;
    }
    totalEvidence_ = totalEvidence_ > std::numeric_limits<uint64_t>::max() - observation.weight
                         ? std::numeric_limits<uint64_t>::max()
                         : totalEvidence_ + observation.weight;
}

bool CompatibilityKnowledgeBase::ingestLogLine(std::string_view originalLine) {
    if (originalLine.size() > kMaxCapturedLine) originalLine = originalLine.substr(0, kMaxCapturedLine);

    if (findInsensitive(originalLine, "[mosaicsemantic] missing semantic contract") !=
        std::string_view::npos) {
        std::string component;
        std::string selector;
        if (!parseObjCSignature(originalLine, component, selector)) {
            component = "objc";
            selector = trimCopy(originalLine);
        }
        observe({RuntimeObservationKind::MissingSemanticContract,
                 std::move(component), std::move(selector), trimCopy(originalLine), 1});
        return true;
    }

    if (findInsensitive(originalLine, "[mosaicsemantic] execution fault") !=
        std::string_view::npos) {
        std::string component;
        std::string selector;
        if (!parseObjCSignature(originalLine, component, selector)) {
            component = "objc";
            selector = trimCopy(originalLine);
        }
        observe({RuntimeObservationKind::SemanticExecutionFault,
                 std::move(component), std::move(selector), trimCopy(originalLine), 1});
        return true;
    }

    const auto dynamicMarker = findInsensitive(originalLine, "[mosaicdynamicload] event=");
    if (dynamicMarker != std::string_view::npos) {
        const auto eventPos = findInsensitive(originalLine, "event=");
        const auto pathPos = findInsensitive(originalLine, " path=");
        if (eventPos != std::string_view::npos && pathPos != std::string_view::npos) {
            const size_t eventBegin = eventPos + std::string_view("event=").size();
            const size_t eventEnd = originalLine.find(' ', eventBegin);
            std::string event = trimCopy(originalLine.substr(
                eventBegin, (eventEnd == std::string_view::npos ? originalLine.size() : eventEnd) - eventBegin));
            const size_t pathBegin = pathPos + std::string_view(" path=").size();
            size_t pathEnd = originalLine.find(" resolved=", pathBegin);
            if (pathEnd == std::string_view::npos) pathEnd = originalLine.find(" mode=", pathBegin);
            if (pathEnd == std::string_view::npos) pathEnd = originalLine.size();
            std::string subject = trimCopy(originalLine.substr(pathBegin, pathEnd - pathBegin));
            const std::string component = componentFromInstallName(subject);
            if (!subject.empty()) {
                if (event == "request" || event == "fault-in") return false;
                const auto kind = event == "failed"
                    ? RuntimeObservationKind::MissingDependency
                    : RuntimeObservationKind::DynamicLoad;
                observe({kind, component.empty() ? "unknown" : component, std::move(subject),
                         trimCopy(originalLine), 1});
                return true;
            }
        }
    }

    const auto windowsSelectorMarker =
        findInsensitive(originalLine, "objc_msgSend unhandled Windows host selector ");
    if (windowsSelectorMarker != std::string_view::npos) {
        constexpr std::string_view marker = "objc_msgSend unhandled Windows host selector ";
        std::string_view remainder = originalLine.substr(windowsSelectorMarker + marker.size());
        const size_t separator = findInsensitive(remainder, " for ");
        std::string selector = trimCopy(remainder.substr(0, separator));
        std::string component = separator == std::string_view::npos
            ? std::string("objc") : trimCopy(remainder.substr(separator + 5));
        if (selector.empty()) selector = trimCopy(originalLine);
        if (component.empty()) component = "objc";
        observe({RuntimeObservationKind::MissingSelector, std::move(component),
                 std::move(selector), trimCopy(originalLine), 1});
        return true;
    }

    const auto selectorMarker = findInsensitive(originalLine, "unrecognized selector");
    if (selectorMarker != std::string_view::npos) {
        std::string component;
        std::string selector;
        if (!parseObjCSignature(originalLine, component, selector)) {
            component = "objc";
            selector = tailAfter(originalLine, selectorMarker,
                                 std::string_view("unrecognized selector").size());
            if (selector.empty()) selector = trimCopy(originalLine);
        }
        observe({RuntimeObservationKind::MissingSelector, std::move(component),
                 std::move(selector), trimCopy(originalLine), 1});
        return true;
    }

    for (const std::string_view marker : {std::string_view("symbol not found:"),
                                          std::string_view("missing symbol:")}) {
        const size_t position = findInsensitive(originalLine, marker);
        if (position != std::string_view::npos) {
            std::string subject = tailAfter(originalLine, position, marker.size());
            if (subject.empty()) subject = trimCopy(originalLine);
            observe({RuntimeObservationKind::MissingSymbol, "unknown", std::move(subject),
                     trimCopy(originalLine), 1});
            return true;
        }
    }

    for (const std::string_view marker : {std::string_view("library not loaded:"),
                                          std::string_view("image not found:"),
                                          std::string_view("missing dependency:")}) {
        const size_t position = findInsensitive(originalLine, marker);
        if (position != std::string_view::npos) {
            std::string subject = canonicalDependencySubject(
                originalLine.substr(position + marker.size()));
            if (subject.empty()) subject = firstLogicalLine(originalLine);
            const std::string component = componentFromInstallName(subject);
            observe({RuntimeObservationKind::MissingDependency, component.empty() ? "unknown" : component,
                     std::move(subject), trimCopy(originalLine), 1});
            return true;
        }
    }

    const auto generatedFallback = findInsensitive(originalLine, "[mosaicgeneratedfallback]");
    if (generatedFallback != std::string_view::npos) {
        std::string component = "generated";
        std::string subject;
        const auto providerPos = findInsensitive(originalLine, "provider=");
        const auto symbolPos = findInsensitive(originalLine, "symbol=");
        if (providerPos != std::string_view::npos) {
            const size_t begin = providerPos + std::string_view("provider=").size();
            const size_t end = originalLine.find(' ', begin);
            component = trimCopy(originalLine.substr(
                begin, (end == std::string_view::npos ? originalLine.size() : end) - begin));
        }
        if (symbolPos != std::string_view::npos) {
            const size_t begin = symbolPos + std::string_view("symbol=").size();
            const size_t end = originalLine.find(' ', begin);
            subject = trimCopy(originalLine.substr(
                begin, (end == std::string_view::npos ? originalLine.size() : end) - begin));
        }
        if (subject.empty()) subject = trimCopy(originalLine);
        observe({RuntimeObservationKind::FallbackHit, std::move(component), std::move(subject),
                 trimCopy(originalLine), 1});
        return true;
    }

    if (findInsensitive(originalLine, "compatibility fallback") != std::string_view::npos ||
        findInsensitive(originalLine, "stub-only") != std::string_view::npos) {
        observe({RuntimeObservationKind::FallbackHit, "unknown", trimCopy(originalLine),
                 trimCopy(originalLine), 1});
        return true;
    }
    if (findInsensitive(originalLine, "segmentation fault") != std::string_view::npos ||
        findInsensitive(originalLine, "unhandled exception") != std::string_view::npos ||
        findInsensitive(originalLine, "fatal signal") != std::string_view::npos ||
        findInsensitive(originalLine, "abort trap") != std::string_view::npos) {
        observe({RuntimeObservationKind::Crash, "unknown", {}, trimCopy(originalLine), 1});
        return true;
    }
    if (findInsensitive(originalLine, "launch completed") != std::string_view::npos ||
        findInsensitive(originalLine, "guest launched") != std::string_view::npos) {
        observe({RuntimeObservationKind::LaunchSuccess, "application", {}, trimCopy(originalLine), 1});
        return true;
    }
    if (findInsensitive(originalLine, "launch failed") != std::string_view::npos ||
        findInsensitive(originalLine, "guest terminated") != std::string_view::npos) {
        observe({RuntimeObservationKind::LaunchFailure, "application", {}, trimCopy(originalLine), 1});
        return true;
    }
    return false;
}

std::vector<CompatibilitySuggestion> CompatibilityKnowledgeBase::suggestions(
    const ShimRegistry& registry) const {
    std::vector<CompatibilitySuggestion> out;
    out.reserve(entries_.size());
    for (const auto& entry : entries_) {
        CompatibilitySuggestion suggestion;
        suggestion.component = entry.component;
        suggestion.subject = entry.subject;
        suggestion.evidenceCount = entry.hits;
        suggestion.automatic = false;
        const ShimDescriptor* shim = entry.component == "unknown" ? nullptr : registry.resolve(entry.component);

        switch (entry.kind) {
            case RuntimeObservationKind::MissingDependency:
                suggestion.kind = CompatibilitySuggestionKind::DependencyProvider;
                suggestion.confidence = confidenceFor(entry.hits, 0.58);
                suggestion.rationale = "Repeated loader evidence indicates that this dependency has no usable provider. Review the install-name mapping and add a data-driven provider entry if the host surface is compatible.";
                break;
            case RuntimeObservationKind::MissingSymbol:
                suggestion.kind = CompatibilitySuggestionKind::SymbolSurface;
                suggestion.confidence = confidenceFor(entry.hits, 0.54);
                suggestion.rationale = "The guest requested a symbol that the current compatibility surface did not export. Add a typed symbol/alias recipe rather than an application-specific branch.";
                break;
            case RuntimeObservationKind::MissingSelector:
                suggestion.kind = CompatibilitySuggestionKind::SelectorSurface;
                suggestion.confidence = confidenceFor(entry.hits, 0.50);
                suggestion.rationale = "Objective-C dispatch reached a selector with no implementation. Determine its ABI and semantic contract before advertising the selector to the guest.";
                break;
            case RuntimeObservationKind::MissingSemanticContract:
                suggestion.kind = CompatibilitySuggestionKind::SemanticContract;
                suggestion.confidence = confidenceFor(entry.hits, 0.72);
                suggestion.rationale = "The selector ABI is known or diagnosable, but Mosaic has no trusted behavioral contract. Capture native macOS behavior, infer a candidate adapter/state recipe, then promote it only after differential verification.";
                break;
            case RuntimeObservationKind::SemanticExecutionFault:
                suggestion.kind = CompatibilitySuggestionKind::SemanticContract;
                suggestion.confidence = confidenceFor(entry.hits, 0.84);
                suggestion.rationale = "A trusted semantic contract was selected but could not execute. Treat this as a contract/backend defect, preserve the failing inputs and state provenance, and re-run differential verification before reuse.";
                break;
            case RuntimeObservationKind::FallbackHit:
                suggestion.kind = CompatibilitySuggestionKind::FallbackReplacement;
                suggestion.confidence = confidenceFor(entry.hits, 0.46);
                suggestion.rationale = "A fallback or stub surface was exercised at runtime. Replace it with native forwarding, a verified semantic recipe, or a typed bridge; do not infer success from a non-crashing default return.";
                break;
            case RuntimeObservationKind::DynamicLoad:
                continue;
            case RuntimeObservationKind::LaunchFailure:
            case RuntimeObservationKind::Crash:
                suggestion.kind = CompatibilitySuggestionKind::StabilityInvestigation;
                suggestion.confidence = confidenceFor(entry.hits, 0.35);
                suggestion.rationale = "Runtime stability evidence is accumulating. Correlate the crash with compatibility-produced values and semantic faults before changing a provider.";
                break;
            case RuntimeObservationKind::LaunchSuccess:
                continue;
        }
        if (shim != nullptr) {
            suggestion.rationale += " Existing provider: ";
            suggestion.rationale += shim->component;
            suggestion.rationale += " (";
            suggestion.rationale += shimMaturityName(shim->maturity);
            suggestion.rationale += ").";
            if (shim->maturity == ShimMaturity::Fallback || shim->maturity == ShimMaturity::StubOnly) {
                suggestion.confidence = std::min(0.99, suggestion.confidence + 0.08);
            }
        }
        out.push_back(std::move(suggestion));
    }
    std::sort(out.begin(), out.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.confidence != rhs.confidence) return lhs.confidence > rhs.confidence;
        if (lhs.evidenceCount != rhs.evidenceCount) return lhs.evidenceCount > rhs.evidenceCount;
        if (lhs.component != rhs.component) return lhs.component < rhs.component;
        return lhs.subject < rhs.subject;
    });
    return out;
}

bool CompatibilityKnowledgeBase::load(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream) return false;
    const std::streampos endPosition = stream.tellg();
    if (endPosition < 0 || static_cast<uint64_t>(endPosition) > kCompatibilityKnowledgeMaxBytes) {
        return false;
    }
    stream.seekg(0, std::ios::beg);

    std::string line;
    if (!std::getline(stream, line)) return false;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line != kKnowledgeHeader) return false;

    CompatibilityKnowledgeBase loaded;
    std::vector<std::string> fields;
    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        if (line.size() > kCompatibilityKnowledgeMaxLineBytes ||
            !splitEscaped(line, fields) || fields.size() != 5) {
            return false;
        }
        RuntimeObservationKind kind;
        if (!parseObservationKind(fields[0], kind)) return false;
        uint64_t hits = 0;
        const auto* begin = fields[1].data();
        const auto* end = begin + fields[1].size();
        const auto parsed = std::from_chars(begin, end, hits);
        if (parsed.ec != std::errc{} || parsed.ptr != end || hits == 0 ||
            !validStoredField(fields[2]) || !validStoredField(fields[3]) ||
            !validStoredField(fields[4])) {
            return false;
        }

        std::string component = std::move(fields[2]);
        std::string subject = std::move(fields[3]);
        std::string detail = std::move(fields[4]);
        if (kind == RuntimeObservationKind::MissingDependency) {
            subject = canonicalDependencySubject(subject);
            const std::string canonicalComponent = componentFromInstallName(subject);
            if (!canonicalComponent.empty()) component = canonicalComponent;
        }
        if (component.empty()) component = "unknown";

        const std::string key = makeKey(kind, component, subject);
        if (loaded.entries_.size() >= kCompatibilityKnowledgeMaxEntries &&
            loaded.index_.find(key) == loaded.index_.end()) {
            return false;
        }
        loaded.observe({kind, std::move(component), std::move(subject),
                        std::move(detail), hits});
    }
    if (!stream.eof()) return false;
    *this = std::move(loaded);
    return true;
}

bool CompatibilityKnowledgeBase::save(const std::filesystem::path& path) const {
    std::vector<const CompatibilityKnowledgeEntry*> ordered;
    ordered.reserve(entries_.size());
    for (const auto& entry : entries_) ordered.push_back(&entry);
    std::sort(ordered.begin(), ordered.end(), [](const auto* lhs, const auto* rhs) {
        if (lhs->kind != rhs->kind) return lhs->kind < rhs->kind;
        if (lhs->component != rhs->component) return lhs->component < rhs->component;
        return lhs->subject < rhs->subject;
    });

    std::string encoded;
    encoded.reserve(std::min<size_t>(kCompatibilityKnowledgeMaxBytes,
                                     32 + entries_.size() * 96));
    encoded.append(kKnowledgeHeader);
    encoded.push_back('\n');
    for (const auto* entry : ordered) {
        if (entry->hits == 0 || !validStoredField(entry->component) ||
            !validStoredField(entry->subject) || !validStoredField(entry->detail)) {
            return false;
        }
        encoded += runtimeObservationKindName(entry->kind);
        encoded.push_back('\t');
        encoded += std::to_string(entry->hits);
        encoded.push_back('\t');
        encoded += escapeField(entry->component);
        encoded.push_back('\t');
        encoded += escapeField(entry->subject);
        encoded.push_back('\t');
        encoded += escapeField(entry->detail);
        encoded.push_back('\n');
        if (encoded.size() > kCompatibilityKnowledgeMaxBytes) return false;
    }

    return detail::writeFileAtomically(
        path, std::span<const char>(encoded.data(), encoded.size()));
}

const char* runtimeObservationKindName(RuntimeObservationKind kind) noexcept {
    switch (kind) {
        case RuntimeObservationKind::MissingDependency: return "missing-dependency";
        case RuntimeObservationKind::MissingSymbol: return "missing-symbol";
        case RuntimeObservationKind::MissingSelector: return "missing-selector";
        case RuntimeObservationKind::MissingSemanticContract: return "missing-semantic-contract";
        case RuntimeObservationKind::SemanticExecutionFault: return "semantic-execution-fault";
        case RuntimeObservationKind::FallbackHit: return "fallback-hit";
        case RuntimeObservationKind::DynamicLoad: return "dynamic-load";
        case RuntimeObservationKind::LaunchSuccess: return "launch-success";
        case RuntimeObservationKind::LaunchFailure: return "launch-failure";
        case RuntimeObservationKind::Crash: return "crash";
    }
    return "launch-failure";
}

const char* compatibilitySuggestionKindName(CompatibilitySuggestionKind kind) noexcept {
    switch (kind) {
        case CompatibilitySuggestionKind::DependencyProvider: return "dependency-provider";
        case CompatibilitySuggestionKind::SymbolSurface: return "symbol-surface";
        case CompatibilitySuggestionKind::SelectorSurface: return "selector-surface";
        case CompatibilitySuggestionKind::SemanticContract: return "semantic-contract";
        case CompatibilitySuggestionKind::FallbackReplacement: return "fallback-replacement";
        case CompatibilitySuggestionKind::ProcessBackend: return "process-backend";
        case CompatibilitySuggestionKind::StabilityInvestigation: return "stability-investigation";
    }
    return "stability-investigation";
}

}  // namespace mosaic::compatibility
