/*
 * Mosaic — semantic differential verification implementation.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 * Module: validates normalized traces, preserves object/call identity mappings
 * and compares macOS reference behavior with Mosaic candidates deterministically.
 * Changelog:
 * - 2026-08-30 — initial bounded comparator and trust promotion gate.
 */
#include <mosaic/compatibility/SemanticDifferential.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <unordered_map>
#include <utility>

namespace mosaic::compatibility {
namespace {

template <typename T>
SemanticTraceValue scalarValue(SemanticTraceValueKind kind, const T& value) {
    SemanticTraceValue result;
    result.kind = kind;
    result.bytes.resize(sizeof(T));
    std::memcpy(result.bytes.data(), &value, sizeof(T));
    return result;
}

template <typename T>
bool readScalar(const SemanticTraceValue& value,
                SemanticTraceValueKind expected,
                T& out) noexcept {
    if (value.kind != expected || value.bytes.size() != sizeof(T)) return false;
    std::memcpy(&out, value.bytes.data(), sizeof(T));
    return true;
}

bool validText(const std::string& value) noexcept {
    return value.size() <= kSemanticTraceMaxTextBytes &&
           value.find('\0') == std::string::npos;
}

bool validValue(const SemanticTraceValue& value) noexcept {
    if (value.bytes.size() > kSemanticTraceMaxValueBytes ||
        !validText(value.typeName) || !validText(value.text)) {
        return false;
    }
    switch (value.kind) {
        case SemanticTraceValueKind::Void:
        case SemanticTraceValueKind::Null:
            return value.bytes.empty() && value.objectToken == 0 && value.text.empty();
        case SemanticTraceValueKind::Boolean:
            return value.bytes.size() == sizeof(uint8_t) && value.objectToken == 0;
        case SemanticTraceValueKind::SignedInteger:
            return value.bytes.size() == sizeof(int64_t) && value.objectToken == 0;
        case SemanticTraceValueKind::UnsignedInteger:
            return value.bytes.size() == sizeof(uint64_t) && value.objectToken == 0;
        case SemanticTraceValueKind::Float64:
            return value.bytes.size() == sizeof(double) && value.objectToken == 0;
        case SemanticTraceValueKind::Object:
            return value.objectToken != 0 && value.bytes.empty() && value.text.empty();
        case SemanticTraceValueKind::Selector:
            return value.objectToken == 0 && value.bytes.empty() && !value.text.empty();
        case SemanticTraceValueKind::Bytes:
            return value.objectToken == 0;
    }
    return false;
}

bool validTrace(const SemanticTrace& trace) noexcept {
    if (!trace.complete || trace.events.empty() || trace.events.size() > kSemanticTraceMaxEvents) {
        return false;
    }
    for (const auto& event : trace.events) {
        if (!validText(event.member) || !validText(event.stateKey) ||
            event.values.size() > kSemanticTraceMaxValuesPerEvent) {
            return false;
        }
        for (const auto& value : event.values) {
            if (!validValue(value)) return false;
        }
        if ((event.kind == SemanticTraceEventKind::Invocation ||
             event.kind == SemanticTraceEventKind::Return ||
             event.kind == SemanticTraceEventKind::HostCall ||
             event.kind == SemanticTraceEventKind::Callback) &&
            event.callToken == 0) {
            return false;
        }
        if ((event.kind == SemanticTraceEventKind::StateRead ||
             event.kind == SemanticTraceEventKind::StateWrite) && event.stateKey.empty()) {
            return false;
        }
    }
    return true;
}

bool approximatelyEqual(double left, double right,
                        const SemanticDifferentialOptions& options) noexcept {
    if (std::isnan(left) || std::isnan(right)) return std::isnan(left) && std::isnan(right);
    if (std::isinf(left) || std::isinf(right)) return left == right;
    const double difference = std::fabs(left - right);
    if (difference <= options.absoluteFloatTolerance) return true;
    const double scale = std::max(std::fabs(left), std::fabs(right));
    return difference <= options.relativeFloatTolerance * scale;
}

struct IdentityMap {
    std::unordered_map<uint64_t, uint64_t> referenceToCandidate;
    std::unordered_map<uint64_t, uint64_t> candidateToReference;

    bool match(uint64_t reference, uint64_t candidate) {
        const auto left = referenceToCandidate.find(reference);
        if (left != referenceToCandidate.end()) return left->second == candidate;
        const auto right = candidateToReference.find(candidate);
        if (right != candidateToReference.end()) return right->second == reference;
        referenceToCandidate.emplace(reference, candidate);
        candidateToReference.emplace(candidate, reference);
        return true;
    }
};

SemanticDifferentialStatus compareValue(const SemanticTraceValue& reference,
                                        const SemanticTraceValue& candidate,
                                        const SemanticDifferentialOptions& options,
                                        IdentityMap& objects,
                                        std::string& detail) {
    if (reference.kind != candidate.kind) {
        detail = "value kinds differ";
        return SemanticDifferentialStatus::ValueKindMismatch;
    }
    if (options.requireClassIdentity && reference.typeName != candidate.typeName) {
        detail = "value type/class identity differs";
        return SemanticDifferentialStatus::ValueMismatch;
    }

    switch (reference.kind) {
        case SemanticTraceValueKind::Void:
        case SemanticTraceValueKind::Null:
            return SemanticDifferentialStatus::Verified;
        case SemanticTraceValueKind::Boolean:
        case SemanticTraceValueKind::SignedInteger:
        case SemanticTraceValueKind::UnsignedInteger:
        case SemanticTraceValueKind::Bytes:
            if (reference.bytes != candidate.bytes) {
                detail = "scalar/byte payload differs";
                return SemanticDifferentialStatus::ValueMismatch;
            }
            return SemanticDifferentialStatus::Verified;
        case SemanticTraceValueKind::Float64: {
            double left = 0.0;
            double right = 0.0;
            if (!readScalar(reference, SemanticTraceValueKind::Float64, left) ||
                !readScalar(candidate, SemanticTraceValueKind::Float64, right) ||
                !approximatelyEqual(left, right, options)) {
                detail = "floating-point payload differs beyond tolerance";
                return SemanticDifferentialStatus::ValueMismatch;
            }
            return SemanticDifferentialStatus::Verified;
        }
        case SemanticTraceValueKind::Object:
            if (!objects.match(reference.objectToken, candidate.objectToken)) {
                detail = "object identity mapping is inconsistent";
                return SemanticDifferentialStatus::ObjectIdentityMismatch;
            }
            return SemanticDifferentialStatus::Verified;
        case SemanticTraceValueKind::Selector:
            if (reference.text != candidate.text) {
                detail = "selector value differs";
                return SemanticDifferentialStatus::ValueMismatch;
            }
            return SemanticDifferentialStatus::Verified;
    }
    detail = "unknown semantic value kind";
    return SemanticDifferentialStatus::ValueMismatch;
}

SemanticDifferentialResult mismatch(SemanticDifferentialStatus status,
                                    size_t eventIndex,
                                    size_t valueIndex,
                                    size_t matched,
                                    std::string detail) {
    SemanticDifferentialResult result;
    result.status = status;
    result.mismatchEvent = eventIndex;
    result.mismatchValue = valueIndex;
    result.matchedEvents = matched;
    result.detail = std::move(detail);
    return result;
}

}  // namespace

SemanticTraceValue SemanticTraceValue::null() {
    SemanticTraceValue result;
    result.kind = SemanticTraceValueKind::Null;
    return result;
}

SemanticTraceValue SemanticTraceValue::boolean(bool value) {
    const uint8_t encoded = value ? 1U : 0U;
    return scalarValue(SemanticTraceValueKind::Boolean, encoded);
}

SemanticTraceValue SemanticTraceValue::signedInteger(int64_t value) {
    return scalarValue(SemanticTraceValueKind::SignedInteger, value);
}

SemanticTraceValue SemanticTraceValue::unsignedInteger(uint64_t value) {
    return scalarValue(SemanticTraceValueKind::UnsignedInteger, value);
}

SemanticTraceValue SemanticTraceValue::float64(double value) {
    return scalarValue(SemanticTraceValueKind::Float64, value);
}

SemanticTraceValue SemanticTraceValue::object(uint64_t token, std::string className) {
    SemanticTraceValue result;
    result.kind = SemanticTraceValueKind::Object;
    result.objectToken = token;
    result.typeName = std::move(className);
    return result;
}

SemanticTraceValue SemanticTraceValue::selector(std::string selectorName) {
    SemanticTraceValue result;
    result.kind = SemanticTraceValueKind::Selector;
    result.text = std::move(selectorName);
    return result;
}

SemanticDifferentialResult SemanticDifferentialVerifier::verify(
    const SemanticTrace& macOSReference,
    const SemanticTrace& mosaicCandidate,
    const SemanticDifferentialOptions& options) {
    if (!validTrace(macOSReference)) {
        return mismatch(SemanticDifferentialStatus::InvalidReferenceTrace, 0, 0, 0,
                        "macOS reference trace is incomplete or malformed");
    }
    if (!validTrace(mosaicCandidate)) {
        return mismatch(SemanticDifferentialStatus::InvalidCandidateTrace, 0, 0, 0,
                        "Mosaic candidate trace is incomplete or malformed");
    }
    if (!options.requireEventOrder) {
        return mismatch(SemanticDifferentialStatus::Inconclusive, 0, 0, 0,
                        "unordered semantic comparison is not implemented; refusing weak verification");
    }
    if (macOSReference.events.size() != mosaicCandidate.events.size()) {
        return mismatch(SemanticDifferentialStatus::EventCountMismatch, 0, 0, 0,
                        "trace event counts differ");
    }

    IdentityMap objects;
    IdentityMap calls;
    size_t matched = 0;
    for (size_t index = 0; index < macOSReference.events.size(); ++index) {
        const auto& reference = macOSReference.events[index];
        const auto& candidate = mosaicCandidate.events[index];
        if (reference.kind == SemanticTraceEventKind::Fault ||
            candidate.kind == SemanticTraceEventKind::Fault) {
            return mismatch(SemanticDifferentialStatus::FaultObserved, index, 0, matched,
                            "a semantic fault is present in one of the traces");
        }
        if (reference.kind != candidate.kind) {
            return mismatch(SemanticDifferentialStatus::EventKindMismatch, index, 0, matched,
                            "event kinds differ");
        }
        if (reference.member != candidate.member) {
            return mismatch(SemanticDifferentialStatus::MemberMismatch, index, 0, matched,
                            "event members differ");
        }
        if (reference.stateKey != candidate.stateKey) {
            return mismatch(SemanticDifferentialStatus::StateKeyMismatch, index, 0, matched,
                            "state keys differ");
        }
        if (reference.callToken != 0 || candidate.callToken != 0) {
            if (reference.callToken == 0 || candidate.callToken == 0 ||
                !calls.match(reference.callToken, candidate.callToken)) {
                return mismatch(SemanticDifferentialStatus::CallIdentityMismatch, index, 0, matched,
                                "call identity mapping is inconsistent");
            }
        }
        if (reference.values.size() != candidate.values.size()) {
            return mismatch(SemanticDifferentialStatus::ValueCountMismatch, index, 0, matched,
                            "event value counts differ");
        }
        for (size_t valueIndex = 0; valueIndex < reference.values.size(); ++valueIndex) {
            std::string detail;
            const auto status = compareValue(reference.values[valueIndex],
                                             candidate.values[valueIndex],
                                             options, objects, detail);
            if (status != SemanticDifferentialStatus::Verified) {
                return mismatch(status, index, valueIndex, matched, std::move(detail));
            }
        }
        ++matched;
    }

    if (matched < options.minimumMatchedEvents) {
        return mismatch(SemanticDifferentialStatus::Inconclusive, matched, 0, matched,
                        "not enough matching semantic events to verify behavior");
    }

    SemanticDifferentialResult result;
    result.status = SemanticDifferentialStatus::Verified;
    result.matchedEvents = matched;
    result.detail = "ordered semantic behavior, values and identities match";
    return result;
}

bool SemanticDifferentialVerifier::promote(const SemanticContract& observed,
                                           const SemanticDifferentialResult& verification,
                                           SemanticContract& out,
                                           std::string* error) {
    const auto fail = [error](const char* message) {
        if (error != nullptr) *error = message;
        return false;
    };
    if (!verification.verified()) return fail("semantic trace is not verified");
    if (observed.trust != SemanticTrust::Observed && observed.trust != SemanticTrust::HostExact) {
        return fail("only observed/host-exact candidates may be promoted by differential verification");
    }
    if (observed.strategy == SemanticStrategy::Unsupported) {
        return fail("verifier cannot invent a strategy for an unsupported observation");
    }
    if (observed.strategy == SemanticStrategy::Recipe && observed.implementationId.empty()) {
        return fail("recipe candidate is missing its implementation id");
    }
    if (observed.strategy == SemanticStrategy::CustomBridge && observed.implementationId.empty()) {
        return fail("custom bridge candidate is missing its implementation id");
    }

    out = observed;
    out.trust = SemanticTrust::DifferentiallyVerified;
    out.origin = SemanticOrigin::MacOracle;
    const uint64_t evidence = static_cast<uint64_t>(verification.matchedEvents);
    out.evidenceCount = out.evidenceCount > std::numeric_limits<uint64_t>::max() - evidence
        ? std::numeric_limits<uint64_t>::max()
        : out.evidenceCount + evidence;
    return true;
}

const char* semanticDifferentialStatusName(SemanticDifferentialStatus status) noexcept {
    switch (status) {
        case SemanticDifferentialStatus::Verified: return "verified";
        case SemanticDifferentialStatus::InvalidReferenceTrace: return "invalid-reference-trace";
        case SemanticDifferentialStatus::InvalidCandidateTrace: return "invalid-candidate-trace";
        case SemanticDifferentialStatus::Inconclusive: return "inconclusive";
        case SemanticDifferentialStatus::EventCountMismatch: return "event-count-mismatch";
        case SemanticDifferentialStatus::EventKindMismatch: return "event-kind-mismatch";
        case SemanticDifferentialStatus::MemberMismatch: return "member-mismatch";
        case SemanticDifferentialStatus::StateKeyMismatch: return "state-key-mismatch";
        case SemanticDifferentialStatus::CallIdentityMismatch: return "call-identity-mismatch";
        case SemanticDifferentialStatus::ValueCountMismatch: return "value-count-mismatch";
        case SemanticDifferentialStatus::ValueKindMismatch: return "value-kind-mismatch";
        case SemanticDifferentialStatus::ValueMismatch: return "value-mismatch";
        case SemanticDifferentialStatus::ObjectIdentityMismatch: return "object-identity-mismatch";
        case SemanticDifferentialStatus::FaultObserved: return "fault-observed";
    }
    return "inconclusive";
}

}  // namespace mosaic::compatibility
