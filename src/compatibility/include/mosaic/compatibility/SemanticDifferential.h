/*
 * Mosaic — semantic differential verification.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 * Module: normalized cold-path traces and deterministic macOS-vs-Mosaic
 * comparison used to promote observed contracts into verified semantics.
 * Changelog:
 * - 2026-08-30 — initial normalized trace and verifier contract.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <mosaic/compatibility/SemanticContract.h>

namespace mosaic::compatibility {

inline constexpr size_t kSemanticTraceMaxEvents = 65536;
inline constexpr size_t kSemanticTraceMaxValuesPerEvent = 32;
inline constexpr size_t kSemanticTraceMaxValueBytes = 4096;
inline constexpr size_t kSemanticTraceMaxTextBytes = 4096;

enum class SemanticTraceValueKind : uint8_t {
    Void,
    Null,
    Boolean,
    SignedInteger,
    UnsignedInteger,
    Float64,
    Object,
    Selector,
    Bytes,
};

/// Object tokens are process-local stable identities assigned by the tracer;
/// raw pointers never enter a portable trace. `typeName` is optional for
/// scalars and should contain an Objective-C class name for object values.
struct SemanticTraceValue {
    SemanticTraceValueKind kind = SemanticTraceValueKind::Void;
    std::string typeName;
    uint64_t objectToken = 0;
    std::vector<std::byte> bytes;
    std::string text;

    static SemanticTraceValue null();
    static SemanticTraceValue boolean(bool value);
    static SemanticTraceValue signedInteger(int64_t value);
    static SemanticTraceValue unsignedInteger(uint64_t value);
    static SemanticTraceValue float64(double value);
    static SemanticTraceValue object(uint64_t token, std::string className);
    static SemanticTraceValue selector(std::string selectorName);
};

enum class SemanticTraceEventKind : uint8_t {
    Invocation,
    Return,
    StateRead,
    StateWrite,
    HostCall,
    Notification,
    Callback,
    Fault,
};

struct SemanticTraceEvent {
    SemanticTraceEventKind kind = SemanticTraceEventKind::Invocation;
    uint64_t callToken = 0;
    std::string member;
    std::string stateKey;
    std::vector<SemanticTraceValue> values;
};

struct SemanticTrace {
    std::vector<SemanticTraceEvent> events;
    bool complete = false;
};

struct SemanticDifferentialOptions {
    double absoluteFloatTolerance = 1e-9;
    double relativeFloatTolerance = 1e-9;
    bool requireClassIdentity = true;
    bool requireEventOrder = true;
    size_t minimumMatchedEvents = 2;
};

enum class SemanticDifferentialStatus : uint8_t {
    Verified,
    InvalidReferenceTrace,
    InvalidCandidateTrace,
    Inconclusive,
    EventCountMismatch,
    EventKindMismatch,
    MemberMismatch,
    StateKeyMismatch,
    CallIdentityMismatch,
    ValueCountMismatch,
    ValueKindMismatch,
    ValueMismatch,
    ObjectIdentityMismatch,
    FaultObserved,
};

struct SemanticDifferentialResult {
    SemanticDifferentialStatus status = SemanticDifferentialStatus::Inconclusive;
    size_t matchedEvents = 0;
    size_t mismatchEvent = 0;
    size_t mismatchValue = 0;
    std::string detail;

    bool verified() const noexcept { return status == SemanticDifferentialStatus::Verified; }
};

class SemanticDifferentialVerifier {
public:
    static SemanticDifferentialResult verify(
        const SemanticTrace& macOSReference,
        const SemanticTrace& mosaicCandidate,
        const SemanticDifferentialOptions& options = {});

    /// Promotion is deliberately separate from verification. Only an already
    /// executable strategy with a successful differential result may become
    /// DifferentiallyVerified; the verifier never invents behavior.
    static bool promote(const SemanticContract& observed,
                        const SemanticDifferentialResult& verification,
                        SemanticContract& out,
                        std::string* error = nullptr);
};

const char* semanticDifferentialStatusName(SemanticDifferentialStatus status) noexcept;

}  // namespace mosaic::compatibility
