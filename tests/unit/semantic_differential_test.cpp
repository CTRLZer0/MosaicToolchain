/*
 * Mosaic — semantic differential verifier contracts.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 * Module: verifies normalized trace comparison and trust promotion boundaries.
 * Changelog:
 * - 2026-08-30 — initial differential verification contracts.
 */
#include <mosaic/compatibility/SemanticDifferential.h>

#include <iostream>
#include <string>

using namespace mosaic::compatibility;

namespace {

int fail(const char* message) {
    std::cerr << "semantic_differential_test: " << message << '\n';
    return 1;
}

SemanticTrace makeReference(uint64_t receiverToken, uint64_t returnToken) {
    SemanticTrace trace;
    trace.complete = true;
    trace.events = {
        {SemanticTraceEventKind::Invocation, 10, "-[NSExample value]", "",
            {SemanticTraceValue::object(receiverToken, "NSExample")}},
        {SemanticTraceEventKind::StateRead, 0, "value", "NSExample.value",
            {SemanticTraceValue::signedInteger(42)}},
        {SemanticTraceEventKind::Return, 10, "-[NSExample value]", "",
            {SemanticTraceValue::object(returnToken, "NSValue")}},
        {SemanticTraceEventKind::Callback, 11, "didProduceValue:", "",
            {SemanticTraceValue::object(returnToken, "NSValue"),
             SemanticTraceValue::float64(1.0)}},
    };
    return trace;
}

}  // namespace

int main() {
    const SemanticTrace macOS = makeReference(1, 2);
    const SemanticTrace mosaic = makeReference(101, 202);
    const auto verified = SemanticDifferentialVerifier::verify(macOS, mosaic);
    if (!verified.verified() || verified.matchedEvents != 4) {
        return fail("equivalent traces were not verified");
    }

    SemanticContract observed;
    observed.key.kind = SemanticTargetKind::ObjectiveCInstanceMethod;
    observed.key.framework = "AppKit";
    observed.key.className = "NSExample";
    observed.key.member = "value";
    observed.abiEncoding = "@@:";
    observed.strategy = SemanticStrategy::Recipe;
    observed.trust = SemanticTrust::Observed;
    observed.origin = SemanticOrigin::MacOracle;
    observed.implementationId = "state.example.value.v1";
    observed.evidenceCount = 2;

    SemanticContract promoted;
    std::string error;
    if (!SemanticDifferentialVerifier::promote(observed, verified, promoted, &error)) {
        return fail("verified observation could not be promoted");
    }
    if (promoted.trust != SemanticTrust::DifferentiallyVerified ||
        promoted.evidenceCount != 6 || !promoted.executable()) {
        return fail("promotion did not produce executable differentially verified semantics");
    }

    SemanticTrace wrongIdentity = mosaic;
    wrongIdentity.events[3].values[0] = SemanticTraceValue::object(303, "NSValue");
    const auto identityMismatch = SemanticDifferentialVerifier::verify(macOS, wrongIdentity);
    if (identityMismatch.status != SemanticDifferentialStatus::ObjectIdentityMismatch) {
        return fail("object identity divergence was not detected");
    }

    SemanticTrace wrongState = mosaic;
    wrongState.events[1].values[0] = SemanticTraceValue::signedInteger(41);
    const auto stateMismatch = SemanticDifferentialVerifier::verify(macOS, wrongState);
    if (stateMismatch.status != SemanticDifferentialStatus::ValueMismatch) {
        return fail("state value divergence was not detected");
    }

    SemanticTrace withFault = mosaic;
    withFault.events[2].kind = SemanticTraceEventKind::Fault;
    const auto fault = SemanticDifferentialVerifier::verify(macOS, withFault);
    if (fault.status != SemanticDifferentialStatus::FaultObserved) {
        return fail("faulting candidate was allowed to verify");
    }

    SemanticTrace tooShort;
    tooShort.complete = true;
    tooShort.events = {
        {SemanticTraceEventKind::Invocation, 1, "-[NSExample value]", "",
            {SemanticTraceValue::object(1, "NSExample")}},
    };
    const auto inconclusive = SemanticDifferentialVerifier::verify(tooShort, tooShort);
    if (inconclusive.status != SemanticDifferentialStatus::Inconclusive) {
        return fail("insufficient evidence was treated as verification");
    }

    SemanticContract unsupported = observed;
    unsupported.strategy = SemanticStrategy::Unsupported;
    if (SemanticDifferentialVerifier::promote(unsupported, verified, promoted, &error)) {
        return fail("verifier invented behavior for an unsupported candidate");
    }

    std::cout << "semantic differential contracts: ok\n";
    return 0;
}
