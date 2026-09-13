/*
 * Mosaic — initialization compatibility model contract tests.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#include <mosaic/compatibility/InitializationModel.h>

#include <cmath>
#include <filesystem>
#include <iostream>
#include <string>

namespace mc = mosaic::compatibility;

namespace {

int fail(const char* message) {
    std::cerr << "initialization model contract failed: " << message << '\n';
    return 1;
}

mc::InitializationRun makeQtRun(std::string id, mc::InitializationOutcome outcome,
                                bool includePlugin = true) {
    mc::InitializationTraceRecorder recorder;
    recorder.begin(id);
    recorder.ingestLogLine(
        "[MosaicInit] event=application-info bundle=" + id + " version=6.8.0");
    recorder.ingestLogLine(
        "[MosaicInit] event=image-load path=@rpath/QtCore.framework/QtCore");
    recorder.ingestLogLine(
        "[MosaicInit] event=initializer-enter path=@rpath/QtCore.framework/QtCore");
    recorder.ingestLogLine(
        "[MosaicInit] event=initializer-complete path=@rpath/QtCore.framework/QtCore count=4");
    recorder.ingestLogLine("[MosaicInit] event=guest-main path=/Guest/QtApp");
    if (includePlugin) {
        recorder.ingestLogLine(
            "[MosaicDynamicLoad] event=loaded path=@rpath/QtGui.framework/QtGui "
            "resolved=/Guest/QtGui.framework/QtGui mode=0x2");
    }
    recorder.ingestLogLine("[MosaicRunner] ui-health-ack token=1 source=appkit");
    recorder.setOutcome(outcome);
    return recorder.finish();
}

mc::InitializationRun makeNativeRun(std::string id) {
    mc::InitializationTraceRecorder recorder;
    recorder.begin(std::move(id));
    recorder.ingestLogLine(
        "[MosaicInit] event=image-load path=@rpath/AppKit.framework/AppKit");
    recorder.ingestLogLine(
        "[MosaicInit] event=provider-first-bind provider=MosaicAppKitCompat symbol=_NSApplicationMain");
    recorder.ingestLogLine("[MosaicInit] event=guest-main path=/Guest/NativeApp");
    recorder.ingestLogLine("[MosaicHost] guest frame received: /tmp/frame.png");
    recorder.setOutcome(mc::InitializationOutcome::UiReady);
    return recorder.finish();
}

}  // namespace

int main() {
    mc::InitializationTraceRecorder recorder;
    recorder.begin("com.example.Trace", true);
    recorder.ingestLogLine(
        "[MosaicInit] event=application-info bundle=com.example.Trace version=1.2.3");
    if (!recorder.ingestLogLine(
            "[MosaicInit] event=image-load path=@rpath/Foundation.framework/Foundation") ||
        !recorder.ingestLogLine(
            "[MosaicInit] event=provider-first-bind provider=MY symbol=_NSHomeDirectory") ||
        !recorder.ingestLogLine(
            "[MosaicDynamicLoad] event=loaded path=@rpath/Plugin.framework/Plugin "
            "resolved=/Guest/Plugin.framework/Plugin mode=0x2") ||
        !recorder.ingestLogLine(
            "[MosaicGeneratedFallback] provider=MJ symbol=_LSRegisterURL semantic=unverified") ||
        !recorder.ingestLogLine("[MosaicInit] event=guest-main path=/Guest/Trace")) {
        return fail("structured compatibility events were not ingested");
    }
    // Repeated execution should contribute frequency without adding a second
    // first-use node/edge to the temporal initialization graph.
    if (!recorder.ingestLogLine(
            "[MosaicGeneratedFallback] provider=MJ symbol=_LSRegisterURL semantic=unverified")) {
        return fail("repeated fallback evidence was rejected");
    }
    recorder.ingestLogLine("[MosaicInit] event=main-return path=/Guest/Trace");
    mc::InitializationTraceRecorder probeRecorder;
    probeRecorder.begin("com.example.Probe", true);
    probeRecorder.ingestLogLine(
        "[MosaicInit] event=application-info bundle=com.example.Probe version=2.0");
    probeRecorder.ingestLogLine("[MosaicInit] event=image-load path=@main");
    probeRecorder.ingestLogLine("[MosaicInit] event=initializer-enter path=@main");
    probeRecorder.ingestLogLine("[MosaicInit] event=initializer-complete path=@main count=3");
    if (!probeRecorder.ingestLogLine("[MosaicInit] event=probe-complete path=@main")) {
        return fail("initialization probe completion was not ingested");
    }
    const auto probe = probeRecorder.finish();
    if (probe.outcome != mc::InitializationOutcome::InitializationReady ||
        std::string(mc::initializationOutcomeName(probe.outcome)) != "initialization-ready") {
        return fail("probe-complete did not produce initialization-ready outcome");
    }

    const auto headless = recorder.finish();
    if (headless.outcome != mc::InitializationOutcome::HeadlessReady) {
        return fail("headless main-return did not produce a headless-ready outcome");
    }
    if (headless.applicationId != "com.example.Trace" ||
        headless.applicationVersion != "1.2.3") {
        return fail("application identity/version metadata was not retained in the trace");
    }
    size_t fallbackNodes = 0;
    for (const auto& event : headless.events) {
        if (event.kind == mc::InitializationEventKind::Fallback) {
            ++fallbackNodes;
            if (event.occurrences != 2) return fail("repeated fallback count was not retained");
        }
    }
    if (fallbackNodes != 1) return fail("first-use deduplication produced duplicate fallback nodes");

    mc::InitializationTraceRecorder semanticRecorder;
    semanticRecorder.begin("com.example.Semantic");
    if (semanticRecorder.ingestLogLine(
            "[MosaicSemantic] catalog loaded: 4 records from /tmp/catalog (verified)")) {
        return fail("semantic catalog diagnostics polluted the initialization graph");
    }
    if (!semanticRecorder.ingestLogLine(
            "[MosaicSemantic] executed contract -[NSWorkspace openURL:] strategy=native-exact")) {
        return fail("successful semantic contract execution was not traced");
    }
    const auto semanticRun = semanticRecorder.snapshot();
    if (semanticRun.events.size() != 2 ||
        semanticRun.events.back().kind != mc::InitializationEventKind::SemanticUse ||
        semanticRun.events.back().component != "NSWorkspace" ||
        semanticRun.events.back().subject != "openURL:") {
        return fail("semantic success trace was not normalized into a semantic-use node");
    }

    mc::InitializationTraceRecorder windowsSelectorRecorder;
    windowsSelectorRecorder.begin("com.example.Win32Selector");
    if (!windowsSelectorRecorder.ingestLogLine(
            "mosaic-run: guest service dispatch failed: objc_msgSend unhandled Windows host selector processInfo for NSProcessInfo")) {
        return fail("Windows host selector failure was not traced");
    }
    const auto windowsSelectorRun = windowsSelectorRecorder.snapshot();
    if (windowsSelectorRun.events.size() != 3 ||
        windowsSelectorRun.events[1].kind != mc::InitializationEventKind::SemanticUse ||
        windowsSelectorRun.events[1].component != "NSProcessInfo" ||
        windowsSelectorRun.events[1].subject != "missing:processInfo" ||
        windowsSelectorRun.events[2].kind != mc::InitializationEventKind::Failure ||
        windowsSelectorRun.events[2].subject != "selector:processInfo") {
        return fail("Windows selector failure was not normalized into semantic/failure evidence");
    }

    mc::InitializationTraceRecorder spacedLoadRecorder;
    spacedLoadRecorder.begin("com.example.SpacedLoad");
    if (!spacedLoadRecorder.ingestLogLine(
            "[MosaicDynamicLoad] event=loaded path=/Guest/My PlugIns/Tool.framework/Tool "
            "resolved=/Guest/My PlugIns/Tool.framework/Tool mode=0x2")) {
        return fail("dynamic loader path containing spaces was not parsed");
    }
    const auto spacedRun = spacedLoadRecorder.snapshot();
    if (spacedRun.events.size() != 2 ||
        spacedRun.events.back().component != "Tool" ||
        spacedRun.events.back().subject != "Tool.framework/Tool") {
        return fail("dynamic loader path containing spaces was not canonicalized");
    }

    mc::InitializationModelDatabase database;
    if (!database.observe(makeQtRun("org.qt.Creator", mc::InitializationOutcome::UiReady)) ||
        !database.observe(makeQtRun("org.qt.Creator", mc::InitializationOutcome::UiReady)) ||
        !database.observe(makeQtRun("org.qt.Creator", mc::InitializationOutcome::Crashed)) ||
        !database.observe(makeNativeRun("com.apple.NativeLike"))) {
        return fail("database refused valid initialization runs");
    }
    if (database.totalRuns() != 4 || database.applications().size() != 2) {
        return fail("database run/application aggregation is incorrect");
    }

    mc::InitializationTraceRecorder queryRecorder;
    queryRecorder.begin("new.qt.application");
    queryRecorder.ingestLogLine(
        "[MosaicInit] event=image-load path=@rpath/QtCore.framework/QtCore");
    queryRecorder.ingestLogLine(
        "[MosaicInit] event=initializer-enter path=@rpath/QtCore.framework/QtCore");
    queryRecorder.ingestLogLine(
        "[MosaicInit] event=initializer-complete path=@rpath/QtCore.framework/QtCore count=4");
    queryRecorder.ingestLogLine("[MosaicInit] event=guest-main path=/Guest/QtApp");
    const auto partial = queryRecorder.snapshot();

    const auto matches = database.nearest(partial, 2);
    if (matches.empty() || matches.front().applicationId != "org.qt.Creator" ||
        matches.front().score <= 0.5 || matches.front().matchedEdges == 0) {
        return fail("nearest-model oracle did not select the structurally similar Qt trace");
    }
    if (!(matches.front().historicalSuccessRate > 0.5 &&
          matches.front().historicalSuccessRate < 1.0)) {
        return fail("historical outcome rate was not preserved independently from similarity");
    }

    const auto predictions = database.predictNext(partial, 5, 4);
    if (predictions.empty()) return fail("oracle did not predict a next initialization unit");
    bool sawQtGui = false;
    for (const auto& prediction : predictions) {
        if (prediction.event.kind == mc::InitializationEventKind::DynamicLoad &&
            prediction.event.component == "QtGui") {
            sawQtGui = true;
            if (prediction.probability <= 0.0 || prediction.confidence <= 0.0 ||
                prediction.support < 3 ||
                prediction.action != mc::InitializationAction::PreAuditDynamicImage ||
                !prediction.automaticSafe) {
                return fail("QtGui prediction lacks safe pre-audit action/probability evidence");
            }
        }
    }
    if (!sawQtGui) return fail("oracle failed to predict the historically next QtGui dynamic load");

    const auto temp = std::filesystem::temp_directory_path() / "mosaic-init-model-test.db";
    if (!database.save(temp)) return fail("model database could not be persisted");
    mc::InitializationModelDatabase loaded;
    if (!loaded.load(temp)) return fail("persisted model database could not be loaded");
    std::error_code removeError;
    std::filesystem::remove(temp, removeError);
    if (loaded.totalRuns() != database.totalRuns() ||
        loaded.applications().size() != database.applications().size()) {
        return fail("model persistence changed aggregate counts");
    }
    const auto persistedQt = loaded.applications().find("org.qt.Creator");
    if (persistedQt == loaded.applications().end() ||
        persistedQt->second.versions.size() != 1 ||
        persistedQt->second.versions.at("6.8.0") != 3) {
        return fail("application version evidence did not survive model persistence");
    }
    const auto roundTripPredictions = loaded.predictNext(partial, 5, 4);
    if (roundTripPredictions.empty() ||
        roundTripPredictions.front().event.component != predictions.front().event.component ||
        std::abs(roundTripPredictions.front().probability - predictions.front().probability) > 1e-9) {
        return fail("model persistence changed oracle output");
    }

    std::cout << "Initialization compatibility model contracts passed\n";
    return 0;
}
