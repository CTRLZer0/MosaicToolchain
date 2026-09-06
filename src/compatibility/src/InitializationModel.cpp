/*
 * Mosaic — initialization compatibility model and oracle.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#include <mosaic/compatibility/InitializationModel.h>

#include "AtomicFile.h"
#include "TextValidation.h"
#include "InitializationModelShared.h"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <fstream>
#include <limits>
#include <set>
#include <span>
#include <sstream>
#include <unordered_set>

namespace mosaic::compatibility {
namespace {

constexpr std::string_view kModelHeader = "MOSAIC-INIT-MODELS\t1";
using detail::initializationStageIndex;
using detail::kInitializationMaxField;
using detail::kInitializationMaxLine;
using detail::saturatingAdd;

bool outcomeSucceeded(InitializationOutcome outcome) noexcept {
    return outcome == InitializationOutcome::InitializationReady ||
           outcome == InitializationOutcome::HeadlessReady ||
           outcome == InitializationOutcome::UiReady ||
           outcome == InitializationOutcome::Succeeded;
}

bool outcomeFailed(InitializationOutcome outcome) noexcept {
    return outcome == InitializationOutcome::Failed ||
           outcome == InitializationOutcome::Crashed;
}

std::string edgeKey(std::string_view from, std::string_view to) {
    std::string key;
    key.reserve(from.size() + to.size() + 1);
    key.append(from);
    key.push_back('\n');
    key.append(to);
    return key;
}

double baseEventWeight(InitializationEventKind kind) noexcept {
    switch (kind) {
        case InitializationEventKind::ProcessStart: return 0.15;
        case InitializationEventKind::ImageLoad: return 1.20;
        case InitializationEventKind::Initializer: return 1.50;
        case InitializationEventKind::ProviderBind: return 1.80;
        case InitializationEventKind::DynamicLoad: return 2.00;
        case InitializationEventKind::SemanticUse: return 2.40;
        case InitializationEventKind::Fallback: return 2.70;
        case InitializationEventKind::Milestone: return 0.60;
        case InitializationEventKind::Failure: return 3.00;
    }
    return 1.0;
}

double eventWeight(const InitializationEvent& event) noexcept {
    double weight = baseEventWeight(event.kind);
    if (event.kind == InitializationEventKind::ImageLoad &&
        (event.component == "@main" || event.subject == "@main")) {
        return 0.20;
    }
    if (event.kind == InitializationEventKind::ProviderBind) {
        const std::string_view component = event.component;
        if (component.starts_with("libSystem") || component.starts_with("libc++") ||
            component.starts_with("libobjc") || component == "libc" ||
            component == "libm" || component == "libpthread") {
            return 0.30;
        }
    }
    return weight;
}

InitializationStage dominantStage(const InitializationNodeStats& node) noexcept {
    size_t best = 0;
    for (size_t i = 1; i < node.stageRuns.size(); ++i) {
        if (node.stageRuns[i] > node.stageRuns[best]) best = i;
    }
    return static_cast<InitializationStage>(best);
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

template <typename T>
bool parseUnsigned(std::string_view value, T& out) {
    uint64_t parsed = 0;
    const auto result = std::from_chars(value.data(), value.data() + value.size(), parsed);
    if (result.ec != std::errc{} || result.ptr != value.data() + value.size() ||
        parsed > static_cast<uint64_t>(std::numeric_limits<T>::max())) {
        return false;
    }
    out = static_cast<T>(parsed);
    return true;
}

bool validModelField(std::string_view value, bool allowEmpty = true) {
    return detail::isValidTextField(value, kInitializationMaxField, allowEmpty);
}

struct PredictionAccumulator {
    InitializationEvent event;
    double weight = 0.0;
    double successWeight = 0.0;
    double confidenceWeight = 0.0;
    uint64_t support = 0;
    size_t neighbors = 0;
};

}  // namespace

std::string initializationEventKey(const InitializationEvent& event) {
    std::string key(initializationEventKindName(event.kind));
    key.push_back('\t');
    key.append(event.component);
    key.push_back('\t');
    key.append(event.subject);
    return key;
}

const char* initializationEventKindName(InitializationEventKind kind) noexcept {
    switch (kind) {
        case InitializationEventKind::ProcessStart: return "process-start";
        case InitializationEventKind::ImageLoad: return "image-load";
        case InitializationEventKind::Initializer: return "initializer";
        case InitializationEventKind::ProviderBind: return "provider-bind";
        case InitializationEventKind::DynamicLoad: return "dynamic-load";
        case InitializationEventKind::SemanticUse: return "semantic-use";
        case InitializationEventKind::Fallback: return "fallback";
        case InitializationEventKind::Milestone: return "milestone";
        case InitializationEventKind::Failure: return "failure";
    }
    return "milestone";
}

const char* initializationStageName(InitializationStage stage) noexcept {
    switch (stage) {
        case InitializationStage::Bootstrap: return "bootstrap";
        case InitializationStage::RuntimeImages: return "runtime-images";
        case InitializationStage::Initializers: return "initializers";
        case InitializationStage::GuestMain: return "guest-main";
        case InitializationStage::Interactive: return "interactive";
        case InitializationStage::Stable: return "stable";
    }
    return "bootstrap";
}

const char* initializationOutcomeName(InitializationOutcome outcome) noexcept {
    switch (outcome) {
        case InitializationOutcome::Unknown: return "unknown";
        case InitializationOutcome::InitializationReady: return "initialization-ready";
        case InitializationOutcome::HeadlessReady: return "headless-ready";
        case InitializationOutcome::UiReady: return "ui-ready";
        case InitializationOutcome::Succeeded: return "succeeded";
        case InitializationOutcome::Failed: return "failed";
        case InitializationOutcome::Crashed: return "crashed";
    }
    return "unknown";
}

const char* initializationActionName(InitializationAction action) noexcept {
    switch (action) {
        case InitializationAction::Observe: return "observe";
        case InitializationAction::EnsureImage: return "ensure-image";
        case InitializationAction::PrepareInitializer: return "prepare-initializer";
        case InitializationAction::PrepareProvider: return "prepare-provider";
        case InitializationAction::PreAuditDynamicImage: return "preaudit-dynamic-image";
        case InitializationAction::VerifySemanticContract: return "verify-semantic-contract";
        case InitializationAction::ReplaceFallback: return "replace-fallback";
        case InitializationAction::InvestigateFailure: return "investigate-failure";
    }
    return "observe";
}

InitializationAction initializationActionForEvent(InitializationEventKind kind) noexcept {
    switch (kind) {
        case InitializationEventKind::ImageLoad:
            return InitializationAction::EnsureImage;
        case InitializationEventKind::Initializer:
            return InitializationAction::PrepareInitializer;
        case InitializationEventKind::ProviderBind:
            return InitializationAction::PrepareProvider;
        case InitializationEventKind::DynamicLoad:
            return InitializationAction::PreAuditDynamicImage;
        case InitializationEventKind::SemanticUse:
            return InitializationAction::VerifySemanticContract;
        case InitializationEventKind::Fallback:
            return InitializationAction::ReplaceFallback;
        case InitializationEventKind::Failure:
            return InitializationAction::InvestigateFailure;
        case InitializationEventKind::ProcessStart:
        case InitializationEventKind::Milestone:
            return InitializationAction::Observe;
    }
    return InitializationAction::Observe;
}

bool initializationActionAutomaticSafe(InitializationAction action) noexcept {
    return action == InitializationAction::EnsureImage ||
           action == InitializationAction::PrepareInitializer ||
           action == InitializationAction::PrepareProvider ||
           action == InitializationAction::PreAuditDynamicImage ||
           action == InitializationAction::Observe;
}

bool parseInitializationEventKind(std::string_view value, InitializationEventKind& out) noexcept {
    for (const auto kind : {InitializationEventKind::ProcessStart,
                            InitializationEventKind::ImageLoad,
                            InitializationEventKind::Initializer,
                            InitializationEventKind::ProviderBind,
                            InitializationEventKind::DynamicLoad,
                            InitializationEventKind::SemanticUse,
                            InitializationEventKind::Fallback,
                            InitializationEventKind::Milestone,
                            InitializationEventKind::Failure}) {
        if (value == initializationEventKindName(kind)) {
            out = kind;
            return true;
        }
    }
    return false;
}

bool parseInitializationStage(std::string_view value, InitializationStage& out) noexcept {
    for (const auto stage : {InitializationStage::Bootstrap,
                             InitializationStage::RuntimeImages,
                             InitializationStage::Initializers,
                             InitializationStage::GuestMain,
                             InitializationStage::Interactive,
                             InitializationStage::Stable}) {
        if (value == initializationStageName(stage)) {
            out = stage;
            return true;
        }
    }
    return false;
}

bool parseInitializationOutcome(std::string_view value, InitializationOutcome& out) noexcept {
    for (const auto outcome : {InitializationOutcome::Unknown,
                               InitializationOutcome::InitializationReady,
                               InitializationOutcome::HeadlessReady,
                               InitializationOutcome::UiReady,
                               InitializationOutcome::Succeeded,
                               InitializationOutcome::Failed,
                               InitializationOutcome::Crashed}) {
        if (value == initializationOutcomeName(outcome)) {
            out = outcome;
            return true;
        }
    }
    return false;
}

void InitializationModelDatabase::clear() {
    applications_.clear();
    totalRuns_ = 0;
}

bool InitializationModelDatabase::observe(const InitializationRun& run) {
    if (run.applicationId.empty() || run.events.empty()) return false;
    if (run.events.size() > kInitializationModelMaxEventsPerRun) return false;
    auto found = applications_.find(run.applicationId);
    if (found == applications_.end()) {
        if (applications_.size() >= kInitializationModelMaxApplications) return false;
        InitializationApplicationModel model;
        model.applicationId = run.applicationId;
        found = applications_.emplace(run.applicationId, std::move(model)).first;
    }
    auto& model = found->second;
    model.runs = saturatingAdd(model.runs, 1);
    totalRuns_ = saturatingAdd(totalRuns_, 1);
    if (!run.applicationVersion.empty()) {
        model.versions[run.applicationVersion] =
            saturatingAdd(model.versions[run.applicationVersion], 1);
    }
    if (run.headless) model.headlessRuns = saturatingAdd(model.headlessRuns, 1);
    const bool success = outcomeSucceeded(run.outcome);
    const bool failure = outcomeFailed(run.outcome);
    if (success) model.successfulRuns = saturatingAdd(model.successfulRuns, 1);
    if (failure) model.failedRuns = saturatingAdd(model.failedRuns, 1);

    std::string previousKey;
    uint64_t previousOrdinal = 0;
    for (const auto& event : run.events) {
        const std::string key = initializationEventKey(event);
        auto nodeFound = model.nodes.find(key);
        if (nodeFound == model.nodes.end()) {
            if (model.nodes.size() >= kInitializationModelMaxNodesPerApplication) return false;
            InitializationNodeStats node;
            node.kind = event.kind;
            node.component = event.component;
            node.subject = event.subject;
            nodeFound = model.nodes.emplace(key, std::move(node)).first;
        }
        auto& node = nodeFound->second;
        node.occurrences = saturatingAdd(node.occurrences, event.occurrences);
        node.runs = saturatingAdd(node.runs, 1);
        if (success) node.successfulRuns = saturatingAdd(node.successfulRuns, 1);
        if (failure) node.failedRuns = saturatingAdd(node.failedRuns, 1);
        node.firstOrdinalTotal = saturatingAdd(node.firstOrdinalTotal, event.ordinal);
        const size_t index = initializationStageIndex(event.stage);
        if (index < node.stageRuns.size()) node.stageRuns[index] = saturatingAdd(node.stageRuns[index], 1);

        if (!previousKey.empty()) {
            const std::string keyForEdge = edgeKey(previousKey, key);
            auto edgeFound = model.edges.find(keyForEdge);
            if (edgeFound == model.edges.end()) {
                if (model.edges.size() >= kInitializationModelMaxEdgesPerApplication) return false;
                InitializationEdgeStats edge;
                edge.fromKey = previousKey;
                edge.toKey = key;
                edgeFound = model.edges.emplace(keyForEdge, std::move(edge)).first;
            }
            auto& edge = edgeFound->second;
            edge.runs = saturatingAdd(edge.runs, 1);
            if (success) edge.successfulRuns = saturatingAdd(edge.successfulRuns, 1);
            if (failure) edge.failedRuns = saturatingAdd(edge.failedRuns, 1);
            const uint64_t delta = event.ordinal >= previousOrdinal
                ? event.ordinal - previousOrdinal : 0;
            edge.ordinalDeltaTotal = saturatingAdd(edge.ordinalDeltaTotal, delta);
        }
        previousKey = key;
        previousOrdinal = event.ordinal;
    }
    return true;
}

std::vector<InitializationModelMatch> InitializationModelDatabase::nearest(
    const InitializationRun& partialRun, size_t limit) const {
    std::vector<InitializationModelMatch> matches;
    if (partialRun.events.empty() || limit == 0) return matches;

    std::map<std::string, const InitializationEvent*> queryNodes;
    for (const auto& event : partialRun.events) {
        queryNodes.emplace(initializationEventKey(event), &event);
    }
    if (queryNodes.empty()) return matches;

    std::map<std::string, double> queryNodeWeights;
    double observedWeight = 0.0;
    const double corpusSize = static_cast<double>(applications_.size());
    for (const auto& [key, event] : queryNodes) {
        size_t documentFrequency = 0;
        for (const auto& [id, model] : applications_) {
            (void)id;
            if (model.nodes.contains(key)) ++documentFrequency;
        }
        const double idf = 0.50 + std::log((corpusSize + 1.0) /
                                           (static_cast<double>(documentFrequency) + 1.0));
        const double weight = eventWeight(*event) * std::max(0.20, idf);
        queryNodeWeights.emplace(key, weight);
        observedWeight += weight;
    }
    if (observedWeight <= 0.0) return matches;

    std::set<std::string> queryEdges;
    std::map<std::string, double> queryEdgeWeights;
    double observedEdgeWeight = 0.0;
    for (size_t i = 1; i < partialRun.events.size(); ++i) {
        const auto from = initializationEventKey(partialRun.events[i - 1]);
        const auto to = initializationEventKey(partialRun.events[i]);
        const std::string id = edgeKey(from, to);
        if (!queryEdges.emplace(id).second) continue;
        size_t documentFrequency = 0;
        for (const auto& [applicationId, model] : applications_) {
            (void)applicationId;
            if (model.edges.contains(id)) ++documentFrequency;
        }
        const double idf = 0.50 + std::log((corpusSize + 1.0) /
                                           (static_cast<double>(documentFrequency) + 1.0));
        const double base = (eventWeight(partialRun.events[i - 1]) +
                             eventWeight(partialRun.events[i])) * 0.5;
        const double weight = base * std::max(0.20, idf);
        queryEdgeWeights.emplace(id, weight);
        observedEdgeWeight += weight;
    }

    for (const auto& [applicationId, model] : applications_) {
        double matchedNodeWeight = 0.0;
        double matchedStageWeight = 0.0;
        size_t matchedNodes = 0;
        for (const auto& [key, event] : queryNodes) {
            const auto modelNode = model.nodes.find(key);
            if (modelNode == model.nodes.end()) continue;
            const double weight = queryNodeWeights.at(key);
            matchedNodeWeight += weight;
            ++matchedNodes;
            const size_t index = initializationStageIndex(event->stage);
            const auto& stats = modelNode->second;
            const double stageProbability = stats.runs == 0 || index >= stats.stageRuns.size()
                ? 0.0 : static_cast<double>(stats.stageRuns[index]) /
                        static_cast<double>(stats.runs);
            matchedStageWeight += weight * stageProbability;
        }
        if (matchedNodes == 0) continue;
        const double nodeCoverage = matchedNodeWeight / observedWeight;
        const double stageConsistency = matchedNodeWeight == 0.0
            ? 0.0 : matchedStageWeight / matchedNodeWeight;

        double matchedEdgeWeight = 0.0;
        size_t matchedEdges = 0;
        if (!queryEdges.empty()) {
            for (size_t i = 1; i < partialRun.events.size(); ++i) {
                const auto from = initializationEventKey(partialRun.events[i - 1]);
                const auto to = initializationEventKey(partialRun.events[i]);
                const std::string id = edgeKey(from, to);
                if (model.edges.contains(id)) {
                    if (const auto weight = queryEdgeWeights.find(id);
                        weight != queryEdgeWeights.end()) {
                        matchedEdgeWeight += weight->second;
                    }
                    ++matchedEdges;
                }
            }
        }
        const double edgeCoverage = observedEdgeWeight == 0.0
            ? nodeCoverage : std::min(1.0, matchedEdgeWeight / observedEdgeWeight);
        const double evidenceScale = std::min(1.0, observedWeight / 8.0);
        const double base = observedEdgeWeight == 0.0
            ? 0.75 * nodeCoverage + 0.25 * stageConsistency
            : 0.55 * nodeCoverage + 0.35 * edgeCoverage + 0.10 * stageConsistency;
        const double score = base * (0.35 + 0.65 * evidenceScale);
        const uint64_t labeledRuns = model.successfulRuns + model.failedRuns;
        const double successRate = labeledRuns == 0
            ? 0.5
            : static_cast<double>(model.successfulRuns + 1) /
              static_cast<double>(labeledRuns + 2);
        matches.push_back({applicationId, std::min(1.0, score), nodeCoverage,
                           edgeCoverage, stageConsistency, successRate, model.runs,
                           matchedNodes, matchedEdges});
    }
    std::sort(matches.begin(), matches.end(), [](const auto& left, const auto& right) {
        if (left.score != right.score) return left.score > right.score;
        if (left.matchedEdges != right.matchedEdges) return left.matchedEdges > right.matchedEdges;
        if (left.matchedNodes != right.matchedNodes) return left.matchedNodes > right.matchedNodes;
        if (left.modelRuns != right.modelRuns) return left.modelRuns > right.modelRuns;
        return left.applicationId < right.applicationId;
    });
    if (matches.size() > limit) matches.resize(limit);
    return matches;
}

std::vector<InitializationNextPrediction> InitializationModelDatabase::predictNext(
    const InitializationRun& partialRun, size_t limit, size_t neighborLimit) const {
    std::vector<InitializationNextPrediction> result;
    if (partialRun.events.empty() || limit == 0 || neighborLimit == 0) return result;
    const auto matches = nearest(partialRun, neighborLimit);
    if (matches.empty()) return result;

    std::unordered_set<std::string> seen;
    seen.reserve(partialRun.events.size());
    for (const auto& event : partialRun.events) seen.emplace(initializationEventKey(event));

    std::map<std::string, PredictionAccumulator> candidates;
    const size_t contextCount = std::min<size_t>(4, partialRun.events.size());
    for (const auto& match : matches) {
        if (match.score < 0.08) continue;
        const auto modelFound = applications_.find(match.applicationId);
        if (modelFound == applications_.end()) continue;
        const auto& model = modelFound->second;
        std::unordered_set<std::string> contributed;
        for (size_t distance = 0; distance < contextCount; ++distance) {
            const auto& contextEvent = partialRun.events[partialRun.events.size() - 1 - distance];
            const std::string from = initializationEventKey(contextEvent);
            const double recency = std::pow(0.55, static_cast<double>(distance));
            const auto fromNode = model.nodes.find(from);
            if (fromNode == model.nodes.end() || fromNode->second.runs == 0) continue;
            for (const auto& [edgeId, edge] : model.edges) {
                (void)edgeId;
                if (edge.fromKey != from || edge.runs == 0 || seen.contains(edge.toKey)) continue;
                const auto toNode = model.nodes.find(edge.toKey);
                if (toNode == model.nodes.end()) continue;
                const double transition = std::min(
                    1.0, static_cast<double>(edge.runs) /
                         static_cast<double>(fromNode->second.runs));
                const double weight = match.score * recency * transition;
                if (weight <= 0.0) continue;
                auto& accumulator = candidates[edge.toKey];
                accumulator.event.kind = toNode->second.kind;
                accumulator.event.stage = dominantStage(toNode->second);
                accumulator.event.component = toNode->second.component;
                accumulator.event.subject = toNode->second.subject;
                accumulator.event.ordinal = partialRun.events.size();
                accumulator.event.occurrences = 1;
                accumulator.weight += weight;
                const uint64_t edgeLabeled = edge.successfulRuns + edge.failedRuns;
                const double edgeSuccess = edgeLabeled == 0
                    ? match.historicalSuccessRate
                    : static_cast<double>(edge.successfulRuns + 1) /
                      static_cast<double>(edgeLabeled + 2);
                accumulator.successWeight += edgeSuccess * weight;
                accumulator.confidenceWeight += match.score *
                    std::log2(static_cast<double>(edge.runs) + 1.0);
                accumulator.support = saturatingAdd(accumulator.support, edge.runs);
                const std::string contribution = match.applicationId + "\t" + edge.toKey;
                if (contributed.emplace(contribution).second) ++accumulator.neighbors;
            }
        }
    }
    if (candidates.empty()) return result;

    double totalWeight = 0.0;
    for (const auto& [key, candidate] : candidates) {
        (void)key;
        totalWeight += candidate.weight;
    }
    if (totalWeight <= 0.0) return result;

    result.reserve(candidates.size());
    for (const auto& [key, candidate] : candidates) {
        (void)key;
        InitializationNextPrediction prediction;
        prediction.event = candidate.event;
        prediction.action = initializationActionForEvent(candidate.event.kind);
        prediction.automaticSafe = initializationActionAutomaticSafe(prediction.action);
        prediction.probability = candidate.weight / totalWeight;
        prediction.historicalSuccessRate = candidate.weight == 0.0
            ? 0.5 : candidate.successWeight / candidate.weight;
        prediction.support = candidate.support;
        prediction.confidence = std::min(
            0.98, 0.20 + std::log2(static_cast<double>(candidate.support) + 1.0) * 0.075 +
                  std::min(0.35, candidate.confidenceWeight * 0.08));
        std::ostringstream rationale;
        rationale << "Observed after the current initialization context in "
                  << candidate.neighbors << " matched model(s), "
                  << candidate.support << " historical transition(s).";
        prediction.rationale = rationale.str();
        result.push_back(std::move(prediction));
    }
    std::sort(result.begin(), result.end(), [](const auto& left, const auto& right) {
        if (left.probability != right.probability) return left.probability > right.probability;
        if (left.confidence != right.confidence) return left.confidence > right.confidence;
        if (left.support != right.support) return left.support > right.support;
        if (left.event.component != right.event.component) return left.event.component < right.event.component;
        return left.event.subject < right.event.subject;
    });
    if (result.size() > limit) result.resize(limit);
    return result;
}

bool InitializationModelDatabase::save(const std::filesystem::path& path) const {
    std::string encoded;
    encoded.reserve(4096);
    encoded.append(kModelHeader);
    encoded.push_back('\n');
    for (const auto& [applicationId, model] : applications_) {
        encoded += "APP\t" + escapeField(applicationId) + "\t" + std::to_string(model.runs) +
                   "\t" + std::to_string(model.successfulRuns) + "\t" +
                   std::to_string(model.failedRuns) + "\t" + std::to_string(model.headlessRuns) + "\n";
        for (const auto& [version, runs] : model.versions) {
            encoded += "VERSION\t" + escapeField(applicationId) + "\t" +
                       escapeField(version) + "\t" + std::to_string(runs) + "\n";
        }
        for (const auto& [key, node] : model.nodes) {
            (void)key;
            encoded += "NODE\t" + escapeField(applicationId) + "\t" +
                       initializationEventKindName(node.kind) + "\t" +
                       escapeField(node.component) + "\t" + escapeField(node.subject) + "\t" +
                       std::to_string(node.occurrences) + "\t" + std::to_string(node.runs) + "\t" +
                       std::to_string(node.successfulRuns) + "\t" + std::to_string(node.failedRuns) +
                       "\t" + std::to_string(node.firstOrdinalTotal);
            for (const auto stageRuns : node.stageRuns) encoded += "\t" + std::to_string(stageRuns);
            encoded.push_back('\n');
        }
        for (const auto& [key, edge] : model.edges) {
            (void)key;
            encoded += "EDGE\t" + escapeField(applicationId) + "\t" +
                       escapeField(edge.fromKey) + "\t" + escapeField(edge.toKey) + "\t" +
                       std::to_string(edge.runs) + "\t" + std::to_string(edge.successfulRuns) +
                       "\t" + std::to_string(edge.failedRuns) + "\t" +
                       std::to_string(edge.ordinalDeltaTotal) + "\n";
        }
        if (encoded.size() > kInitializationModelMaxFileBytes) return false;
    }
    return detail::writeFileAtomically(path, std::span<const char>(encoded.data(), encoded.size()));
}

bool InitializationModelDatabase::load(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream) return false;
    const auto end = stream.tellg();
    if (end < 0 || static_cast<uint64_t>(end) > kInitializationModelMaxFileBytes) return false;
    stream.seekg(0, std::ios::beg);
    std::string line;
    if (!std::getline(stream, line)) return false;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line != kModelHeader) return false;

    InitializationModelDatabase loaded;
    std::vector<std::string> fields;
    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        if (line.size() > kInitializationMaxLine || !splitEscaped(line, fields) || fields.empty()) return false;
        if (fields[0] == "APP") {
            if (fields.size() != 6 || !validModelField(fields[1], false) ||
                loaded.applications_.contains(fields[1]) ||
                loaded.applications_.size() >= kInitializationModelMaxApplications) return false;
            InitializationApplicationModel model;
            model.applicationId = fields[1];
            if (!parseUnsigned(fields[2], model.runs) || !parseUnsigned(fields[3], model.successfulRuns) ||
                !parseUnsigned(fields[4], model.failedRuns) || !parseUnsigned(fields[5], model.headlessRuns) ||
                model.successfulRuns + model.failedRuns > model.runs || model.headlessRuns > model.runs) return false;
            loaded.totalRuns_ = saturatingAdd(loaded.totalRuns_, model.runs);
            loaded.applications_.emplace(model.applicationId, std::move(model));
            continue;
        }
        if (fields[0] == "VERSION") {
            if (fields.size() != 4 || !validModelField(fields[1], false) ||
                !validModelField(fields[2], false)) return false;
            const auto app = loaded.applications_.find(fields[1]);
            uint64_t runs = 0;
            if (app == loaded.applications_.end() || !parseUnsigned(fields[3], runs) || runs == 0 ||
                runs > app->second.runs || app->second.versions.contains(fields[2])) return false;
            app->second.versions.emplace(fields[2], runs);
            continue;
        }
        if (fields[0] == "NODE") {
            if (fields.size() != 16 || !validModelField(fields[1], false) ||
                !validModelField(fields[3]) || !validModelField(fields[4])) return false;
            const auto app = loaded.applications_.find(fields[1]);
            if (app == loaded.applications_.end() ||
                app->second.nodes.size() >= kInitializationModelMaxNodesPerApplication) return false;
            InitializationNodeStats node;
            if (!parseInitializationEventKind(fields[2], node.kind) ||
                !parseUnsigned(fields[5], node.occurrences) || !parseUnsigned(fields[6], node.runs) ||
                !parseUnsigned(fields[7], node.successfulRuns) || !parseUnsigned(fields[8], node.failedRuns) ||
                !parseUnsigned(fields[9], node.firstOrdinalTotal) || node.runs == 0 ||
                node.successfulRuns + node.failedRuns > node.runs) return false;
            node.component = fields[3];
            node.subject = fields[4];
            for (size_t i = 0; i < node.stageRuns.size(); ++i) {
                if (!parseUnsigned(fields[10 + i], node.stageRuns[i])) return false;
            }
            InitializationEvent event{node.kind, InitializationStage::Bootstrap,
                                      node.component, node.subject, 0, 1};
            const std::string key = initializationEventKey(event);
            if (!app->second.nodes.emplace(key, std::move(node)).second) return false;
            continue;
        }
        if (fields[0] == "EDGE") {
            if (fields.size() != 8 || !validModelField(fields[1], false) ||
                !validModelField(fields[2], false) || !validModelField(fields[3], false)) return false;
            const auto app = loaded.applications_.find(fields[1]);
            if (app == loaded.applications_.end() ||
                app->second.edges.size() >= kInitializationModelMaxEdgesPerApplication) return false;
            InitializationEdgeStats edge;
            edge.fromKey = fields[2];
            edge.toKey = fields[3];
            if (!parseUnsigned(fields[4], edge.runs) || !parseUnsigned(fields[5], edge.successfulRuns) ||
                !parseUnsigned(fields[6], edge.failedRuns) || !parseUnsigned(fields[7], edge.ordinalDeltaTotal) ||
                edge.runs == 0 || edge.successfulRuns + edge.failedRuns > edge.runs) return false;
            if (!app->second.edges.emplace(edgeKey(edge.fromKey, edge.toKey), std::move(edge)).second) return false;
            continue;
        }
        return false;
    }
    if (!stream.eof()) return false;
    for (const auto& [id, model] : loaded.applications_) {
        (void)id;
        uint64_t versionRuns = 0;
        for (const auto& [version, runs] : model.versions) {
            (void)version;
            versionRuns = saturatingAdd(versionRuns, runs);
        }
        if (versionRuns > model.runs) return false;
        for (const auto& [key, edge] : model.edges) {
            (void)key;
            if (!model.nodes.contains(edge.fromKey) || !model.nodes.contains(edge.toKey)) return false;
        }
    }
    *this = std::move(loaded);
    return true;
}

}  // namespace mosaic::compatibility
