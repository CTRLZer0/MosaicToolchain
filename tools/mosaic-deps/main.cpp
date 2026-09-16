#include <mosaic/dependency/Analysis.h>
#include <mosaic/dependency/Engine.h>
#include <mosaic/dependency/Projection.h>
#include <mosaic/dependency/SummaryCache.h>
#include <mosaic/dependency/SupportCatalog.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <vector>
#include <string>
#include <string_view>

namespace md = mosaic::dependency;

namespace {

std::string jsonEscape(std::string_view value) {
  std::string out;
  out.reserve(value.size() + 8U);
  for (const unsigned char byte : value) {
    switch (byte) {
    case '"':
      out += "\\\"";
      break;
    case '\\':
      out += "\\\\";
      break;
    case '\b':
      out += "\\b";
      break;
    case '\f':
      out += "\\f";
      break;
    case '\n':
      out += "\\n";
      break;
    case '\r':
      out += "\\r";
      break;
    case '\t':
      out += "\\t";
      break;
    default:
      if (byte >= 0x20U) {
        out.push_back(static_cast<char>(byte));
      } else {
        constexpr char kHex[] = "0123456789abcdef";
        out += "\\u00";
        out.push_back(kHex[(byte >> 4U) & 0x0fU]);
        out.push_back(kHex[byte & 0x0fU]);
      }
      break;
    }
  }
  return out;
}
void printBuildJson(const md::BuildMetadata &build) {
  std::cout << "\"build\":{";
  std::cout << "\"platformIdentifier\":";
  if (build.platformIdentifier)
    std::cout << *build.platformIdentifier;
  else
    std::cout << "null";
  std::cout << ",\"minimumOS\":";
  if (build.minimumOS)
    std::cout << '"' << md::versionString(*build.minimumOS) << '"';
  else
    std::cout << "null";
  std::cout << ",\"sdk\":";
  if (build.sdk)
    std::cout << '"' << md::versionString(*build.sdk) << '"';
  else
    std::cout << "null";
  std::cout << ",\"source\":";
  if (build.source)
    std::cout << '"' << md::sourceVersionString(*build.source) << '"';
  else
    std::cout << "null";
  std::cout << ",\"tools\":[";
  for (std::size_t index = 0; index < build.tools.size(); ++index) {
    if (index != 0U) std::cout << ',';
    const auto &tool = build.tools[index];
    std::cout << "{\"id\":" << tool.identifier << ",\"name\":\""
              << md::buildToolName(tool.identifier) << "\",\"version\":\""
              << md::versionString(tool.version) << "\"}";
  }
  std::cout << "],\"variants\":[";
  for (std::size_t index = 0; index < build.variants.size(); ++index) {
    if (index != 0U) std::cout << ',';
    const auto &variant = build.variants[index];
    std::cout << "{\"platformIdentifier\":" << variant.platformIdentifier
              << ",\"minimumOS\":\"" << md::versionString(variant.minimumOS)
              << "\",\"sdk\":\"" << md::versionString(variant.sdk)
              << "\",\"tools\":[";
    for (std::size_t toolIndex = 0; toolIndex < variant.tools.size(); ++toolIndex) {
      if (toolIndex != 0U) std::cout << ',';
      const auto &tool = variant.tools[toolIndex];
      std::cout << "{\"id\":" << tool.identifier << ",\"name\":\""
                << md::buildToolName(tool.identifier) << "\",\"version\":\""
                << md::versionString(tool.version) << "\"}";
    }
    std::cout << "]}";
  }
  std::cout << "]}";
}

void printImageJson(const md::Image &image) {
  std::cout << "{\"path\":\"" << jsonEscape(image.path.string())
            << "\",\"identity\":\"" << jsonEscape(image.identity)
            << "\",\"format\":\"" << md::binaryFormatName(image.target.format)
            << "\",\"platform\":\"" << md::platformName(image.target.platform)
            << "\",\"architecture\":\""
            << md::architectureName(image.target.architecture) << "\",";
  printBuildJson(image.build);
  std::cout << ",\"dependencies\":[";
  for (std::size_t index = 0; index < image.dependencies.size(); ++index) {
    if (index != 0U)
      std::cout << ',';
    const auto &dependency = image.dependencies[index];
    std::cout << "{\"name\":\"" << jsonEscape(dependency.name)
              << "\",\"weak\":" << (dependency.weak ? "true" : "false") << '}';
  }
  std::cout << "],\"imports\":[";
  for (std::size_t index = 0; index < image.imports.size(); ++index) {
    if (index != 0U)
      std::cout << ',';
    const auto &symbol = image.imports[index];
    std::cout << "{\"name\":\"" << jsonEscape(symbol.name)
              << "\",\"provider\":\"" << jsonEscape(symbol.provider)
              << "\",\"weak\":" << (symbol.weak ? "true" : "false")
              << ",\"references\":" << symbol.referenceCount
              << ",\"runtimeHits\":" << symbol.runtimeHits << '}';
  }
  std::cout << "],\"exports\":[";
  for (std::size_t index = 0; index < image.exports.size(); ++index) {
    if (index != 0U) std::cout << ',';
    std::cout << '"' << jsonEscape(image.exports[index].name) << '"';
  }
  std::cout << "],\"references\":[";
  for (std::size_t index = 0; index < image.references.size(); ++index) {
    if (index != 0U) std::cout << ',';
    const auto& edge = image.references[index];
    std::cout << "{\"from\":\"" << jsonEscape(edge.from)
              << "\",\"to\":\"" << jsonEscape(edge.to)
              << "\",\"kind\":\"" << md::referenceKindName(edge.kind)
              << "\",\"count\":" << edge.count
              << ",\"dynamicDispatch\":" << (edge.dynamicDispatch ? "true" : "false") << '}';
  }
  std::cout << "],\"typeRelations\":[";
  for (std::size_t index = 0; index < image.typeRelations.size(); ++index) {
    if (index != 0U) std::cout << ',';
    const auto& relation = image.typeRelations[index];
    std::cout << "{\"type\":\"" << jsonEscape(relation.type)
              << "\",\"supertype\":\"" << jsonEscape(relation.supertype)
              << "\",\"interface\":" << (relation.interfaceRelation ? "true" : "false") << '}';
  }
  std::cout << "],\"instantiatedTypes\":[";
  for (std::size_t index = 0; index < image.instantiatedTypes.size(); ++index) {
    if (index != 0U) std::cout << ',';
    std::cout << '"' << jsonEscape(image.instantiatedTypes[index]) << '"';
  }
  std::cout << "]}";
}

void printReportJson(const md::InspectionReport &report) {
  std::cout << "{\"backend\":\"" << jsonEscape(report.backend)
            << "\",\"root\":\"" << jsonEscape(report.root.string())
            << "\",\"images\":[";
  for (std::size_t index = 0; index < report.images.size(); ++index) {
    if (index != 0U)
      std::cout << ',';
    printImageJson(report.images[index]);
  }
  std::cout << "],\"failures\":[";
  for (std::size_t index = 0; index < report.failures.size(); ++index) {
    if (index != 0U)
      std::cout << ',';
    const auto &failure = report.failures[index];
    std::cout << "{\"path\":\"" << jsonEscape(failure.path.string())
              << "\",\"message\":\"" << jsonEscape(failure.message) << "\"}";
  }
  std::cout << "],\"inputs\":[";
  for (std::size_t index = 0; index < report.inputs.size(); ++index) {
    if (index != 0U) std::cout << ',';
    const auto& input = report.inputs[index];
    std::cout << "{\"path\":\"" << jsonEscape(input.path.string())
              << "\",\"kind\":\""
              << (input.kind == md::InputObservationKind::File ? "file" : "missing-file")
              << "\"}";
  }
  std::cout << "]}\n";
}
void printBuildText(const md::BuildMetadata &build) {
  if (build.minimumOS)
    std::cout << " min-os=" << md::versionString(*build.minimumOS);
  if (build.sdk)
    std::cout << " sdk=" << md::versionString(*build.sdk);
  if (build.source)
    std::cout << " source=" << md::sourceVersionString(*build.source);
  for (const auto &tool : build.tools) {
    std::cout << ' ' << md::buildToolName(tool.identifier) << '='
              << md::versionString(tool.version);
  }
  if (build.variants.size() > 1U) {
    std::cout << " variants=" << build.variants.size();
    for (const auto &variant : build.variants)
      std::cout << " [platform=" << variant.platformIdentifier
                << " min=" << md::versionString(variant.minimumOS)
                << " sdk=" << md::versionString(variant.sdk) << ']';
  }
}

std::vector<md::RuntimeEvidence> loadRuntimeEvidence(const std::string& path) {
  std::ifstream input(path);
  if (!input) return {};
  std::vector<md::RuntimeEvidence> result;
  std::string line;
  while (std::getline(input, line)) {
    const auto first = line.find_first_not_of(" \t\r");
    if (first == std::string::npos || line[first] == '#') continue;
    line.erase(0, first);
    std::uint64_t hits = 1;
    const auto tab = line.find('\t');
    if (tab != std::string::npos && tab != 0) {
      const auto count = line.substr(0, tab);
      if (count.find_first_not_of("0123456789") == std::string::npos) {
        hits = static_cast<std::uint64_t>(std::stoull(count));
        line.erase(0, tab + 1);
      }
    }
    if (!line.empty()) result.push_back({line, hits});
  }
  return result;
}


void printPlanJson(const md::CombinedSummaryIndex& index) {
  std::cout << "{\"images\":[";
  for (std::size_t i = 0; i < index.images.size(); ++i) {
    if (i) std::cout << ',';
    const auto& image = index.images[i];
    std::cout << "{\"identity\":\"" << jsonEscape(image.identity)
              << "\",\"reachable\":" << (image.reachable ? "true" : "false")
              << ",\"depth\":";
    if (image.reachable) std::cout << image.depth; else std::cout << "null";
    std::cout << '}';
  }
  std::cout << "],\"demands\":[";
  for (std::size_t i = 0; i < index.demands.size(); ++i) {
    if (i) std::cout << ',';
    const auto& demand = index.demands[i];
    std::cout << "{\"symbol\":\"" << jsonEscape(demand.symbol)
              << "\",\"priority\":" << demand.priority
              << ",\"staticReferences\":" << demand.staticReferences
              << ",\"runtimeHits\":" << demand.runtimeHits
              << ",\"weakOnly\":" << (demand.weakOnly ? "true" : "false")
              << ",\"unresolved\":" << (demand.unresolved ? "true" : "false")
              << ",\"runtimeSupported\":" << (demand.runtimeSupported ? "true" : "false")
              << ",\"actionable\":" << (demand.actionable ? "true" : "false")
              << ",\"ambiguousProvider\":" << (demand.ambiguousProvider ? "true" : "false")
              << ",\"directlyReachableFromEntry\":" << (demand.directlyReachableFromEntry ? "true" : "false")
              << ",\"directEntryDepth\":";
    if (demand.directlyReachableFromEntry) std::cout << demand.directEntryDepth; else std::cout << "null";
    std::cout << ",\"reachableFromEntry\":" << (demand.reachableFromEntry ? "true" : "false")
              << ",\"entryDepth\":";
    if (demand.reachableFromEntry) std::cout << demand.entryDepth; else std::cout << "null";
    std::cout << ",\"family\":\"" << jsonEscape(demand.family)
              << "\",\"familyRuntimeHits\":" << demand.familyRuntimeHits
              << ",\"minimumDepth\":";
    if (demand.minimumDepth != static_cast<std::size_t>(-1)) std::cout << demand.minimumDepth; else std::cout << "null";
    std::cout << ",\"consumers\":[";
    for (std::size_t c = 0; c < demand.consumers.size(); ++c) { if (c) std::cout << ','; std::cout << '"' << jsonEscape(demand.consumers[c]) << '"'; }
    std::cout << "],\"declaredProviders\":[";
    for (std::size_t p = 0; p < demand.declaredProviders.size(); ++p) { if (p) std::cout << ','; std::cout << '"' << jsonEscape(demand.declaredProviders[p]) << '"'; }
    std::cout << "],\"providers\":[";
    for (std::size_t p = 0; p < demand.providers.size(); ++p) { if (p) std::cout << ','; std::cout << '"' << jsonEscape(demand.providers[p]) << '"'; }
    std::cout << "]}";
  }
  std::cout << "]}\n";
}

void printPlanText(const md::CombinedSummaryIndex& index) {
  std::size_t unresolved = 0, actionable = 0;
  for (const auto& demand : index.demands) { if (demand.unresolved) ++unresolved; if (demand.actionable) ++actionable; }
  std::cout << "images=" << index.images.size() << " demands=" << index.demands.size()
            << " unresolved=" << unresolved << " actionable=" << actionable << '\n';
  std::size_t shown = 0;
  for (const auto& demand : index.demands) {
    if (!demand.actionable) continue;
    std::cout << demand.priority << " refs=" << demand.staticReferences
              << " hits=" << demand.runtimeHits << " family-hits=" << demand.familyRuntimeHits
              << " direct=";
    if (demand.directlyReachableFromEntry) std::cout << demand.directEntryDepth; else std::cout << '-';
    std::cout << " cha=";
    if (demand.reachableFromEntry) std::cout << demand.entryDepth; else std::cout << '-';
    std::cout << " depth=";
    if (demand.minimumDepth != static_cast<std::size_t>(-1)) std::cout << demand.minimumDepth; else std::cout << '-';
    std::cout << ' ' << demand.symbol << '\n';
    if (++shown == 100) break;
  }
}

void printRefinementJson(const md::RefinementPlan& plan) {
  std::cout << "{\"traversedEdges\":" << plan.traversedEdges
            << ",\"truncated\":" << (plan.truncated ? "true" : "false")
            << ",\"nodes\":[";
  for (std::size_t i = 0; i < plan.nodes.size(); ++i) {
    if (i) std::cout << ',';
    const auto& node = plan.nodes[i];
    std::cout << "{\"symbol\":\"" << jsonEscape(node.symbol)
              << "\",\"distance\":" << node.distance
              << ",\"blocker\":" << (node.blocker ? "true" : "false")
              << ",\"upstream\":" << (node.upstream ? "true" : "false")
              << ",\"downstream\":" << (node.downstream ? "true" : "false")
              << ",\"contextPeer\":" << (node.contextPeer ? "true" : "false")
              << ",\"familyRelated\":" << (node.familyRelated ? "true" : "false")
              << ",\"actionable\":" << (node.actionable ? "true" : "false")
              << ",\"priority\":" << node.priority << '}';
  }
  std::cout << "],\"frontier\":[";
  for (std::size_t i = 0; i < plan.frontier.size(); ++i) {
    if (i) std::cout << ',';
    std::cout << '"' << jsonEscape(plan.frontier[i]) << '"';
  }
  std::cout << "]}\n";
}

void printRefinementText(const md::RefinementPlan& plan) {
  std::cout << "nodes=" << plan.nodes.size() << " frontier=" << plan.frontier.size()
            << " edges=" << plan.traversedEdges
            << " truncated=" << (plan.truncated ? "yes" : "no") << '\n';
  for (const auto& node : plan.nodes) {
    std::cout << (node.blocker ? "BLOCK " : "      ") << "d=" << node.distance
              << (node.upstream ? " up" : "") << (node.downstream ? " down" : "")
              << (node.contextPeer ? " peer" : "")
              << (node.familyRelated ? " family" : "")
              << (node.actionable ? " actionable" : "")
              << " p=" << node.priority << ' ' << node.symbol << '\n';
  }
  if (!plan.frontier.empty()) {
    std::cout << "frontier:\n";
    for (const auto& symbol : plan.frontier) std::cout << "  " << symbol << '\n';
  }
}

void printImpactJson(const md::ImpactPlan& plan) {
  std::cout << "{\"traversedEdges\":" << plan.traversedEdges
            << ",\"actionableSymbols\":" << plan.actionableSymbols
            << ",\"truncated\":" << (plan.truncated ? "true" : "false")
            << ",\"nodes\":[";
  for (std::size_t i = 0; i < plan.nodes.size(); ++i) {
    if (i) std::cout << ',';
    const auto& node = plan.nodes[i];
    std::cout << "{\"symbol\":\"" << jsonEscape(node.symbol)
              << "\",\"distance\":" << node.distance
              << ",\"staticReferences\":" << node.staticReferences
              << ",\"actionable\":" << (node.actionable ? "true" : "false")
              << ",\"priority\":" << node.priority << '}';
  }
  std::cout << "],\"consumers\":[";
  for (std::size_t i = 0; i < plan.consumers.size(); ++i) {
    if (i) std::cout << ',';
    std::cout << '"' << jsonEscape(plan.consumers[i]) << '"';
  }
  std::cout << "]}\n";
}

void printImpactText(const md::ImpactPlan& plan) {
  std::cout << "nodes=" << plan.nodes.size()
            << " actionable=" << plan.actionableSymbols
            << " consumers=" << plan.consumers.size()
            << " edges=" << plan.traversedEdges
            << " truncated=" << (plan.truncated ? "yes" : "no") << '\n';
  for (const auto& node : plan.nodes) {
    std::cout << "d=" << node.distance
              << (node.actionable ? " actionable" : "")
              << " refs=" << node.staticReferences
              << " p=" << node.priority << ' ' << node.symbol << '\n';
  }
  if (!plan.consumers.empty()) {
    std::cout << "consumers:\n";
    for (const auto& consumer : plan.consumers) std::cout << "  " << consumer << '\n';
  }
}

void printWhyJson(const md::WhyPlan& plan) {
  std::cout << "{\"target\":\"" << jsonEscape(plan.target)
            << "\",\"found\":" << (plan.found ? "true" : "false")
            << ",\"actionable\":" << (plan.actionable ? "true" : "false")
            << ",\"staticReferences\":" << plan.staticReferences
            << ",\"traversedEdges\":" << plan.traversedEdges
            << ",\"truncated\":" << (plan.truncated ? "true" : "false")
            << ",\"path\":[";
  for (std::size_t i = 0; i < plan.path.size(); ++i) {
    if (i) std::cout << ',';
    std::cout << '"' << jsonEscape(plan.path[i]) << '"';
  }
  std::cout << "],\"consumers\":[";
  for (std::size_t i = 0; i < plan.consumers.size(); ++i) {
    if (i) std::cout << ',';
    std::cout << '"' << jsonEscape(plan.consumers[i]) << '"';
  }
  std::cout << "]}\n";
}

void printWhyText(const md::WhyPlan& plan) {
  std::cout << "target=" << plan.target
            << " found=" << (plan.found ? "yes" : "no")
            << " actionable=" << (plan.actionable ? "yes" : "no")
            << " refs=" << plan.staticReferences
            << " edges=" << plan.traversedEdges
            << " truncated=" << (plan.truncated ? "yes" : "no") << '\n';
  if (!plan.path.empty()) {
    std::cout << "path:\n";
    for (std::size_t i = 0; i < plan.path.size(); ++i)
      std::cout << "  " << i << ": " << plan.path[i] << '\n';
  }
  if (!plan.consumers.empty()) {
    std::cout << "consumers:\n";
    for (const auto& consumer : plan.consumers) std::cout << "  " << consumer << '\n';
  }
}

void printLeverageJson(const md::LeveragePlan& plan) {
  std::cout << "{\"graphSymbols\":" << plan.graphSymbols
            << ",\"graphEdges\":" << plan.graphEdges
            << ",\"components\":" << plan.components
            << ",\"rerankedCandidates\":" << plan.rerankedCandidates
            << ",\"candidates\":[";
  for (std::size_t i = 0; i < plan.candidates.size(); ++i) {
    if (i) std::cout << ',';
    const auto& c = plan.candidates[i];
    std::cout << "{\"symbol\":\"" << jsonEscape(c.symbol)
              << "\",\"family\":\"" << jsonEscape(c.family)
              << "\",\"componentSize\":" << c.componentSize
              << ",\"directCallers\":" << c.directCallers
              << ",\"affectedSymbols\":" << c.affectedSymbols
              << ",\"actionableAffected\":" << c.actionableAffected
              << ",\"consumerImages\":" << c.consumerImages
              << ",\"traversedEdges\":" << c.traversedEdges
              << ",\"staticReferences\":" << c.staticReferences
              << ",\"runtimeHits\":" << c.runtimeHits
              << ",\"priority\":" << c.priority
              << ",\"score\":" << c.score
              << ",\"truncated\":" << (c.truncated ? "true" : "false") << '}';
  }
  std::cout << "]}\n";
}

void printLeverageText(const md::LeveragePlan& plan) {
  std::cout << "graph-symbols=" << plan.graphSymbols
            << " graph-edges=" << plan.graphEdges
            << " scc=" << plan.components
            << " reranked=" << plan.rerankedCandidates
            << " candidates=" << plan.candidates.size() << '\n';
  for (const auto& c : plan.candidates) {
    std::cout << c.score << " affected=" << c.affectedSymbols
              << " actionable=" << c.actionableAffected
              << " consumers=" << c.consumerImages
              << " callers=" << c.directCallers
              << " scc-size=" << c.componentSize
              << " refs=" << c.staticReferences
              << " hits=" << c.runtimeHits
              << " edges=" << c.traversedEdges
              << (c.truncated ? " truncated" : "")
              << ' ' << c.symbol << '\n';
  }
}

void printCriticalJson(const md::CriticalPlan& plan) {
  std::cout << "{\"reachableSymbols\":" << plan.reachableSymbols
            << ",\"graphEdges\":" << plan.graphEdges
            << ",\"iterations\":" << plan.iterations
            << ",\"candidates\":[";
  for (std::size_t i = 0; i < plan.candidates.size(); ++i) {
    if (i) std::cout << ',';
    const auto& c = plan.candidates[i];
    std::cout << "{\"symbol\":\"" << jsonEscape(c.symbol)
              << "\",\"immediateDominator\":\"" << jsonEscape(c.immediateDominator)
              << "\",\"dominatedSymbols\":" << c.dominatedSymbols
              << ",\"actionableDominated\":" << c.actionableDominated
              << ",\"staticReferences\":" << c.staticReferences
              << ",\"runtimeHits\":" << c.runtimeHits
              << ",\"priority\":" << c.priority
              << ",\"score\":" << c.score
              << ",\"actionable\":" << (c.actionable ? "true" : "false") << '}';
  }
  std::cout << "]}\n";
}

void printCriticalText(const md::CriticalPlan& plan) {
  std::cout << "reachable=" << plan.reachableSymbols
            << " graph-edges=" << plan.graphEdges
            << " iterations=" << plan.iterations
            << " candidates=" << plan.candidates.size() << '\n';
  for (const auto& c : plan.candidates) {
    std::cout << c.score
              << " dominated=" << c.dominatedSymbols
              << " actionable=" << c.actionableDominated
              << " refs=" << c.staticReferences
              << " hits=" << c.runtimeHits
              << (c.actionable ? " actionable" : "");
    if (!c.immediateDominator.empty()) std::cout << " idom=" << c.immediateDominator;
    std::cout << ' ' << c.symbol << '\n';
  }
}

void printDonorJson(const md::DonorPlan& plan, bool trailingNewline = true) {
  std::cout << "{\"symbol\":\"" << jsonEscape(plan.symbol)
            << "\",\"corpusImages\":" << plan.corpusImages
            << ",\"postingsVisited\":" << plan.postingsVisited
            << ",\"consumers\":[";
  for (std::size_t i = 0; i < plan.consumers.size(); ++i) {
    if (i) std::cout << ',';
    std::cout << '"' << jsonEscape(plan.consumers[i]) << '"';
  }
  std::cout << "],\"queryAPI\":[";
  for (std::size_t i = 0; i < plan.queryAPI.size(); ++i) {
    if (i) std::cout << ',';
    std::cout << '"' << jsonEscape(plan.queryAPI[i]) << '"';
  }
  std::cout << "],\"candidates\":[";
  for (std::size_t i = 0; i < plan.candidates.size(); ++i) {
    if (i) std::cout << ',';
    const auto& c = plan.candidates[i];
    std::cout << "{\"artifact\":\"" << jsonEscape(c.artifact)
              << "\",\"image\":\"" << jsonEscape(c.image)
              << "\",\"path\":\"" << jsonEscape(c.path.string())
              << "\",\"exactSymbol\":" << (c.exactSymbol ? "true" : "false")
              << ",\"normalizedSymbol\":" << (c.normalizedSymbol ? "true" : "false")
              << ",\"sharedAPI\":" << c.sharedAPI
              << ",\"candidateAPI\":" << c.candidateAPI
              << ",\"weightedOverlap\":" << c.weightedOverlap
              << ",\"jaccard\":" << c.jaccard
              << ",\"score\":" << c.score << ",\"matchedSymbols\":[";
    for (std::size_t j = 0; j < c.matchedSymbols.size(); ++j) {
      if (j) std::cout << ',';
      std::cout << '"' << jsonEscape(c.matchedSymbols[j]) << '"';
    }
    std::cout << "]}";
  }
  std::cout << "]}";
  if (trailingNewline) std::cout << '\n';
}

void printDonorText(const md::DonorPlan& plan) {
  std::cout << "symbol=" << plan.symbol
            << " consumers=" << plan.consumers.size()
            << " query-api=" << plan.queryAPI.size()
            << " corpus-images=" << plan.corpusImages
            << " postings=" << plan.postingsVisited
            << " candidates=" << plan.candidates.size() << '\n';
  for (const auto& c : plan.candidates) {
    std::cout << c.score
              << " shared=" << c.sharedAPI << '/' << c.candidateAPI
              << " jaccard=" << c.jaccard
              << " weighted=" << c.weightedOverlap
              << (c.exactSymbol ? " exact" : c.normalizedSymbol ? " normalized" : "")
              << " artifact=" << c.artifact
              << " image=" << c.image
              << " path=" << c.path.string() << '\n';
    if (!c.matchedSymbols.empty()) {
      std::cout << "  matched:";
      for (const auto& matched : c.matchedSymbols) std::cout << ' ' << matched;
      std::cout << '\n';
    }
  }
}

std::string_view donorCoverageCostModelName(md::DonorCoverageCostModel model) {
  switch (model) {
    case md::DonorCoverageCostModel::Uniform: return "uniform";
    case md::DonorCoverageCostModel::ApiSurface: return "api";
    case md::DonorCoverageCostModel::BinarySize: return "size";
  }
  return "unknown";
}

std::string_view donorCoverageCostUnit(md::DonorCoverageCostModel model) {
  switch (model) {
    case md::DonorCoverageCostModel::Uniform: return "donors";
    case md::DonorCoverageCostModel::ApiSurface: return "api";
    case md::DonorCoverageCostModel::BinarySize: return "MiB";
  }
  return "unknown";
}

void printDonorCoverageJson(const md::DonorCoveragePlan& plan) {
  const double coverage = plan.totalWeight == 0.0 ? 0.0 : plan.coveredWeight / plan.totalWeight;
  std::cout << "{\"costModel\":\"" << donorCoverageCostModelName(plan.costModel)
            << "\",\"costUnit\":\"" << donorCoverageCostUnit(plan.costModel)
            << "\",\"demandSymbols\":" << plan.demandSymbols
            << ",\"coveredSymbols\":" << plan.coveredSymbols
            << ",\"corpusImages\":" << plan.corpusImages
            << ",\"totalWeight\":" << plan.totalWeight
            << ",\"coveredWeight\":" << plan.coveredWeight
            << ",\"totalCost\":" << plan.totalCost
            << ",\"costBudgetExhausted\":" << (plan.costBudgetExhausted ? "true" : "false")
            << ",\"coverage\":" << coverage
            << ",\"selections\":[";
  for (std::size_t i = 0; i < plan.selections.size(); ++i) {
    if (i) std::cout << ',';
    const auto& c = plan.selections[i];
    std::cout << "{\"artifact\":\"" << jsonEscape(c.artifact)
              << "\",\"image\":\"" << jsonEscape(c.image)
              << "\",\"path\":\"" << jsonEscape(c.path.string())
              << "\",\"newlyCovered\":" << c.newlyCovered
              << ",\"newlyCoveredWeight\":" << c.newlyCoveredWeight
              << ",\"estimatedCost\":" << c.estimatedCost
              << ",\"efficiency\":" << c.efficiency
              << ",\"cumulativeCost\":" << c.cumulativeCost
              << ",\"cumulativeCoverage\":" << c.cumulativeCoverage
              << ",\"symbols\":[";
    for (std::size_t j = 0; j < c.newlyCoveredSymbols.size(); ++j) {
      if (j) std::cout << ',';
      std::cout << '"' << jsonEscape(c.newlyCoveredSymbols[j]) << '"';
    }
    std::cout << "]}";
  }
  std::cout << "],\"uncoveredSymbols\":[";
  for (std::size_t i = 0; i < plan.uncoveredSymbols.size(); ++i) {
    if (i) std::cout << ',';
    std::cout << '"' << jsonEscape(plan.uncoveredSymbols[i]) << '"';
  }
  std::cout << "]}\n";
}

void printDonorCoverageText(const md::DonorCoveragePlan& plan) {
  const double coverage = plan.totalWeight == 0.0 ? 0.0 : plan.coveredWeight / plan.totalWeight;
  std::cout << "cost-model=" << donorCoverageCostModelName(plan.costModel)
            << " cost-unit=" << donorCoverageCostUnit(plan.costModel)
            << " demands=" << plan.demandSymbols
            << " covered=" << plan.coveredSymbols
            << " corpus-images=" << plan.corpusImages
            << " donors=" << plan.selections.size()
            << " cost=" << plan.totalCost
            << " budget-exhausted=" << (plan.costBudgetExhausted ? "yes" : "no")
            << " coverage=" << coverage << '\n';
  for (std::size_t i = 0; i < plan.selections.size(); ++i) {
    const auto& c = plan.selections[i];
    std::cout << (i + 1U) << ". gain=" << c.newlyCoveredWeight
              << " cost=" << c.estimatedCost
              << " efficiency=" << c.efficiency
              << " cumulative-cost=" << c.cumulativeCost
              << " new=" << c.newlyCovered
              << " cumulative=" << c.cumulativeCoverage
              << " artifact=" << c.artifact
              << " image=" << c.image
              << " path=" << c.path.string() << '\n';
    if (!c.newlyCoveredSymbols.empty()) {
      std::cout << "  covers:";
      for (const auto& token : c.newlyCoveredSymbols) std::cout << ' ' << token;
      std::cout << '\n';
    }
  }
  if (!plan.uncoveredSymbols.empty()) {
    std::cout << "uncovered:";
    for (const auto& token : plan.uncoveredSymbols) std::cout << ' ' << token;
    std::cout << '\n';
  }
}

void printDonorContractCoverageJson(const md::DonorContractCoveragePlan& plan) {
  const double coverage = plan.totalWeight == 0.0 ? 0.0 : plan.coveredWeight / plan.totalWeight;
  std::cout << "{\"costModel\":\"" << donorCoverageCostModelName(plan.costModel)
            << "\",\"costUnit\":\"" << donorCoverageCostUnit(plan.costModel)
            << "\",\"demandContracts\":" << plan.demandContracts
            << ",\"coveredContracts\":" << plan.coveredContracts
            << ",\"corpusImages\":" << plan.corpusImages
            << ",\"totalWeight\":" << plan.totalWeight
            << ",\"coveredWeight\":" << plan.coveredWeight
            << ",\"totalCost\":" << plan.totalCost
            << ",\"costBudgetExhausted\":" << (plan.costBudgetExhausted ? "true" : "false")
            << ",\"coverage\":" << coverage
            << ",\"selections\":[";
  for (std::size_t i = 0; i < plan.selections.size(); ++i) {
    if (i) std::cout << ',';
    const auto& c = plan.selections[i];
    std::cout << "{\"artifact\":\"" << jsonEscape(c.artifact)
              << "\",\"image\":\"" << jsonEscape(c.image)
              << "\",\"path\":\"" << jsonEscape(c.path.string())
              << "\",\"newlyCovered\":" << c.newlyCovered
              << ",\"newlyCoveredWeight\":" << c.newlyCoveredWeight
              << ",\"estimatedCost\":" << c.estimatedCost
              << ",\"efficiency\":" << c.efficiency
              << ",\"cumulativeCost\":" << c.cumulativeCost
              << ",\"cumulativeCoverage\":" << c.cumulativeCoverage
              << ",\"contracts\":[";
    for (std::size_t j = 0; j < c.newlyCoveredSymbols.size(); ++j) {
      if (j) std::cout << ',';
      std::cout << '"' << jsonEscape(c.newlyCoveredSymbols[j]) << '"';
    }
    std::cout << "]}";
  }
  std::cout << "],\"uncoveredContracts\":[";
  for (std::size_t i = 0; i < plan.uncoveredContracts.size(); ++i) {
    if (i) std::cout << ',';
    std::cout << '"' << jsonEscape(plan.uncoveredContracts[i]) << '"';
  }
  std::cout << "]}\n";
}

void printDonorContractCoverageText(const md::DonorContractCoveragePlan& plan) {
  const double coverage = plan.totalWeight == 0.0 ? 0.0 : plan.coveredWeight / plan.totalWeight;
  std::cout << "cost-model=" << donorCoverageCostModelName(plan.costModel)
            << " cost-unit=" << donorCoverageCostUnit(plan.costModel)
            << " contracts=" << plan.demandContracts
            << " covered=" << plan.coveredContracts
            << " corpus-images=" << plan.corpusImages
            << " donors=" << plan.selections.size()
            << " cost=" << plan.totalCost
            << " budget-exhausted=" << (plan.costBudgetExhausted ? "yes" : "no")
            << " coverage=" << coverage << '\n';
  for (std::size_t i = 0; i < plan.selections.size(); ++i) {
    const auto& c = plan.selections[i];
    std::cout << (i + 1U) << ". gain=" << c.newlyCoveredWeight
              << " cost=" << c.estimatedCost
              << " efficiency=" << c.efficiency
              << " cumulative-cost=" << c.cumulativeCost
              << " new=" << c.newlyCovered
              << " cumulative=" << c.cumulativeCoverage
              << " artifact=" << c.artifact
              << " image=" << c.image
              << " path=" << c.path.string() << '\n';
    if (!c.newlyCoveredSymbols.empty()) {
      std::cout << "  contracts:";
      for (const auto& token : c.newlyCoveredSymbols) std::cout << ' ' << token;
      std::cout << '\n';
    }
  }
  if (!plan.uncoveredContracts.empty()) {
    std::cout << "uncovered-contracts:";
    for (const auto& token : plan.uncoveredContracts) std::cout << ' ' << token;
    std::cout << '\n';
  }
}

void printGapClustersJson(const md::GapClusterPlan& plan) {
  std::cout << "{\"totalSymbols\":" << plan.totalSymbols
            << ",\"totalClusters\":" << plan.totalClusters
            << ",\"unresolvedClusters\":" << plan.unresolvedClusters
            << ",\"donorBackedClusters\":" << plan.donorBackedClusters
            << ",\"totalWeight\":" << plan.totalWeight
            << ",\"clusters\":[";
  for (std::size_t i = 0; i < plan.clusters.size(); ++i) {
    if (i) std::cout << ',';
    const auto& c = plan.clusters[i];
    std::cout << "{\"contract\":\"" << jsonEscape(c.contract)
              << "\",\"symbolCount\":" << c.symbolCount
              << ",\"weakSymbols\":" << c.weakSymbols
              << ",\"donorImages\":" << c.donorImages
              << ",\"staticReferences\":" << c.staticReferences
              << ",\"runtimeHits\":" << c.runtimeHits
              << ",\"weight\":" << c.weight
              << ",\"providerKnown\":" << (c.providerKnown ? "true" : "false")
              << ",\"unresolved\":" << (c.unresolved ? "true" : "false")
              << ",\"consumers\":[";
    for (std::size_t j = 0; j < c.consumers.size(); ++j) {
      if (j) std::cout << ',';
      std::cout << '"' << jsonEscape(c.consumers[j]) << '"';
    }
    std::cout << "],\"sampleSymbols\":[";
    for (std::size_t j = 0; j < c.sampleSymbols.size(); ++j) {
      if (j) std::cout << ',';
      std::cout << '"' << jsonEscape(c.sampleSymbols[j]) << '"';
    }
    std::cout << "]}";
  }
  std::cout << "]}\n";
}

void printGapClustersText(const md::GapClusterPlan& plan) {
  std::cout << "symbols=" << plan.totalSymbols
            << " clusters=" << plan.totalClusters
            << " unresolved=" << plan.unresolvedClusters
            << " donor-backed=" << plan.donorBackedClusters
            << " weight=" << plan.totalWeight << '\n';
  for (std::size_t i = 0; i < plan.clusters.size(); ++i) {
    const auto& c = plan.clusters[i];
    std::cout << (i + 1U) << ". weight=" << c.weight
              << " symbols=" << c.symbolCount
              << " refs=" << c.staticReferences
              << " runtime=" << c.runtimeHits
              << " donors=" << c.donorImages
              << (c.providerKnown ? " provider-known" : "")
              << (c.unresolved ? " unresolved" : "")
              << " contract=" << c.contract << '\n';
    if (!c.sampleSymbols.empty()) {
      std::cout << "  sample:";
      for (const auto& symbol : c.sampleSymbols) std::cout << ' ' << symbol;
      std::cout << '\n';
    }
  }
}

void printDeltaJson(const md::IncrementalDelta& delta) {
  std::cout << "{\"changedSymbols\":[";
  for (std::size_t i = 0; i < delta.changedSymbols.size(); ++i) {
    if (i) std::cout << ',';
    std::cout << '"' << jsonEscape(delta.changedSymbols[i]) << '"';
  }
  std::cout << "],\"changedFamilies\":[";
  for (std::size_t i = 0; i < delta.changedFamilies.size(); ++i) {
    if (i) std::cout << ',';
    std::cout << '"' << jsonEscape(delta.changedFamilies[i]) << '"';
  }
  const auto& impact = delta.impact;
  std::cout << "],\"impact\":{\"traversedEdges\":" << impact.traversedEdges
            << ",\"actionableSymbols\":" << impact.actionableSymbols
            << ",\"truncated\":" << (impact.truncated ? "true" : "false")
            << ",\"nodes\":[";
  for (std::size_t i = 0; i < impact.nodes.size(); ++i) {
    if (i) std::cout << ',';
    const auto& node = impact.nodes[i];
    std::cout << "{\"symbol\":\"" << jsonEscape(node.symbol)
              << "\",\"distance\":" << node.distance
              << ",\"staticReferences\":" << node.staticReferences
              << ",\"actionable\":" << (node.actionable ? "true" : "false")
              << ",\"priority\":" << node.priority << '}';
  }
  std::cout << "],\"consumers\":[";
  for (std::size_t i = 0; i < impact.consumers.size(); ++i) {
    if (i) std::cout << ',';
    std::cout << '"' << jsonEscape(impact.consumers[i]) << '"';
  }
  std::cout << "]}}\n";
}

void printDeltaText(const md::IncrementalDelta& delta) {
  std::cout << "changed=" << delta.changedSymbols.size()
            << " families=" << delta.changedFamilies.size()
            << " affected=" << delta.impact.nodes.size()
            << " actionable=" << delta.impact.actionableSymbols
            << " consumers=" << delta.impact.consumers.size()
            << " edges=" << delta.impact.traversedEdges
            << " truncated=" << (delta.impact.truncated ? "yes" : "no") << '\n';
  if (!delta.changedSymbols.empty()) {
    std::cout << "changed symbols:\n";
    for (const auto& symbol : delta.changedSymbols) std::cout << "  " << symbol << '\n';
  }
  if (!delta.changedFamilies.empty()) {
    std::cout << "changed families:\n";
    for (const auto& family : delta.changedFamilies) std::cout << "  " << family << '\n';
  }
  for (const auto& node : delta.impact.nodes) {
    std::cout << "d=" << node.distance
              << (node.actionable ? " actionable" : "")
              << " refs=" << node.staticReferences
              << " p=" << node.priority << ' ' << node.symbol << '\n';
  }
}

void printPrewarmJson(const md::PrewarmPlan& plan, std::size_t warmedImages) {
  std::cout << "{\"totalRuntimeHits\":" << plan.totalRuntimeHits
            << ",\"selectedRuntimeHits\":" << plan.selectedRuntimeHits
            << ",\"warmedImages\":" << warmedImages
            << ",\"hotSymbols\":[";
  for (std::size_t i = 0; i < plan.hotSymbols.size(); ++i) {
    if (i) std::cout << ',';
    std::cout << '"' << jsonEscape(plan.hotSymbols[i]) << '"';
  }
  std::cout << "],\"images\":[";
  for (std::size_t i = 0; i < plan.images.size(); ++i) {
    if (i) std::cout << ',';
    const auto& image = plan.images[i];
    std::cout << "{\"identity\":\"" << jsonEscape(image.identity)
              << "\",\"path\":\"" << jsonEscape(image.path.string())
              << "\",\"architecture\":\"" << md::architectureName(image.architecture)
              << "\",\"runtimeHits\":" << image.runtimeHits
              << ",\"staticReferences\":" << image.staticReferences
              << ",\"estimatedBytes\":" << image.estimatedBytes
              << ",\"score\":" << image.score
              << ",\"symbols\":[";
    for (std::size_t j = 0; j < image.symbols.size(); ++j) {
      if (j) std::cout << ',';
      std::cout << '"' << jsonEscape(image.symbols[j]) << '"';
    }
    std::cout << "]}";
  }
  std::cout << "]}\n";
}

void printPrewarmText(const md::PrewarmPlan& plan, std::size_t warmedImages) {
  const double coverage = plan.totalRuntimeHits == 0U ? 0.0
      : 100.0 * static_cast<double>(plan.selectedRuntimeHits) /
            static_cast<double>(plan.totalRuntimeHits);
  std::cout << "hot-symbols=" << plan.hotSymbols.size()
            << " images=" << plan.images.size()
            << " warmed=" << warmedImages
            << " hits=" << plan.selectedRuntimeHits << '/' << plan.totalRuntimeHits
            << " coverage=" << coverage << "%\n";
  for (const auto& image : plan.images) {
    std::cout << image.score << " hits=" << image.runtimeHits
              << " refs=" << image.staticReferences
              << " bytes=" << image.estimatedBytes
              << " symbols=" << image.symbols.size()
              << " arch=" << md::architectureName(image.architecture)
              << ' ' << image.identity << " [" << image.path.string() << "]\n";
  }
}

std::filesystem::path defaultCacheDirectory() {
    if (const char* value = std::getenv("MOSAIC_DEPS_CACHE"); value != nullptr && *value != '\0')
        return value;
#if defined(_WIN32)
    if (const char* value = std::getenv("LOCALAPPDATA"); value != nullptr && *value != '\0')
        return std::filesystem::path(value) / "Mosaic" / "dependency-cache";
#else
    if (const char* value = std::getenv("XDG_CACHE_HOME"); value != nullptr && *value != '\0')
        return std::filesystem::path(value) / "mosaic" / "dependency";
    if (const char* value = std::getenv("HOME"); value != nullptr && *value != '\0')
        return std::filesystem::path(value) / ".cache" / "mosaic" / "dependency";
#endif
    return std::filesystem::temp_directory_path() / "mosaic-dependency-cache";
}

mosaic::core::Status inspectArtifact(md::Engine& engine, const std::filesystem::path& artifact,
                                     bool useCache, const std::filesystem::path& cacheDirectory,
                                     std::size_t maximumParallelism, std::uint64_t maximumWorkingSetBytes,
                                     md::InspectionReport& report, md::SummaryCacheStats& stats) {
    md::InspectionRequest request{artifact};
    request.maximumParallelism = maximumParallelism;
    request.maximumWorkingSetBytes = maximumWorkingSetBytes;
    if (!useCache) return engine.inspect(request, report);
    md::SummaryCache cache(cacheDirectory);
    bool hit = false;
    const auto cacheStatus = cache.load(artifact, report, hit, &stats);
    if (cacheStatus && hit) return mosaic::core::Status::ok();
    request.incrementalCacheDirectory = cacheDirectory;
    request.cacheStats = &stats;
    auto status = engine.inspect(request, report);
    if (!status) return status;
    (void)cache.store(artifact, report, &stats);
    md::SummaryCachePolicy policy;
    (void)cache.pruneIfNeeded(policy, 20U * 60U, &stats);
    return status;
}

void printCacheStats(const md::SummaryCacheStats& stats, const std::filesystem::path& directory) {
    std::cerr << "dependency-cache path=" << directory.string()
              << " hits=" << stats.hits << " misses=" << stats.misses
              << " stores=" << stats.stores
              << " analysis-hits=" << stats.analysisHits
              << " analysis-misses=" << stats.analysisMisses
              << " analysis-stores=" << stats.analysisStores
              << " state-hits=" << stats.stateHits
              << " state-misses=" << stats.stateMisses
              << " state-stores=" << stats.stateStores
              << " semantic-state-hits=" << stats.semanticStateHits
              << " semantic-state-misses=" << stats.semanticStateMisses
              << " semantic-state-stores=" << stats.semanticStateStores
              << " graph-hits=" << stats.graphHits
              << " graph-misses=" << stats.graphMisses
              << " graph-stores=" << stats.graphStores
              << " image-hits=" << stats.imageHits
              << " image-misses=" << stats.imageMisses
              << " image-stores=" << stats.imageStores
              << " donor-index-hits=" << stats.donorIndexHits
              << " donor-index-misses=" << stats.donorIndexMisses
              << " donor-index-stores=" << stats.donorIndexStores
              << " donor-shard-hits=" << stats.donorShardHits
              << " donor-shard-misses=" << stats.donorShardMisses
              << " donor-shard-stores=" << stats.donorShardStores
              << " fingerprint-metadata-hits=" << stats.fingerprintMetadataHits
              << " fingerprint-hint-hits=" << stats.fingerprintHintHits
              << " fingerprint-hint-misses=" << stats.fingerprintHintMisses
              << " fingerprint-hashes=" << stats.fingerprintHashes
              << " fingerprint-bytes=" << stats.fingerprintBytes
              << " input-validation-hits=" << stats.inputValidationHits
              << " input-validation-misses=" << stats.inputValidationMisses
              << " working-set-waits=" << stats.workingSetWaits
              << " peak-working-set-bytes=" << stats.peakWorkingSetBytes
              << " pruned=" << stats.prunedEntries
              << " pruned-bytes=" << stats.prunedBytes << '\n';
}

std::string analysisQueryKey(std::span<const std::string> entryPoints, bool rapidTypeAnalysis,
                             md::InspectionDetail detail) {
    std::vector<std::string> normalized(entryPoints.begin(), entryPoints.end());
    std::sort(normalized.begin(), normalized.end());
    normalized.erase(std::unique(normalized.begin(), normalized.end()), normalized.end());
    std::ostringstream key;
    const char* projection = detail == md::InspectionDetail::Full ? "full"
                             : detail == md::InspectionDetail::Reachability ? "reach"
                             : "summary";
    key << "mosaic-reachability-v5;rta=" << (rapidTypeAnalysis ? 1 : 0)
        << ";projection=" << projection;
    for (const auto& entry : normalized) key << "\nentry=" << entry;
    return key.str();
}

struct PlanningBase {
    md::IncrementalDemandState state;
};

mosaic::core::Status loadOrBuildPlanningBase(md::Engine& engine,
                                             const std::filesystem::path& artifact,
                                             std::span<const std::string> entryPoints,
                                             bool rapidTypeAnalysis,
                                             md::InspectionDetail detail,
                                             bool useCache,
                                             const std::filesystem::path& cacheDirectory,
                                             std::size_t maximumParallelism,
                                             std::uint64_t maximumWorkingSetBytes,
                                             md::SummaryCacheStats& stats,
                                             PlanningBase& out) {
    out = {};
    const auto queryKey = analysisQueryKey(entryPoints, rapidTypeAnalysis, detail);
    std::string artifactKey;
    md::SummaryCache cache(cacheDirectory);

    if (useCache) {
        bool metadataHit = false;
        auto status = cache.resolveContentKey(artifact, artifactKey, metadataHit, &stats);
        if (!status) return status;
        bool stateHit = false;
        status = cache.loadStateByKey(artifactKey, queryKey, out.state, stateHit, &stats);
        if (!status) return status;
        if (stateHit) return mosaic::core::Status::ok();
    }

    md::InspectionReport report;
    bool reportHit = false;
    mosaic::core::Status status = mosaic::core::Status::ok();
    if (useCache) {
        status = cache.loadByKey(artifactKey, report, reportHit, &stats);
        if (!status) return status;
    }
    if (!reportHit) {
        md::InspectionRequest request{artifact};
        request.materializeReferenceStrings = false;
        if (useCache) {
            request.incrementalCacheDirectory = cacheDirectory;
            request.cacheStats = &stats;
        }
        request.maximumParallelism = maximumParallelism;
        request.maximumWorkingSetBytes = maximumWorkingSetBytes;
        request.detail = detail;
        if (detail == md::InspectionDetail::Reachability)
            request.referenceRoots.assign(entryPoints.begin(), entryPoints.end());
        status = engine.inspect(request, report);
        if (!status) return status;
        if (useCache) {
            // Planning persists per-image summaries plus the input manifest; the
            // monolithic Full report duplicates the same reference graph and is
            // not part of the warm state path.
            (void)cache.storeInputsByKey(artifactKey, report, &stats);
        }
    }

    md::ProjectionKeys projections;
    status = md::buildProjectionKeys(report, projections);
    if (!status) return status;
    if (useCache) {
        bool semanticHit = false;
        status = cache.loadSemanticState(projections.planning, queryKey, out.state, semanticHit, &stats);
        if (!status) return status;
        if (semanticHit) {
            // Promote a semantically green state under the current content key
            // so the next invocation takes the zero-parse warm path.
            auto promotionStatus = cache.linkStateFromSemantic(projections.planning, artifactKey, queryKey, &stats);
            if (!promotionStatus)
                (void)cache.storeStateByKey(artifactKey, queryKey, out.state, &stats);
            md::SummaryCachePolicy policy;
            (void)cache.pruneIfNeeded(policy, 20U * 60U, &stats);
            return mosaic::core::Status::ok();
        }
    }

    status = md::initializeIncrementalDemandState(report, entryPoints,
                                                  std::span<const std::string>{},
                                                  rapidTypeAnalysis, out.state);
    if (!status) return status;
    if (useCache) {
        (void)cache.storeStateByKey(artifactKey, queryKey, out.state, &stats);
        auto semanticStoreStatus = cache.linkSemanticStateFromArtifact(artifactKey, projections.planning, queryKey, &stats);
        if (!semanticStoreStatus)
            (void)cache.storeSemanticState(projections.planning, queryKey, out.state, &stats);
        md::SummaryCachePolicy policy;
        (void)cache.pruneIfNeeded(policy, 20U * 60U, &stats);
    }
    return mosaic::core::Status::ok();
}

void applyDynamicPlanningFacts(md::IncrementalDemandState& state,
                               std::span<const std::string> supportedSymbols,
                               std::span<const md::RuntimeEvidence> evidence) {
    // Runtime evidence can introduce demand-only symbols that were absent from
    // the static artifact graph. Materialize those demands first so a support
    // catalog from the runtime can mark the same observed symbols non-actionable.
    (void)md::applyRuntimeEvidenceDeferred(state, evidence);
    (void)md::applySupportedSymbolsDeferred(state, supportedSymbols);
}

void printCorpusText(const md::CorpusPlan& plan) {
    std::cout << "actionable-symbols=" << plan.actionableSymbols
              << " families=" << plan.families.size()
              << " minimized-corpus=" << plan.minimizedArtifacts.size() << '\n';
    std::size_t shown = 0;
    for (const auto& family : plan.families) {
        std::cout << family.score << " apps=" << family.artifacts.size()
                  << " runtime-apps=" << family.runtimeObservedArtifacts
                  << " direct-apps=" << family.directlyReachableArtifacts
                  << " symbols=" << family.symbols.size()
                  << " refs=" << family.staticReferences << ' ' << family.family << '\n';
        if (++shown == 100) break;
    }
    if (!plan.minimizedArtifacts.empty()) {
        std::cout << "minimized corpus:\n";
        for (const auto& artifact : plan.minimizedArtifacts) std::cout << "  " << artifact << '\n';
    }
}

void printCorpusJson(const md::CorpusPlan& plan) {
    std::cout << "{\"actionableSymbols\":" << plan.actionableSymbols << ",\"families\":[";
    for (std::size_t i = 0; i < plan.families.size(); ++i) {
        if (i) std::cout << ',';
        const auto& family = plan.families[i];
        std::cout << "{\"family\":\"" << jsonEscape(family.family)
                  << "\",\"score\":" << family.score
                  << ",\"artifactCount\":" << family.artifacts.size()
                  << ",\"runtimeObservedArtifacts\":" << family.runtimeObservedArtifacts
                  << ",\"directlyReachableArtifacts\":" << family.directlyReachableArtifacts
                  << ",\"staticReferences\":" << family.staticReferences
                  << ",\"runtimeHits\":" << family.runtimeHits
                  << ",\"symbols\":[";
        for (std::size_t j = 0; j < family.symbols.size(); ++j) { if (j) std::cout << ','; std::cout << '"' << jsonEscape(family.symbols[j]) << '"'; }
        std::cout << "],\"artifacts\":[";
        for (std::size_t j = 0; j < family.artifacts.size(); ++j) { if (j) std::cout << ','; std::cout << '"' << jsonEscape(family.artifacts[j]) << '"'; }
        std::cout << "]}";
    }
    std::cout << "],\"minimizedArtifacts\":[";
    for (std::size_t i = 0; i < plan.minimizedArtifacts.size(); ++i) { if (i) std::cout << ','; std::cout << '"' << jsonEscape(plan.minimizedArtifacts[i]) << '"'; }
    std::cout << "]}\n";
}

void printReportText(const md::InspectionReport &report) {
  std::cout << "backend=" << report.backend
            << " images=" << report.images.size()
            << " inputs=" << report.inputs.size() << '\n';
  for (const auto &image : report.images) {
    std::cout << image.path.string()
              << " format=" << md::binaryFormatName(image.target.format)
              << " platform=" << md::platformName(image.target.platform)
              << " arch=" << md::architectureName(image.target.architecture)
              << " dependencies=" << image.dependencies.size()
              << " imports=" << image.imports.size()
              << " exports=" << image.exports.size();
    printBuildText(image.build);
    std::cout << '\n';
  }
}

void printUsage() {
  std::cerr << "usage: mosaic-deps inspect [--json] <artifact>\n"
               "       mosaic-deps plan [--json] [--trace FILE] [--entry SYMBOL] [--support FILE] [--rta] <artifact>\n"
               "       mosaic-deps refine [--json] --blocker SYMBOL [--blocker SYMBOL...] [--trace FILE] [--entry SYMBOL] [--support FILE] [--rta] [--depth N] [--budget N] [--cache DIR] <artifact>\n"
               "       mosaic-deps impact [--json] --symbol SYMBOL [--symbol SYMBOL...] [--trace FILE] [--support FILE] [--depth N] [--budget N] [--cache DIR] <artifact>\n"
               "       mosaic-deps why [--json] --entry SYMBOL [--entry SYMBOL...] --symbol SYMBOL [--depth N] [--budget N] [--cache DIR] <artifact>\n"
               "       mosaic-deps delta [--json] [--trace FILE] [--support FILE] [--depth N] [--budget N] [--cache DIR] <artifact>\n"
               "       mosaic-deps leverage [--json] [--trace FILE] [--support FILE] [--candidates N] [--rerank N] [--depth N] [--budget N] [--cache DIR] <artifact>\n"
               "       mosaic-deps critical [--json] --entry SYMBOL [--entry SYMBOL...] [--candidates N] [--budget N] [--cache DIR] <artifact>\n"
               "       mosaic-deps donors [--json] --symbol SYMBOL [--symbol SYMBOL...] [--candidates N] [--cache DIR] <subject> <donor> [donor...]\n"
               "       mosaic-deps donor-cover [--json] [--closure] [--contracts] [--cost uniform|api|size] [--cost-budget N] [--images N] [--coverage FRACTION] [--cache DIR] <subject> [donor...]\n"
               "       mosaic-deps gaps [--json] [--clusters N] [--cache DIR] <artifact>\n"
               "       mosaic-deps prewarm [--json] --trace FILE [--images N] [--budget N] [--coverage FRACTION] [--cache DIR] <artifact>\n"
               "       mosaic-deps corpus [--json] [--support FILE] [--cache DIR] <artifact> [artifact...]\n"
               "       common options: --no-cache --cache-stats --jobs N --memory-mib N\n"
               "       mosaic-deps backends\n";
}
} // namespace

int main(int argc, char **argv) {
  auto engine = md::makeDefaultEngine();
  if (argc == 2 && std::string_view(argv[1]) == "backends") {
    for (const auto &id : engine.backendIDs()) std::cout << id << '\n';
    return 0;
  }
  if (argc < 3) { printUsage(); return 2; }
  const std::string_view command = argv[1];
  if (command != "inspect" && command != "plan" && command != "refine" &&
      command != "impact" && command != "why" && command != "delta" && command != "leverage" && command != "critical" && command != "donors" && command != "donor-cover" && command != "gaps" && command != "prewarm" &&
      command != "corpus") {
    printUsage(); return 2;
  }

  bool json = false;
  bool useCache = true;
  bool showCacheStats = false;
  std::filesystem::path cacheDirectory = defaultCacheDirectory();
  std::vector<std::filesystem::path> artifacts;
  std::string tracePath;
  std::vector<std::string> entryPoints;
  std::vector<std::string> supportFiles;
  std::vector<std::string> blockers;
  std::vector<std::string> impactSymbols;
  bool rapidTypeAnalysis = false;
  bool donorClosure = false;
  bool donorContracts = false;
  md::DonorCoverageCostModel donorCostModel = md::DonorCoverageCostModel::Uniform;
  double donorCostBudget = 0.0;
  std::size_t refinementDepth = 4;
  std::size_t refinementBudget = command == "critical" ? 1000000U : 4096U;
  std::size_t prewarmImages = 8;
  double coverageTarget = command == "donor-cover" ? 1.0 : 0.95;
  std::size_t leverageCandidates = 20;
  std::size_t leverageRerank = 128;
  std::size_t gapClusters = 32;
  std::size_t maximumParallelism = 0;
  std::uint64_t maximumWorkingSetBytes = 0;
  for (int index = 2; index < argc; ++index) {
    const std::string_view arg = argv[index];
    if (arg == "--json" && !json) json = true;
    else if (arg == "--no-cache") useCache = false;
    else if (arg == "--cache-stats") showCacheStats = true;
    else if (arg == "--cache" && index + 1 < argc) cacheDirectory = argv[++index];
    else if (arg == "--jobs" && index + 1 < argc) maximumParallelism = static_cast<std::size_t>(std::stoull(argv[++index]));
    else if (arg == "--memory-mib" && index + 1 < argc) {
      const auto mib = std::stoull(argv[++index]);
      constexpr std::uint64_t kMiB = 1024ULL * 1024ULL;
      if (mib > std::numeric_limits<std::uint64_t>::max() / kMiB) {
        std::cerr << "mosaic-deps: --memory-mib is too large\n"; return 2;
      }
      maximumWorkingSetBytes = static_cast<std::uint64_t>(mib) * kMiB;
    }
    else if (arg == "--trace" && command != "inspect" && command != "corpus" && index + 1 < argc) tracePath = argv[++index];
    else if (arg == "--entry" && command != "inspect" && command != "corpus" && index + 1 < argc) entryPoints.emplace_back(argv[++index]);
    else if (arg == "--support" && command != "inspect" && index + 1 < argc) supportFiles.emplace_back(argv[++index]);
    else if (arg == "--rta" && command != "inspect" && command != "corpus") rapidTypeAnalysis = true;
    else if (arg == "--closure" && command == "donor-cover") donorClosure = true;
    else if (arg == "--contracts" && command == "donor-cover") donorContracts = true;
    else if (arg == "--cost" && command == "donor-cover" && index + 1 < argc) {
      const std::string_view value = argv[++index];
      if (value == "uniform") donorCostModel = md::DonorCoverageCostModel::Uniform;
      else if (value == "api") donorCostModel = md::DonorCoverageCostModel::ApiSurface;
      else if (value == "size") donorCostModel = md::DonorCoverageCostModel::BinarySize;
      else { std::cerr << "mosaic-deps: --cost must be uniform, api, or size\n"; return 2; }
    }
    else if (arg == "--cost-budget" && command == "donor-cover" && index + 1 < argc)
      donorCostBudget = std::stod(argv[++index]);
    else if (arg == "--blocker" && command == "refine" && index + 1 < argc) blockers.emplace_back(argv[++index]);
    else if (arg == "--symbol" && (command == "impact" || command == "why" || command == "donors") && index + 1 < argc) impactSymbols.emplace_back(argv[++index]);
    else if (arg == "--depth" && (command == "refine" || command == "impact" || command == "why" || command == "delta" || command == "leverage") && index + 1 < argc) refinementDepth = static_cast<std::size_t>(std::stoull(argv[++index]));
    else if (arg == "--budget" && (command == "refine" || command == "impact" || command == "why" || command == "delta" || command == "leverage" || command == "critical" || command == "prewarm") && index + 1 < argc) refinementBudget = static_cast<std::size_t>(std::stoull(argv[++index]));
    else if (arg == "--images" && (command == "prewarm" || command == "donor-cover") && index + 1 < argc) prewarmImages = static_cast<std::size_t>(std::stoull(argv[++index]));
    else if (arg == "--coverage" && (command == "prewarm" || command == "donor-cover") && index + 1 < argc) coverageTarget = std::stod(argv[++index]);
    else if (arg == "--candidates" && (command == "leverage" || command == "critical" || command == "donors") && index + 1 < argc) leverageCandidates = static_cast<std::size_t>(std::stoull(argv[++index]));
    else if (arg == "--rerank" && command == "leverage" && index + 1 < argc) leverageRerank = static_cast<std::size_t>(std::stoull(argv[++index]));
    else if (arg == "--clusters" && command == "gaps" && index + 1 < argc) gapClusters = static_cast<std::size_t>(std::stoull(argv[++index]));
    else if (!arg.empty() && arg.front() == '-') { printUsage(); return 2; }
    else artifacts.emplace_back(argv[index]);
  }
  if (donorCostBudget < 0.0 || (donorCostBudget > 0.0 && donorCostModel == md::DonorCoverageCostModel::Uniform)) {
    std::cerr << "mosaic-deps: --cost-budget requires --cost api|size and a non-negative budget\n";
    return 2;
  }
  if (artifacts.empty() ||
      ((command != "corpus" && command != "donors" && command != "donor-cover") && artifacts.size() != 1) ||
      (command == "donors" && artifacts.size() < 2) ||
      (command == "donor-cover" && donorClosure && artifacts.size() != 1) ||
      (command == "donor-cover" && !donorClosure && artifacts.size() < 2)) { printUsage(); return 2; }

  std::vector<std::string> supportedSymbols;
  for (const auto& supportPath : supportFiles) {
    std::vector<std::string> symbols;
    auto supportStatus = md::loadSupportedSymbols(supportPath, symbols);
    if (!supportStatus) {
      std::cerr << "mosaic-deps: " << supportStatus.message << '\n';
      return 1;
    }
    supportedSymbols.insert(supportedSymbols.end(), symbols.begin(), symbols.end());
  }

  md::SummaryCacheStats cacheStats;
  if (command == "corpus") {
    std::vector<md::CorpusMember> members;
    members.reserve(artifacts.size());
    for (const auto& artifact : artifacts) {
      PlanningBase base;
      auto status = loadOrBuildPlanningBase(engine, artifact, std::span<const std::string>{}, false,
                                            md::InspectionDetail::Summary, useCache, cacheDirectory,
                                            maximumParallelism, maximumWorkingSetBytes, cacheStats, base);
      if (!status) { std::cerr << "mosaic-deps: " << artifact.string() << ": " << status.message << '\n'; return 1; }
      applyDynamicPlanningFacts(base.state, supportedSymbols, std::span<const md::RuntimeEvidence>{});
      md::materializeIncrementalDemandOrder(base.state);
      md::CorpusMember member;
      member.identity = artifact.lexically_normal().string();
      member.summary = std::move(base.state.index);
      members.push_back(std::move(member));
    }
    md::CorpusPlan plan;
    auto status = md::buildCorpusPlan(members, plan);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    if (json) printCorpusJson(plan); else printCorpusText(plan);
    if (showCacheStats && useCache) printCacheStats(cacheStats, cacheDirectory);
    return 0;
  }

  if (command == "inspect") {
    md::InspectionReport report;
    auto status = inspectArtifact(engine, artifacts.front(), useCache, cacheDirectory, maximumParallelism,
                                  maximumWorkingSetBytes, report, cacheStats);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    if (json) printReportJson(report); else printReportText(report);
    if (showCacheStats && useCache) printCacheStats(cacheStats, cacheDirectory);
    return 0;
  }

  if (command == "gaps") {
    md::InspectionRequest closureRequest{artifacts.front()};
    closureRequest.detail = md::InspectionDetail::Summary;
    closureRequest.maximumParallelism = maximumParallelism;
    closureRequest.maximumWorkingSetBytes = maximumWorkingSetBytes;
    if (useCache) {
      closureRequest.incrementalCacheDirectory = cacheDirectory;
      closureRequest.cacheStats = &cacheStats;
    }
    md::InspectionReport closureReport;
    auto status = engine.inspect(closureRequest, closureReport);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    if (closureReport.images.empty()) {
      std::cerr << "mosaic-deps: dependency closure contains no root image\n";
      return 1;
    }
    md::InspectionReport subject;
    subject.backend = closureReport.backend;
    subject.root = closureReport.root;
    subject.images.push_back(closureReport.images.front());
    std::vector<md::InspectionReport> corpus;
    corpus.reserve(closureReport.images.size() - 1U);
    for (std::size_t i = 1; i < closureReport.images.size(); ++i) {
      md::InspectionReport donor;
      donor.backend = closureReport.backend;
      donor.root = closureReport.images[i].path;
      donor.images.push_back(closureReport.images[i]);
      corpus.push_back(std::move(donor));
    }
    md::DonorIndex donorIndex;
    status = md::buildDonorIndex(corpus, donorIndex);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    md::GapClusterOptions gapOptions;
    gapOptions.maximumClusters = gapClusters;
    md::GapClusterPlan gapPlan;
    status = md::buildGapClusterPlan(subject, donorIndex, gapOptions, gapPlan);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    if (json) printGapClustersJson(gapPlan); else printGapClustersText(gapPlan);
    if (showCacheStats && useCache) printCacheStats(cacheStats, cacheDirectory);
    return 0;
  }

  if (command == "donor-cover" && donorClosure) {
    md::InspectionRequest closureRequest{artifacts.front()};
    closureRequest.detail = md::InspectionDetail::Summary;
    closureRequest.maximumParallelism = maximumParallelism;
    closureRequest.maximumWorkingSetBytes = maximumWorkingSetBytes;
    if (useCache) {
      closureRequest.incrementalCacheDirectory = cacheDirectory;
      closureRequest.cacheStats = &cacheStats;
    }
    md::InspectionReport closureReport;
    auto status = engine.inspect(closureRequest, closureReport);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    if (closureReport.images.empty()) {
      std::cerr << "mosaic-deps: dependency closure contains no root image\n";
      return 1;
    }
    md::InspectionReport subject;
    subject.backend = closureReport.backend;
    subject.root = closureReport.root;
    subject.images.push_back(closureReport.images.front());
    std::vector<md::InspectionReport> corpus;
    corpus.reserve(closureReport.images.size() > 0U ? closureReport.images.size() - 1U : 0U);
    for (std::size_t i = 1; i < closureReport.images.size(); ++i) {
      md::InspectionReport donor;
      donor.backend = closureReport.backend;
      donor.root = closureReport.images[i].path;
      donor.images.push_back(closureReport.images[i]);
      corpus.push_back(std::move(donor));
    }
    md::DonorIndex donorIndex;
    status = md::buildDonorIndex(corpus, donorIndex);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    md::DonorCoverageOptions coverageOptions;
    coverageOptions.maximumDonors = prewarmImages;
    coverageOptions.targetCoverage = coverageTarget;
    coverageOptions.costModel = donorCostModel;
    coverageOptions.maximumCost = donorCostBudget;
    if (donorContracts) {
      md::DonorContractCoveragePlan coveragePlan;
      status = md::buildDonorContractCoveragePlan(subject, donorIndex, coverageOptions, coveragePlan);
      if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
      if (json) printDonorContractCoverageJson(coveragePlan); else printDonorContractCoverageText(coveragePlan);
    } else {
      md::DonorCoveragePlan coveragePlan;
      status = md::buildDonorCoveragePlan(subject, donorIndex, coverageOptions, coveragePlan);
      if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
      if (json) printDonorCoverageJson(coveragePlan); else printDonorCoverageText(coveragePlan);
    }
    if (showCacheStats && useCache) printCacheStats(cacheStats, cacheDirectory);
    return 0;
  }

  if (command == "donors" || command == "donor-cover") {
    if (command == "donors" && impactSymbols.empty()) {
      std::cerr << "mosaic-deps: donors requires at least one --symbol\n";
      return 2;
    }
    auto inspectSummaryRoot = [&](const std::filesystem::path& artifact,
                                  md::InspectionReport& report,
                                  std::optional<md::ArtifactFingerprintHint> fingerprintHint = std::nullopt)
        -> mosaic::core::Status {
      md::InspectionRequest request{artifact, false};
      request.rootFingerprintHint = std::move(fingerprintHint);
      request.detail = md::InspectionDetail::Summary;
      request.maximumParallelism = maximumParallelism;
      request.maximumWorkingSetBytes = maximumWorkingSetBytes;
      if (useCache) {
        request.incrementalCacheDirectory = cacheDirectory;
        request.cacheStats = &cacheStats;
      }
      return engine.inspect(request, report);
    };
    md::InspectionReport subject;
    auto status = inspectSummaryRoot(artifacts.front(), subject);
    if (!status) {
      std::cerr << "mosaic-deps: " << artifacts.front().string() << ": " << status.message << '\n';
      return 1;
    }
    md::DonorIndex donorIndex;
    bool donorIndexHit = false;
    std::string donorCorpusKey;
    std::vector<std::string> donorArtifactKeys;
    std::vector<md::ArtifactFingerprintHint> donorFingerprintHints;
    if (useCache) {
      md::SummaryCache donorCache(cacheDirectory);
      donorArtifactKeys.reserve(artifacts.size() - 1U);
      donorFingerprintHints.reserve(artifacts.size() - 1U);
      for (std::size_t i = 1; i < artifacts.size(); ++i) {
        std::string artifactKey; bool metadataHit = false; md::ArtifactWitness provenWitness;
        status = donorCache.resolveContentKey(artifacts[i], artifactKey, metadataHit, &cacheStats, &provenWitness);
        if (!status) {
          std::cerr << "mosaic-deps: " << artifacts[i].string() << ": " << status.message << '\n';
          return 1;
        }
        donorFingerprintHints.push_back({artifactKey, provenWitness.size, provenWitness.writeTime});
        donorArtifactKeys.push_back(std::move(artifactKey));
      }
      donorCorpusKey = md::SummaryCache::donorCorpusKey(donorArtifactKeys);
      status = donorCache.loadDonorIndexByKey(donorCorpusKey, donorIndex, donorIndexHit, &cacheStats);
      if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    }
    if (!donorIndexHit) {
      if (useCache) {
        md::SummaryCache donorCache(cacheDirectory);
        std::vector<md::DonorIndex> shards;
        shards.reserve(artifacts.size() - 1U);
        for (std::size_t i = 1; i < artifacts.size(); ++i) {
          md::DonorIndex shard; bool shardHit = false;
          status = donorCache.loadDonorShardByKey(donorArtifactKeys[i - 1U], shard, shardHit, &cacheStats);
          if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
          if (!shardHit) {
            md::InspectionReport donor;
            status = inspectSummaryRoot(artifacts[i], donor, donorFingerprintHints[i - 1U]);
            if (!status) {
              std::cerr << "mosaic-deps: " << artifacts[i].string() << ": " << status.message << '\n';
              return 1;
            }
            const std::span<const md::InspectionReport> one(&donor, 1U);
            status = md::buildDonorIndex(one, shard);
            if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
            status = donorCache.storeDonorShardByKey(donorArtifactKeys[i - 1U], shard, &cacheStats);
            if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
          }
          shards.push_back(std::move(shard));
        }
        status = md::mergeDonorIndexes(shards, donorIndex);
        if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
        status = donorCache.storeDonorIndexByKey(donorCorpusKey, donorIndex, &cacheStats);
        if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
      } else {
        std::vector<md::InspectionReport> corpus;
        corpus.reserve(artifacts.size() - 1U);
        for (std::size_t i = 1; i < artifacts.size(); ++i) {
          md::InspectionReport donor;
          status = inspectSummaryRoot(artifacts[i], donor);
          if (!status) {
            std::cerr << "mosaic-deps: " << artifacts[i].string() << ": " << status.message << '\n';
            return 1;
          }
          corpus.push_back(std::move(donor));
        }
        status = md::buildDonorIndex(corpus, donorIndex);
        if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
      }
    }
    if (command == "donor-cover") {
      md::DonorCoverageOptions coverageOptions;
      coverageOptions.maximumDonors = prewarmImages;
      coverageOptions.targetCoverage = coverageTarget;
      coverageOptions.costModel = donorCostModel;
      coverageOptions.maximumCost = donorCostBudget;
      md::DonorCoveragePlan coveragePlan;
      status = md::buildDonorCoveragePlan(subject, donorIndex, coverageOptions, coveragePlan);
      if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
      if (json) printDonorCoverageJson(coveragePlan); else printDonorCoverageText(coveragePlan);
      if (showCacheStats && useCache) printCacheStats(cacheStats, cacheDirectory);
      return 0;
    }
    md::DonorOptions options;
    options.maximumCandidates = leverageCandidates;
    if (json && impactSymbols.size() > 1U) std::cout << "{\"plans\":[";
    for (std::size_t symbolIndex = 0; symbolIndex < impactSymbols.size(); ++symbolIndex) {
      md::DonorPlan plan;
      status = md::queryDonorIndex(subject, donorIndex, impactSymbols[symbolIndex], options, plan);
      if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
      if (json) {
        if (impactSymbols.size() > 1U && symbolIndex != 0U) std::cout << ',';
        printDonorJson(plan, impactSymbols.size() == 1U);
      } else {
        if (symbolIndex != 0U) std::cout << "---\n";
        printDonorText(plan);
      }
    }
    if (json && impactSymbols.size() > 1U) std::cout << "]}\n";
    if (showCacheStats && useCache) printCacheStats(cacheStats, cacheDirectory);
    return 0;
  }

  std::vector<md::RuntimeEvidence> evidence;
  if (!tracePath.empty()) {
    evidence = loadRuntimeEvidence(tracePath);
    if (evidence.empty()) {
      std::ifstream probe(tracePath);
      if (!probe) { std::cerr << "mosaic-deps: cannot read trace file\n"; return 1; }
    }
  }
  if (command == "prewarm") {
    if (!useCache) { std::cerr << "mosaic-deps: prewarm requires cache support\n"; return 2; }
    if (tracePath.empty()) { std::cerr << "mosaic-deps: prewarm requires --trace\n"; return 2; }
    md::InspectionRequest summaryRequest{artifacts.front()};
    summaryRequest.detail = md::InspectionDetail::Summary;
    summaryRequest.incrementalCacheDirectory = cacheDirectory;
    summaryRequest.cacheStats = &cacheStats;
    summaryRequest.maximumParallelism = maximumParallelism;
    summaryRequest.maximumWorkingSetBytes = maximumWorkingSetBytes;
    md::InspectionReport report;
    auto status = engine.inspect(summaryRequest, report);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }

    md::PrewarmOptions options;
    options.maximumImages = prewarmImages;
    options.maximumSymbols = refinementBudget;
    options.hitCoverage = coverageTarget;
    md::PrewarmPlan plan;
    status = md::buildPrewarmPlan(report, evidence, options, plan);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }

    std::size_t warmedImages = 0;
    for (const auto& selected : plan.images) {
      std::error_code ec;
      if (!std::filesystem::is_regular_file(selected.path, ec) || ec) continue;
      md::InspectionRequest warmRequest{selected.path, false};
      warmRequest.detail = md::InspectionDetail::Full;
      warmRequest.incrementalCacheDirectory = cacheDirectory;
      warmRequest.cacheStats = &cacheStats;
      warmRequest.maximumParallelism = maximumParallelism;
      warmRequest.maximumWorkingSetBytes = maximumWorkingSetBytes;
      if (selected.path.lexically_normal() != report.root.lexically_normal() &&
          selected.architecture != md::Architecture::Unknown)
        warmRequest.preferredArchitecture = selected.architecture;
      md::InspectionReport warmed;
      status = engine.inspect(warmRequest, warmed);
      if (!status) { std::cerr << "mosaic-deps: prewarm " << selected.path.string()
                               << ": " << status.message << '\n'; return 1; }
      ++warmedImages;
    }
    if (json) printPrewarmJson(plan, warmedImages); else printPrewarmText(plan, warmedImages);
    if (showCacheStats) printCacheStats(cacheStats, cacheDirectory);
    return 0;
  }

  if (command == "why") {
    if (entryPoints.empty()) { std::cerr << "mosaic-deps: why requires at least one --entry\n"; return 2; }
    if (impactSymbols.size() != 1U) { std::cerr << "mosaic-deps: why requires exactly one --symbol\n"; return 2; }
  }

  if (command == "critical" && entryPoints.empty()) {
    std::cerr << "mosaic-deps: critical requires at least one --entry\n";
    return 2;
  }

  PlanningBase base;
  const auto detail = command == "why" ? md::InspectionDetail::Full
                    : (command == "refine" || command == "impact" || command == "delta" || command == "leverage" || command == "critical")
                          ? md::InspectionDetail::Full
                    : !entryPoints.empty() ? md::InspectionDetail::Reachability
                                           : md::InspectionDetail::Summary;
  auto status = loadOrBuildPlanningBase(engine, artifacts.front(), entryPoints, rapidTypeAnalysis,
                                        detail, useCache, cacheDirectory, maximumParallelism,
                                        maximumWorkingSetBytes, cacheStats, base);
  if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
  if (command == "delta") {
    if (supportFiles.empty() && tracePath.empty()) {
      std::cerr << "mosaic-deps: delta requires --support and/or --trace\n";
      return 2;
    }
    auto changed = md::applyRuntimeEvidenceDeferred(base.state, evidence);
    auto supportChanged = md::applySupportedSymbolsDeferred(base.state, supportedSymbols);
    changed.insert(changed.end(), supportChanged.begin(), supportChanged.end());
    std::sort(changed.begin(), changed.end());
    changed.erase(std::unique(changed.begin(), changed.end()), changed.end());
    md::ImpactOptions options;
    options.maximumDepth = refinementDepth;
    options.maximumSymbols = refinementBudget;
    md::IncrementalDelta delta;
    status = md::buildIncrementalDelta(base.state, changed, options, delta);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    if (json) printDeltaJson(delta); else printDeltaText(delta);
  } else {
    applyDynamicPlanningFacts(base.state, supportedSymbols, evidence);
  if (command == "refine") {
    if (blockers.empty()) { std::cerr << "mosaic-deps: refine requires at least one --blocker\n"; return 2; }
    md::RefinementOptions options;
    options.maximumDepth = refinementDepth;
    options.maximumSymbols = refinementBudget;
    md::RefinementPlan refinement;
    status = md::buildRefinementPlan(base.state, blockers, options, refinement);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    if (json) printRefinementJson(refinement); else printRefinementText(refinement);
  } else if (command == "why") {
    md::WhyOptions options;
    options.maximumDepth = refinementDepth;
    options.maximumEdges = refinementBudget;
    md::WhyPlan why;
    status = md::buildWhyPlan(base.state, entryPoints, impactSymbols.front(), options, why);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    if (json) printWhyJson(why); else printWhyText(why);
  } else if (command == "critical") {
    md::CriticalOptions options;
    options.maximumCandidates = leverageCandidates;
    options.maximumReachableSymbols = refinementBudget;
    md::CriticalPlan critical;
    status = md::buildCriticalPlan(base.state, entryPoints, options, critical);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    if (json) printCriticalJson(critical); else printCriticalText(critical);
  } else if (command == "leverage") {
    md::LeverageOptions options;
    options.maximumCandidates = leverageCandidates;
    options.rerankCandidates = leverageRerank;
    options.maximumDepth = refinementDepth;
    options.impactBudget = refinementBudget;
    md::LeveragePlan leverage;
    status = md::buildLeveragePlan(base.state, options, leverage);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    if (json) printLeverageJson(leverage); else printLeverageText(leverage);
  } else if (command == "impact") {
    if (impactSymbols.empty()) { std::cerr << "mosaic-deps: impact requires at least one --symbol\n"; return 2; }
    md::ImpactOptions options;
    options.maximumDepth = refinementDepth;
    options.maximumSymbols = refinementBudget;
    md::ImpactPlan impact;
    status = md::buildImpactPlan(base.state, impactSymbols, options, impact);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    if (json) printImpactJson(impact); else printImpactText(impact);
  } else {
    md::materializeIncrementalDemandOrder(base.state);
    if (json) printPlanJson(base.state.index); else printPlanText(base.state.index);
  }
  }
  if (showCacheStats && useCache) printCacheStats(cacheStats, cacheDirectory);
  return 0;
}
