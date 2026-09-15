#include <mosaic/dependency/Analysis.h>
#include <mosaic/dependency/Engine.h>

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
    if (index != 0U)
      std::cout << ',';
    const auto &tool = build.tools[index];
    std::cout << "{\"id\":" << tool.identifier << ",\"name\":\""
              << md::buildToolName(tool.identifier) << "\",\"version\":\""
              << md::versionString(tool.version) << "\"}";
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

std::vector<std::string> loadSymbols(const std::string& path) {
  std::ifstream input(path);
  if (!input) return {};
  std::vector<std::string> result;
  std::string line;
  while (std::getline(input, line)) {
    const auto first = line.find_first_not_of(" \t\r");
    if (first == std::string::npos || line[first] == '#') continue;
    const auto last = line.find_last_not_of(" \t\r");
    result.push_back(line.substr(first, last - first + 1));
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
              << (node.familyRelated ? " family" : "")
              << (node.actionable ? " actionable" : "")
              << " p=" << node.priority << ' ' << node.symbol << '\n';
  }
  if (!plan.frontier.empty()) {
    std::cout << "frontier:\n";
    for (const auto& symbol : plan.frontier) std::cout << "  " << symbol << '\n';
  }
}

void printReportText(const md::InspectionReport &report) {
  std::cout << "backend=" << report.backend
            << " images=" << report.images.size() << '\n';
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
               "       mosaic-deps refine [--json] --blocker SYMBOL [--blocker SYMBOL...] [--trace FILE] [--entry SYMBOL] [--support FILE] [--rta] [--depth N] [--budget N] <artifact>\n"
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
  if (command != "inspect" && command != "plan" && command != "refine") { printUsage(); return 2; }

  bool json = false;
  const char *artifact = nullptr;
  std::string tracePath;
  std::vector<std::string> entryPoints;
  std::vector<std::string> supportFiles;
  std::vector<std::string> blockers;
  bool rapidTypeAnalysis = false;
  std::size_t refinementDepth = 4;
  std::size_t refinementBudget = 4096;
  for (int index = 2; index < argc; ++index) {
    const std::string_view arg = argv[index];
    if (arg == "--json" && !json) json = true;
    else if (arg == "--trace" && command != "inspect" && index + 1 < argc) tracePath = argv[++index];
    else if (arg == "--entry" && command != "inspect" && index + 1 < argc) entryPoints.emplace_back(argv[++index]);
    else if (arg == "--support" && command != "inspect" && index + 1 < argc) supportFiles.emplace_back(argv[++index]);
    else if (arg == "--rta" && command != "inspect") rapidTypeAnalysis = true;
    else if (arg == "--blocker" && command == "refine" && index + 1 < argc) blockers.emplace_back(argv[++index]);
    else if (arg == "--depth" && command == "refine" && index + 1 < argc) refinementDepth = static_cast<std::size_t>(std::stoull(argv[++index]));
    else if (arg == "--budget" && command == "refine" && index + 1 < argc) refinementBudget = static_cast<std::size_t>(std::stoull(argv[++index]));
    else if (artifact == nullptr) artifact = argv[index];
    else { printUsage(); return 2; }
  }
  if (artifact == nullptr) { printUsage(); return 2; }

  md::InspectionReport report;
  auto status = engine.inspect({artifact}, report);
  if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
  if (command == "inspect") {
    if (json) printReportJson(report); else printReportText(report);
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
  std::vector<std::string> supportedSymbols;
  for (const auto& supportPath : supportFiles) {
    auto symbols = loadSymbols(supportPath);
    if (symbols.empty()) {
      std::ifstream probe(supportPath);
      if (!probe) { std::cerr << "mosaic-deps: cannot read support file\n"; return 1; }
    }
    supportedSymbols.insert(supportedSymbols.end(), symbols.begin(), symbols.end());
  }
  md::CombinedSummaryIndex index;
  status = md::buildCombinedSummaryIndex(report, evidence, entryPoints, supportedSymbols,
                                         rapidTypeAnalysis, index);
  if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
  if (command == "refine") {
    if (blockers.empty()) { std::cerr << "mosaic-deps: refine requires at least one --blocker\n"; return 2; }
    md::RefinementOptions options;
    options.maximumDepth = refinementDepth;
    options.maximumSymbols = refinementBudget;
    md::RefinementPlan refinement;
    status = md::buildRefinementPlan(report, index, blockers, options, refinement);
    if (!status) { std::cerr << "mosaic-deps: " << status.message << '\n'; return 1; }
    if (json) printRefinementJson(refinement); else printRefinementText(refinement);
    return 0;
  }
  if (json) printPlanJson(index); else printPlanText(index);
  return 0;
}
