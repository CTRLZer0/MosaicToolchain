#include <mosaic/dependency/Engine.h>

#include <iostream>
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
              << "\",\"weak\":" << (symbol.weak ? "true" : "false") << '}';
  }
  std::cout << "],\"exports\":[";
  for (std::size_t index = 0; index < image.exports.size(); ++index) {
    if (index != 0U)
      std::cout << ',';
    std::cout << '"' << jsonEscape(image.exports[index].name) << '"';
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
               "       mosaic-deps backends\n";
}
} // namespace

int main(int argc, char **argv) {
  auto engine = md::makeDefaultEngine();
  if (argc == 2 && std::string_view(argv[1]) == "backends") {
    for (const auto &id : engine.backendIDs())
      std::cout << id << '\n';
    return 0;
  }
  if (argc < 3 || argc > 4 || std::string_view(argv[1]) != "inspect") {
    printUsage();
    return 2;
  }

  bool json = false;
  const char *artifact = nullptr;
  for (int index = 2; index < argc; ++index) {
    if (std::string_view(argv[index]) == "--json" && !json)
      json = true;
    else if (artifact == nullptr)
      artifact = argv[index];
    else {
      printUsage();
      return 2;
    }
  }
  if (artifact == nullptr) {
    printUsage();
    return 2;
  }

  md::InspectionReport report;
  auto status = engine.inspect({artifact}, report);
  if (!status) {
    std::cerr << "mosaic-deps: " << status.message << '\n';
    return 1;
  }
  if (json)
    printReportJson(report);
  else
    printReportText(report);
  return 0;
}
