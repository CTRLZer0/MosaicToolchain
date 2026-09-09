/* Mosaic compatibility CLI — guest closure manifest frontend. */
#include "ClosureCommand.h"

#include <mosaic/compatibility/GuestClosureInspector.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <optional>
#include <ostream>
#include <string_view>

namespace mosaic::compatibility::cli {
namespace {

std::optional<std::string> optionValue(const std::vector<std::string>& args,
                                       std::string_view option) {
    for (std::size_t index = 0; index + 1 < args.size(); ++index) {
        if (args[index] == option) return args[index + 1];
    }
    return std::nullopt;
}

bool hasFlag(const std::vector<std::string>& args, std::string_view flag) {
    return std::find(args.begin(), args.end(), flag) != args.end();
}

void jsonString(std::ostream& output, std::string_view value) {
    constexpr char hex[] = "0123456789abcdef";
    output << '"';
    for (const unsigned char character : value) {
        switch (character) {
            case '"': output << "\\\""; break;
            case '\\': output << "\\\\"; break;
            case '\b': output << "\\b"; break;
            case '\f': output << "\\f"; break;
            case '\n': output << "\\n"; break;
            case '\r': output << "\\r"; break;
            case '\t': output << "\\t"; break;
            default:
                if (character < 0x20) {
                    output << "\\u00" << hex[(character >> 4) & 0xf]
                           << hex[character & 0xf];
                } else {
                    output << static_cast<char>(character);
                }
                break;
        }
    }
    output << '"';
}

std::string_view architectureName(loader::Architecture architecture) {
    switch (architecture) {
        case loader::Architecture::Arm64: return "arm64";
        case loader::Architecture::Arm64e: return "arm64e";
        case loader::Architecture::X86_64: return "x86_64";
    }
    return "unknown";
}
std::string_view imageTypeName(loader::ImageType type) {
    switch (type) {
        case loader::ImageType::Executable: return "executable";
        case loader::ImageType::DynamicLibrary: return "dylib";
        case loader::ImageType::Bundle: return "bundle";
        case loader::ImageType::Unknown: return "unknown";
    }
    return "unknown";
}

void writeStringArray(std::ostream& output, const std::vector<std::string>& values) {
    output << '[';
    for (std::size_t index = 0; index < values.size(); ++index) {
        if (index != 0) output << ',';
        jsonString(output, values[index]);
    }
    output << ']';
}

void writeClosureJson(std::ostream& output, const GuestClosureReport& report) {
    output << "{\"schemaVersion\":1,\"rootPath\":";
    jsonString(output, report.rootPath);
    output << ",\"visitedFiles\":" << report.visitedFiles
           << ",\"imageCount\":" << report.images.size()
           << ",\"failureCount\":" << report.failures.size()
           << ",\"images\":[";
    for (std::size_t imageIndex = 0; imageIndex < report.images.size(); ++imageIndex) {
        if (imageIndex != 0) output << ',';
        const auto& image = report.images[imageIndex];
        output << "{\"path\":";
        jsonString(output, image.path);
        output << ",\"installName\":";
        jsonString(output, image.installName);
        output << ",\"architecture\":";
        jsonString(output, architectureName(image.architecture));
        output << ",\"type\":";
        jsonString(output, imageTypeName(image.type));
        output << ",\"fixupDiscoveryComplete\":"
               << (image.fixupDiscoveryComplete ? "true" : "false")
               << ",\"dependencies\":";
        writeStringArray(output, image.dependencies);
        output << ",\"imports\":[";
        for (std::size_t importIndex = 0; importIndex < image.imports.size(); ++importIndex) {
            if (importIndex != 0) output << ',';
            const auto& imported = image.imports[importIndex];
            output << "{\"name\":";
            jsonString(output, imported.name);
            output << ",\"provider\":";
            jsonString(output, imported.providerInstallName);
            output << ",\"ordinal\":" << imported.libraryOrdinal
                   << ",\"addend\":" << imported.addend
                   << ",\"weak\":" << (imported.weakImport ? "true" : "false") << '}';
        }
        output << "],\"exports\":[";
        for (std::size_t exportIndex = 0; exportIndex < image.exports.size(); ++exportIndex) {
            if (exportIndex != 0) output << ',';
            const auto& exported = image.exports[exportIndex];
            output << "{\"name\":";
            jsonString(output, exported.name);
            output << ",\"importName\":";
            jsonString(output, exported.importName);
            output << ",\"flags\":" << exported.flags
                   << ",\"reexportOrdinal\":" << exported.reexportOrdinal << '}';
        }
        output << "]}";
    }
    output << "],\"failures\":[";
    for (std::size_t index = 0; index < report.failures.size(); ++index) {
        if (index != 0) output << ',';
        output << "{\"path\":";
        jsonString(output, report.failures[index].path);
        output << ",\"message\":";
        jsonString(output, report.failures[index].message);
        output << '}';
    }
    output << "]}\n";
}

}  // namespace
int commandClosure(const std::vector<std::string>& args) {
    if (args.size() < 3) {
        std::cerr << "error: closure requires a guest path\n";
        return 2;
    }

    GuestClosureReport report;
    const auto status = GuestClosureInspector().inspect(args[2], report);
    if (!status) {
        std::cerr << "error: " << status.message << '\n';
        return 1;
    }

    const auto outputPath = optionValue(args, "--output");
    if (outputPath.has_value()) {
        std::ofstream stream(*outputPath, std::ios::binary | std::ios::trunc);
        if (!stream) {
            std::cerr << "error: unable to open closure output: " << *outputPath << '\n';
            return 1;
        }
        writeClosureJson(stream, report);
        if (!stream) {
            std::cerr << "error: unable to write closure output\n";
            return 1;
        }
    } else if (hasFlag(args, "--json")) {
        writeClosureJson(std::cout, report);
    } else {
        std::cout << "images=" << report.images.size()
                  << " visited-files=" << report.visitedFiles
                  << " failures=" << report.failures.size() << '\n';
    }

    return hasFlag(args, "--strict") && !report.failures.empty() ? 1 : 0;
}

}  // namespace mosaic::compatibility::cli
