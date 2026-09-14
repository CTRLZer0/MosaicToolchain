#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace mosaic::dependency {

enum class BinaryFormat { Unknown, MachO, ELF, PE, DEX, Archive };
enum class Platform { Unknown, MacOS, IOS, Android, Windows, Linux };
enum class Architecture { Unknown, Armv7, Armv7s, Arm64, Arm64e, X86, X86_64, RiscV64 };

struct Target {
    BinaryFormat format = BinaryFormat::Unknown;
    Platform platform = Platform::Unknown;
    Architecture architecture = Architecture::Unknown;
};

struct Dependency {
    std::string name;
    bool weak = false;
};

struct SymbolImport {
    std::string name;
    std::string provider;
    bool weak = false;
};

struct SymbolExport {
    std::string name;
};

struct Image {
    std::filesystem::path path;
    std::string identity;
    Target target;
    std::vector<Dependency> dependencies;
    std::vector<SymbolImport> imports;
    std::vector<SymbolExport> exports;
};

struct Failure {
    std::filesystem::path path;
    std::string message;
};

struct InspectionRequest {
    std::filesystem::path root;
    bool expandClosure = true;
    std::size_t maximumImages = 100'000;
};

struct InspectionReport {
    std::string backend;
    std::filesystem::path root;
    std::vector<Image> images;
    std::vector<Failure> failures;
};

const char* binaryFormatName(BinaryFormat value) noexcept;
const char* platformName(Platform value) noexcept;
const char* architectureName(Architecture value) noexcept;

}  // namespace mosaic::dependency
