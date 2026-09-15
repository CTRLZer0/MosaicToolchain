#pragma once

#include <cstddef>
#include <compare>
#include <cstdint>
#include <filesystem>
#include <optional>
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

struct Version {
    std::uint32_t major = 0;
    std::uint32_t minor = 0;
    std::uint32_t patch = 0;

    auto operator<=>(const Version&) const = default;
};

struct SourceVersion {
    std::uint32_t major = 0;
    std::uint32_t minor = 0;
    std::uint32_t patch = 0;
    std::uint32_t build = 0;
    std::uint32_t revision = 0;

    auto operator<=>(const SourceVersion&) const = default;
};

struct BuildToolVersion {
    std::uint32_t identifier = 0;
    Version version;
};

struct BuildMetadata {
    std::optional<std::uint32_t> platformIdentifier;
    std::optional<Version> minimumOS;
    std::optional<Version> sdk;
    std::optional<SourceVersion> source;
    std::vector<BuildToolVersion> tools;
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
    BuildMetadata build;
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
const char* buildToolName(std::uint32_t identifier) noexcept;
std::string versionString(const Version& value);
std::string sourceVersionString(const SourceVersion& value);

}  // namespace mosaic::dependency
