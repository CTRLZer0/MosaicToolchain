#pragma once

#include <cstddef>
#include <compare>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace mosaic::dependency {

struct SummaryCacheStats;

enum class BinaryFormat { Unknown, MachO, ELF, PE, DEX, Archive };
enum class Platform { Unknown, MacOS, IOS, Android, Windows, Linux };
enum class Architecture { Unknown, Armv7, Armv7s, Arm64, Arm64e, X86, X86_64, RiscV64 };

// Calling-convention families are deliberately more precise than Architecture.
// They let the Engine transfer ABI knowledge across OSes without assuming that
// every binary using the same ISA has the same varargs/aggregate conventions.
enum class AbiFamily {
    Unknown,
    DarwinAapcs32,
    DarwinAapcs64,
    Aapcs32,
    Aapcs64,
    WindowsArm64,
    SysVX86,
    SysVX86_64,
    WindowsX86,
    WindowsX86_64,
    RiscV64,
};

enum class ContractTransferClass { None, SemanticOnly, ScalarCallShape, ExactABI };

struct AbiProfile {
    AbiFamily family = AbiFamily::Unknown;
    std::uint8_t pointerBits = 0;
    bool littleEndian = true;
};

struct ContractShape {
    bool semanticPortable = false;
    bool variadic = false;
    bool usesAggregate = false;
    bool usesLongDouble = false;
    bool usesVector = false;
};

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

struct BuildPlatformVariant {
    std::uint32_t platformIdentifier = 0;
    Version minimumOS;
    Version sdk;
    std::vector<BuildToolVersion> tools;
};

struct BuildMetadata {
    std::optional<std::uint32_t> platformIdentifier;
    std::optional<Version> minimumOS;
    std::optional<Version> sdk;
    std::optional<SourceVersion> source;
    std::vector<BuildToolVersion> tools;
    // LC_BUILD_VERSION can legally occur more than once in a zippered Mach-O
    // (for example macOS + Mac Catalyst). The primary fields above preserve
    // the historical API; variants retain every target-specific record.
    std::vector<BuildPlatformVariant> variants;
};

struct Dependency {
    std::string name;
    bool weak = false;
};

struct SymbolImport {
    std::string name;
    std::string provider;
    bool weak = false;
    std::uint32_t referenceCount = 1;
    std::uint64_t runtimeHits = 0;
};

struct SymbolExport {
    std::string name;
};

enum class ReferenceKind { Unknown, Call, Field, Type, Data, Resource };

inline const char* referenceKindName(ReferenceKind value) noexcept {
    switch (value) {
    case ReferenceKind::Call: return "call";
    case ReferenceKind::Field: return "field";
    case ReferenceKind::Type: return "type";
    case ReferenceKind::Data: return "data";
    case ReferenceKind::Resource: return "resource";
    case ReferenceKind::Unknown: return "unknown";
    }
    return "unknown";
}

struct ReferenceEdge {
    std::string from;
    std::string to;
    ReferenceKind kind = ReferenceKind::Unknown;
    std::uint32_t count = 1;
    bool dynamicDispatch = false;
};

struct TypeRelation {
    std::string type;
    std::string supertype;
    bool interfaceRelation = false;
};

struct Image {
    std::filesystem::path path;
    std::string identity;
    Target target;
    std::vector<Dependency> dependencies;
    // Backend-normalized search roots (Mach-O LC_RPATH, ELF RPATH/RUNPATH,
    // and equivalent future formats). Keeping these in the compact image
    // summary allows closure expansion without retaining parser-specific ASTs.
    std::vector<std::string> dependencySearchPaths;
    std::vector<SymbolImport> imports;
    std::vector<SymbolExport> exports;
    std::vector<ReferenceEdge> references;
    // False means this image is a lightweight projection: an empty reference set
    // is not proof that the binary contains no reference edges.
    bool referencesComplete = true;
    std::vector<TypeRelation> typeRelations;
    std::vector<std::string> instantiatedTypes;
    BuildMetadata build;
    bool importsComplete = true;
    std::string importDiagnostic;
};

struct Failure {
    std::filesystem::path path;
    std::string message;
};

// Filesystem observations are dynamic dependencies of an inspection. A cache
// entry is only valid while every observed-present input keeps the same
// content and every observed-missing probe stays missing. This makes closure
// caching correct when dependencies change without touching the root binary.
enum class InputObservationKind { File, MissingFile };

struct InputObservation {
    std::filesystem::path path;
    InputObservationKind kind = InputObservationKind::File;
};

enum class InspectionDetail { Summary, Reachability, Full };

struct ArtifactFingerprintHint {
    std::string contentKey;
    std::uint64_t size = 0;
    std::int64_t writeTime = 0;
};

struct InspectionRequest {
    std::filesystem::path root;
    bool expandClosure = true;
    std::size_t maximumImages = 100'000;
    // Optional persistent cache shared by all format backends. Backends store
    // compact, content-addressed image summaries here and can therefore reuse
    // unchanged members when only part of a dependency closure changes.
    std::filesystem::path incrementalCacheDirectory;
    SummaryCacheStats* cacheStats = nullptr;
    // Optional root-only content identity already validated by an orchestrator.
    // Backends must compare the embedded stat witness with the current root
    // before trusting the key; stale hints fall back to normal fingerprinting.
    std::optional<ArtifactFingerprintHint> rootFingerprintHint;
    // 0 selects an implementation-defined hardware-concurrency default.
    // Backends should preserve deterministic output order regardless of this value.
    std::size_t maximumParallelism = 0;
    // Optional cap for transient decode/analysis buffers. Zero lets the backend
    // choose a conservative automatic budget. Oversized single members may run
    // alone rather than being rejected solely because they exceed this budget.
    std::uint64_t maximumWorkingSetBytes = 0;
    // Summary omits expensive reference/callsite materialization while
    // preserving closure, imports, exports and build metadata.
    InspectionDetail detail = InspectionDetail::Full;
    // Optional roots for the Reachability projection. Backends may materialize
    // only the call graph reachable from these symbols while Full remains the
    // exhaustive reference projection.
    std::vector<std::string> referenceRoots;
    // Optional architecture hint for root-only/prewarm inspections. Backends
    // may ignore it when the artifact format has no architecture selection.
    std::optional<Architecture> preferredArchitecture;
};

struct InspectionReport {
    std::string backend;
    std::filesystem::path root;
    std::vector<Image> images;
    std::vector<Failure> failures;
    std::vector<InputObservation> inputs;
};

const char* binaryFormatName(BinaryFormat value) noexcept;
const char* platformName(Platform value) noexcept;
const char* architectureName(Architecture value) noexcept;
const char* abiFamilyName(AbiFamily value) noexcept;
const char* contractTransferClassName(ContractTransferClass value) noexcept;
AbiProfile abiProfile(Target target) noexcept;
ContractTransferClass classifyContractTransfer(Target source, Target destination,
                                               ContractShape shape = {}) noexcept;
const char* buildToolName(std::uint32_t identifier) noexcept;
std::string versionString(const Version& value);
std::string sourceVersionString(const SourceVersion& value);

}  // namespace mosaic::dependency
