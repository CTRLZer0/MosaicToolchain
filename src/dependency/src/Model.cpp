#include <mosaic/dependency/Model.h>

#include <algorithm>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace mosaic::dependency {

std::size_t imageReferenceCount(const Image& image) noexcept {
  return !image.references.empty() ? image.references.size() : image.compactReferences.edges.size();
}

ReferenceView imageReferenceAt(const Image& image, std::size_t index) noexcept {
  if (!image.references.empty()) {
    const auto& edge = image.references[index];
    return {edge.from, edge.to, edge.kind, edge.count, edge.dynamicDispatch};
  }
  const auto& edge = image.compactReferences.edges[index];
  return {image.compactReferences.symbol(edge.from), image.compactReferences.symbol(edge.to),
          edge.kind, edge.count, edge.dynamicDispatch};
}

void buildCompactImageReferences(std::span<const ReferenceEdge> references, CompactImageReferences& compact) {
  compact = {};
  if (references.empty()) return;
  compact.symbolOffsets.reserve(std::min<std::size_t>(references.size() * 2U + 1U, 1U << 20U));
  compact.symbolOffsets.push_back(0U);
  compact.edges.reserve(references.size());

  std::unordered_map<std::string_view, std::uint32_t> ids;
  ids.reserve(std::min<std::size_t>(references.size() * 2U, 1U << 20U));
  const auto intern = [&](std::string_view symbol) -> std::uint32_t {
    const auto found = ids.find(symbol);
    if (found != ids.end()) return found->second;
    const auto id = static_cast<std::uint32_t>(compact.symbolCount());
    ids.emplace(symbol, id);
    compact.symbolStorage.append(symbol);
    compact.symbolOffsets.push_back(static_cast<std::uint32_t>(compact.symbolStorage.size()));
    return id;
  };
  for (const auto& edge : references) {
    const auto from = intern(edge.from);
    const auto to = intern(edge.to);
    compact.edges.push_back({from, to, edge.kind, edge.count, edge.dynamicDispatch});
  }
}

void buildCompactImageReferences(Image& image) {
  if (!image.compactReferences.edges.empty() || image.references.empty()) return;
  buildCompactImageReferences(image.references, image.compactReferences);
}

void materializeImageReferences(Image& image) {
  if (!image.references.empty() || image.compactReferences.edges.empty()) return;
  image.references.reserve(image.compactReferences.edges.size());
  for (const auto& edge : image.compactReferences.edges) {
    image.references.push_back({std::string(image.compactReferences.symbol(edge.from)),
                                std::string(image.compactReferences.symbol(edge.to)),
                                edge.kind, edge.count, edge.dynamicDispatch});
  }
}

const char *binaryFormatName(BinaryFormat value) noexcept {
  switch (value) {
  case BinaryFormat::MachO:
    return "Mach-O";
  case BinaryFormat::ELF:
    return "ELF";
  case BinaryFormat::PE:
    return "PE/COFF";
  case BinaryFormat::DEX:
    return "DEX";
  case BinaryFormat::Archive:
    return "archive";
  case BinaryFormat::Unknown:
    return "unknown";
  }
  return "unknown";
}

const char *platformName(Platform value) noexcept {
  switch (value) {
  case Platform::MacOS:
    return "macOS";
  case Platform::IOS:
    return "iOS";
  case Platform::Android:
    return "Android";
  case Platform::Windows:
    return "Windows";
  case Platform::Linux:
    return "Linux";
  case Platform::Unknown:
    return "unknown";
  }
  return "unknown";
}

const char *architectureName(Architecture value) noexcept {
  switch (value) {
  case Architecture::Armv7:
    return "armv7";
  case Architecture::Armv7s:
    return "armv7s";
  case Architecture::Arm64:
    return "arm64";
  case Architecture::Arm64e:
    return "arm64e";
  case Architecture::X86:
    return "x86";
  case Architecture::X86_64:
    return "x86_64";
  case Architecture::RiscV64:
    return "riscv64";
  case Architecture::Unknown:
    return "unknown";
  }
  return "unknown";
}

const char *abiFamilyName(AbiFamily value) noexcept {
  switch (value) {
  case AbiFamily::DarwinAapcs32: return "darwin-aapcs32";
  case AbiFamily::DarwinAapcs64: return "darwin-aapcs64";
  case AbiFamily::Aapcs32: return "aapcs32";
  case AbiFamily::Aapcs64: return "aapcs64";
  case AbiFamily::WindowsArm64: return "windows-arm64";
  case AbiFamily::SysVX86: return "sysv-x86";
  case AbiFamily::SysVX86_64: return "sysv-x86_64";
  case AbiFamily::WindowsX86: return "windows-x86";
  case AbiFamily::WindowsX86_64: return "windows-x86_64";
  case AbiFamily::RiscV64: return "riscv64";
  case AbiFamily::Unknown: return "unknown";
  }
  return "unknown";
}

const char *contractTransferClassName(ContractTransferClass value) noexcept {
  switch (value) {
  case ContractTransferClass::None: return "none";
  case ContractTransferClass::SemanticOnly: return "semantic-only";
  case ContractTransferClass::ScalarCallShape: return "scalar-call-shape";
  case ContractTransferClass::ExactABI: return "exact-abi";
  }
  return "none";
}

AbiProfile abiProfile(Target target) noexcept {
  AbiProfile result;
  switch (target.architecture) {
  case Architecture::Armv7:
  case Architecture::Armv7s:
    result.pointerBits = 32;
    result.family = (target.platform == Platform::IOS || target.platform == Platform::MacOS)
                        ? AbiFamily::DarwinAapcs32
                        : AbiFamily::Aapcs32;
    break;
  case Architecture::Arm64:
  case Architecture::Arm64e:
    result.pointerBits = 64;
    if (target.platform == Platform::IOS || target.platform == Platform::MacOS)
      result.family = AbiFamily::DarwinAapcs64;
    else if (target.platform == Platform::Windows)
      result.family = AbiFamily::WindowsArm64;
    else
      result.family = AbiFamily::Aapcs64;
    break;
  case Architecture::X86:
    result.pointerBits = 32;
    result.family = target.platform == Platform::Windows ? AbiFamily::WindowsX86
                                                         : AbiFamily::SysVX86;
    break;
  case Architecture::X86_64:
    result.pointerBits = 64;
    result.family = target.platform == Platform::Windows ? AbiFamily::WindowsX86_64
                                                         : AbiFamily::SysVX86_64;
    break;
  case Architecture::RiscV64:
    result.pointerBits = 64;
    result.family = AbiFamily::RiscV64;
    break;
  case Architecture::Unknown:
    break;
  }
  return result;
}

ContractTransferClass classifyContractTransfer(Target source, Target destination,
                                                ContractShape shape) noexcept {
  const AbiProfile from = abiProfile(source);
  const AbiProfile to = abiProfile(destination);
  if (from.family == AbiFamily::Unknown || to.family == AbiFamily::Unknown)
    return shape.semanticPortable ? ContractTransferClass::SemanticOnly
                                  : ContractTransferClass::None;

  if (from.family == to.family)
    return ContractTransferClass::ExactABI;

  const bool riskyShape = shape.variadic || shape.usesAggregate || shape.usesLongDouble ||
                          shape.usesVector;
  if (!riskyShape && from.pointerBits == to.pointerBits) {
    const bool arm32Pair =
        (from.family == AbiFamily::DarwinAapcs32 || from.family == AbiFamily::Aapcs32) &&
        (to.family == AbiFamily::DarwinAapcs32 || to.family == AbiFamily::Aapcs32);
    const bool arm64Pair =
        (from.family == AbiFamily::DarwinAapcs64 || from.family == AbiFamily::Aapcs64 ||
         from.family == AbiFamily::WindowsArm64) &&
        (to.family == AbiFamily::DarwinAapcs64 || to.family == AbiFamily::Aapcs64 ||
         to.family == AbiFamily::WindowsArm64);
    if (arm32Pair || arm64Pair)
      return ContractTransferClass::ScalarCallShape;
  }

  return shape.semanticPortable ? ContractTransferClass::SemanticOnly
                                : ContractTransferClass::None;
}


const char *buildToolName(std::uint32_t identifier) noexcept {
  switch (identifier) {
  case 1U:
    return "clang";
  case 2U:
    return "swift";
  case 3U:
    return "ld";
  case 4U:
    return "lld";
  case 1024U:
    return "metal";
  case 1025U:
    return "air-llc";
  case 1026U:
    return "air-nt";
  default:
    return "unknown";
  }
}

std::string versionString(const Version &value) {
  return std::to_string(value.major) + "." + std::to_string(value.minor) + "." +
         std::to_string(value.patch);
}

std::string sourceVersionString(const SourceVersion &value) {
  return std::to_string(value.major) + "." + std::to_string(value.minor) + "." +
         std::to_string(value.patch) + "." + std::to_string(value.build) + "." +
         std::to_string(value.revision);
}

} // namespace mosaic::dependency
