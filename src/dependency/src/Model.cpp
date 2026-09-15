#include <mosaic/dependency/Model.h>

#include <string>

namespace mosaic::dependency {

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
