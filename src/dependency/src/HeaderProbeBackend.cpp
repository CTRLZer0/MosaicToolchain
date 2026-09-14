#include <mosaic/dependency/Builtins.h>

#include <fstream>

namespace mosaic::dependency {
namespace {

uint16_t u16le(std::span<const std::byte> bytes, std::size_t offset) {
    if (offset + 2 > bytes.size()) return 0;
    return static_cast<uint16_t>(std::to_integer<uint8_t>(bytes[offset])) |
           static_cast<uint16_t>(std::to_integer<uint8_t>(bytes[offset + 1]) << 8);
}
uint16_t u16be(std::span<const std::byte> bytes, std::size_t offset) {
    if (offset + 2 > bytes.size()) return 0;
    return static_cast<uint16_t>(std::to_integer<uint8_t>(bytes[offset]) << 8) |
           static_cast<uint16_t>(std::to_integer<uint8_t>(bytes[offset + 1]));
}
uint32_t u32le(std::span<const std::byte> bytes, std::size_t offset) {
    if (offset + 4 > bytes.size()) return 0;
    return static_cast<uint32_t>(std::to_integer<uint8_t>(bytes[offset])) |
           static_cast<uint32_t>(std::to_integer<uint8_t>(bytes[offset + 1]) << 8) |
           static_cast<uint32_t>(std::to_integer<uint8_t>(bytes[offset + 2]) << 16) |
           static_cast<uint32_t>(std::to_integer<uint8_t>(bytes[offset + 3]) << 24);
}
uint32_t u32be(std::span<const std::byte> bytes, std::size_t offset) {
    if (offset + 4 > bytes.size()) return 0;
    return static_cast<uint32_t>(std::to_integer<uint8_t>(bytes[offset]) << 24) |
           static_cast<uint32_t>(std::to_integer<uint8_t>(bytes[offset + 1]) << 16) |
           static_cast<uint32_t>(std::to_integer<uint8_t>(bytes[offset + 2]) << 8) |
           static_cast<uint32_t>(std::to_integer<uint8_t>(bytes[offset + 3]));
}

Target detect(std::span<const std::byte> bytes) {
    Target target;
    if (bytes.size() >= 8 && std::to_integer<uint8_t>(bytes[0]) == 'd' &&
        std::to_integer<uint8_t>(bytes[1]) == 'e' && std::to_integer<uint8_t>(bytes[2]) == 'x' &&
        std::to_integer<uint8_t>(bytes[3]) == '\n') {
        target.format = BinaryFormat::DEX;
        target.platform = Platform::Android;
        return target;
    }
    if (bytes.size() >= 4 && std::to_integer<uint8_t>(bytes[0]) == 'P' &&
        std::to_integer<uint8_t>(bytes[1]) == 'K' && std::to_integer<uint8_t>(bytes[2]) == 3 &&
        std::to_integer<uint8_t>(bytes[3]) == 4) {
        target.format = BinaryFormat::Archive;
        return target;
    }
    if (bytes.size() >= 20 && std::to_integer<uint8_t>(bytes[0]) == 0x7f &&
        std::to_integer<uint8_t>(bytes[1]) == 'E' && std::to_integer<uint8_t>(bytes[2]) == 'L' &&
        std::to_integer<uint8_t>(bytes[3]) == 'F') {
        target.format = BinaryFormat::ELF;
        const bool little = std::to_integer<uint8_t>(bytes[5]) != 2;
        const uint16_t machine = little ? u16le(bytes, 18) : u16be(bytes, 18);
        switch (machine) {
            case 3: target.architecture = Architecture::X86; break;
            case 40: target.architecture = Architecture::Armv7; break;
            case 62: target.architecture = Architecture::X86_64; break;
            case 183: target.architecture = Architecture::Arm64; break;
            case 243: target.architecture = Architecture::RiscV64; break;
            default: break;
        }
        return target;
    }
    if (bytes.size() >= 64 && std::to_integer<uint8_t>(bytes[0]) == 'M' &&
        std::to_integer<uint8_t>(bytes[1]) == 'Z') {
        const uint32_t peOffset = u32le(bytes, 0x3c);
        if (peOffset + 6 <= bytes.size() && std::to_integer<uint8_t>(bytes[peOffset]) == 'P' &&
            std::to_integer<uint8_t>(bytes[peOffset + 1]) == 'E' &&
            std::to_integer<uint8_t>(bytes[peOffset + 2]) == 0 &&
            std::to_integer<uint8_t>(bytes[peOffset + 3]) == 0) {
            target.format = BinaryFormat::PE;
            target.platform = Platform::Windows;
            switch (u16le(bytes, peOffset + 4)) {
                case 0x014c: target.architecture = Architecture::X86; break;
                case 0x8664: target.architecture = Architecture::X86_64; break;
                case 0x01c0: case 0x01c4: target.architecture = Architecture::Armv7; break;
                case 0xaa64: target.architecture = Architecture::Arm64; break;
                default: break;
            }
            return target;
        }
    }
    if (bytes.size() >= 12) {
        const uint32_t magic = u32be(bytes, 0);
        const bool swapped = magic == 0xcefaedfe || magic == 0xcffaedfe;
        if (magic == 0xfeedface || magic == 0xfeedfacf || swapped) {
            target.format = BinaryFormat::MachO;
            const uint32_t cpu = swapped ? u32le(bytes, 4) : u32be(bytes, 4);
            const uint32_t subtype = (swapped ? u32le(bytes, 8) : u32be(bytes, 8)) & 0x00ffffff;
            if (cpu == 12) target.architecture = subtype == 11 ? Architecture::Armv7s : Architecture::Armv7;
            else if (cpu == 0x0100000c) target.architecture = subtype == 2 ? Architecture::Arm64e : Architecture::Arm64;
            else if (cpu == 7) target.architecture = Architecture::X86;
            else if (cpu == 0x01000007) target.architecture = Architecture::X86_64;
            return target;
        }
        if (magic == 0xcafebabe || magic == 0xcafebabf || magic == 0xbebafeca || magic == 0xbfbafeca) {
            target.format = BinaryFormat::MachO;
            return target;
        }
    }
    return target;
}

class HeaderProbeBackend final : public Backend {
public:
    std::string_view id() const noexcept override { return "header-probe"; }
    BackendCapabilities capabilities() const override {
        return {{BinaryFormat::MachO, BinaryFormat::ELF, BinaryFormat::PE,
                 BinaryFormat::DEX, BinaryFormat::Archive}, {}, {}, false, false, false};
    }
    int probe(const InspectionRequest&, std::span<const std::byte> prefix) const noexcept override {
        return detect(prefix).format == BinaryFormat::Unknown ? 0 : 10;
    }
    core::Status inspect(const InspectionRequest& request, InspectionReport& report) const override {
        std::ifstream input(request.root, std::ios::binary);
        if (!input) return core::Status::error(core::StatusCode::NotFound, "artifact could not be opened");
        std::vector<std::byte> prefix(4096);
        input.read(reinterpret_cast<char*>(prefix.data()), static_cast<std::streamsize>(prefix.size()));
        prefix.resize(static_cast<std::size_t>(input.gcount()));
        const auto target = detect(prefix);
        if (target.format == BinaryFormat::Unknown)
            return core::Status::error(core::StatusCode::Unsupported, "artifact format is not recognized");
        report = {};
        report.backend = std::string(id());
        report.root = request.root;
        report.images.push_back({request.root, request.root.filename().string(), target, {}, {}, {}});
        return core::Status::ok();
    }
};
}

std::unique_ptr<Backend> makeHeaderProbeBackend() {
    return std::make_unique<HeaderProbeBackend>();
}

const char* binaryFormatName(BinaryFormat value) noexcept {
    switch (value) {
        case BinaryFormat::MachO: return "Mach-O";
        case BinaryFormat::ELF: return "ELF";
        case BinaryFormat::PE: return "PE/COFF";
        case BinaryFormat::DEX: return "DEX";
        case BinaryFormat::Archive: return "archive";
        case BinaryFormat::Unknown: return "unknown";
    }
    return "unknown";
}
const char* platformName(Platform value) noexcept {
    switch (value) {
        case Platform::MacOS: return "macOS";
        case Platform::IOS: return "iOS";
        case Platform::Android: return "Android";
        case Platform::Windows: return "Windows";
        case Platform::Linux: return "Linux";
        case Platform::Unknown: return "unknown";
    }
    return "unknown";
}
const char* architectureName(Architecture value) noexcept {
    switch (value) {
        case Architecture::Armv7: return "armv7";
        case Architecture::Armv7s: return "armv7s";
        case Architecture::Arm64: return "arm64";
        case Architecture::Arm64e: return "arm64e";
        case Architecture::X86: return "x86";
        case Architecture::X86_64: return "x86_64";
        case Architecture::RiscV64: return "riscv64";
        case Architecture::Unknown: return "unknown";
    }
    return "unknown";
}

}  // namespace mosaic::dependency
