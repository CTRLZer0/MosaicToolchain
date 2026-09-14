#include <mosaic/dependency/Engine.h>

#include <array>
#include <cassert>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string_view>

namespace md = mosaic::dependency;

namespace {
class PreferredBackend final : public md::Backend {
public:
    std::string_view id() const noexcept override { return "preferred-test"; }
    md::BackendCapabilities capabilities() const override { return {}; }
    int probe(const md::InspectionRequest&, std::span<const std::byte>) const noexcept override { return 80; }
    mosaic::core::Status inspect(const md::InspectionRequest& request,
                                 md::InspectionReport& report) const override {
        report.backend = std::string(id());
        report.root = request.root;
        return mosaic::core::Status::ok();
    }
};

std::filesystem::path writeFixture(std::string_view name, std::span<const unsigned char> bytes) {
    const auto path = std::filesystem::temp_directory_path() / std::string(name);
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    return path;
}
}

int main() {
    {
        const std::array<unsigned char, 8> dex{{'d','e','x','\n','0','3','5',0}};
        const auto path = writeFixture("mde-test.dex", dex);
        auto engine = md::makeDefaultEngine();
        md::InspectionReport report;
        assert(engine.inspect({path}, report));
        assert(report.backend == "header-probe");
        assert(report.images.size() == 1);
        assert(report.images[0].target.format == md::BinaryFormat::DEX);
        assert(report.images[0].target.platform == md::Platform::Android);
        std::filesystem::remove(path);
    }
    {
        std::array<unsigned char, 64> elf{};
        elf[0]=0x7f; elf[1]='E'; elf[2]='L'; elf[3]='F'; elf[4]=2; elf[5]=1;
        elf[18]=183; elf[19]=0;
        const auto path = writeFixture("mde-test.elf", elf);
        auto engine = md::makeDefaultEngine();
        md::InspectionReport report;
        assert(engine.inspect({path}, report));
        assert(report.images[0].target.format == md::BinaryFormat::ELF);
        assert(report.images[0].target.architecture == md::Architecture::Arm64);
        assert(engine.registerBackend(std::make_unique<PreferredBackend>()));
        assert(engine.inspect({path}, report));
        assert(report.backend == "preferred-test");
        std::filesystem::remove(path);
    }
    return 0;
}
