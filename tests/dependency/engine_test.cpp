#include <mosaic/dependency/Analysis.h>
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
        const md::Target ios32{md::BinaryFormat::MachO, md::Platform::IOS, md::Architecture::Armv7};
        const md::Target android32{md::BinaryFormat::ELF, md::Platform::Android, md::Architecture::Armv7};
        const md::Target ios64{md::BinaryFormat::MachO, md::Platform::IOS, md::Architecture::Arm64};
        const md::Target linux64{md::BinaryFormat::ELF, md::Platform::Linux, md::Architecture::Arm64};
        const md::Target win64{md::BinaryFormat::PE, md::Platform::Windows, md::Architecture::X86_64};
        const md::Target linuxX64{md::BinaryFormat::ELF, md::Platform::Linux, md::Architecture::X86_64};
        assert(md::abiProfile(ios32).family == md::AbiFamily::DarwinAapcs32);
        assert(md::classifyContractTransfer(ios32, ios32) == md::ContractTransferClass::ExactABI);
        md::ContractShape scalarPortable; scalarPortable.semanticPortable = true;
        assert(md::classifyContractTransfer(ios32, android32, scalarPortable) ==
               md::ContractTransferClass::ScalarCallShape);
        assert(md::classifyContractTransfer(ios64, linux64, scalarPortable) ==
               md::ContractTransferClass::ScalarCallShape);
        md::ContractShape variadicPortable = scalarPortable; variadicPortable.variadic = true;
        assert(md::classifyContractTransfer(ios64, linux64, variadicPortable) ==
               md::ContractTransferClass::SemanticOnly);
        assert(md::classifyContractTransfer(win64, linuxX64, scalarPortable) ==
               md::ContractTransferClass::SemanticOnly);
    }
    {
        md::InspectionReport report;
        report.backend = "analysis-test";
        md::Image root; root.identity = "root"; root.dependencies.push_back({"child", false});
        md::Image child; child.identity = "child";
        child.imports.push_back({"Lapi/Foo;->missing()V", "external-system", false, 3, 0});
        child.imports.push_back({"Lapi/Foo;->next()V", {}, false, 1, 0});
        child.imports.push_back({"Lapi/Peer;->probe()V", {}, false, 1, 0});
        child.imports.push_back({"provided", {}, true, 1, 0});
        child.references.push_back({"Lapp/Main;->start()V", "Lapi/Foo;->missing()V", md::ReferenceKind::Call, 2});
        child.references.push_back({"Lapp/Main;->start()V", "Lapi/Peer;->probe()V", md::ReferenceKind::Call, 1});
        child.references.push_back({"Lapi/Foo;->missing()V", "Lapi/Foo;->next()V", md::ReferenceKind::Call, 1});
        md::Image provider; provider.identity = "provider"; provider.exports.push_back({"provided"});
        root.dependencies.push_back({"provider", false});
        report.images = {root, child, provider};
        const std::array<md::RuntimeEvidence, 1> evidence{{{"Lapi/Foo;->other()V", 4}}};
        const std::array<std::string, 1> entries{{"Lapp/Main;->start()V"}};
        const std::array<std::string, 1> supported{{"provided"}};
        md::CombinedSummaryIndex index;
        assert(md::buildCombinedSummaryIndex(report, evidence, entries, supported, index));
        assert(index.images.size() == 3);
        assert(index.images[1].reachable && index.images[1].depth == 1);
        const auto missing = std::find_if(index.demands.begin(), index.demands.end(),
            [](const auto& d) { return d.symbol == "Lapi/Foo;->missing()V"; });
        const auto provided = std::find_if(index.demands.begin(), index.demands.end(),
            [](const auto& d) { return d.symbol == "provided"; });
        assert(missing != index.demands.end() && missing->unresolved);
        assert(missing->declaredProviders.size() == 1 &&
               missing->declaredProviders[0] == "external-system");
        assert(missing->providers.empty());
        assert(missing->staticReferences == 3 && missing->runtimeHits == 0);
        assert(missing->directlyReachableFromEntry && missing->directEntryDepth == 1);
        assert(missing->reachableFromEntry && missing->entryDepth == 1);
        assert(missing->familyRuntimeHits == 4);
        assert(provided != index.demands.end() && !provided->unresolved);
        assert(provided->runtimeSupported && !provided->actionable);
        assert(provided->providers.size() == 1 && provided->providers[0] == "provider");
        assert(missing->priority > provided->priority);

        md::IncrementalDemandState incremental;
        assert(md::initializeIncrementalDemandState(report, entries, supported, false, incremental));
        const std::array<md::RuntimeEvidence, 2> delta{{
            {"Lapi/Foo;->missing()V", 7}, {"Lapi/Foo;->other()V", 2}}};
        const auto changed = md::applyRuntimeEvidence(incremental, delta);
        assert(std::find(changed.begin(), changed.end(), "Lapi/Foo;->next()V") != changed.end());
        const auto liveMissing = incremental.symbolIndex.find("Lapi/Foo;->missing()V");
        assert(liveMissing != incremental.symbolIndex.end());
        assert(incremental.index.demands[liveMissing->second].runtimeHits == 7);
        assert(incremental.index.demands[liveMissing->second].familyRuntimeHits == 9);
        assert(!incremental.priorityOrderDirty);  // Legacy API preserves eager ordering.

        md::IncrementalDemandState batched;
        assert(md::initializeIncrementalDemandState(report, entries, supported, false, batched));
        const auto deferredChanged = md::applyRuntimeEvidenceDeferred(batched, delta);
        assert(!deferredChanged.empty() && batched.priorityOrderDirty);
        const auto stableLookup = batched.symbolIndex.find("Lapi/Foo;->missing()V");
        assert(stableLookup != batched.symbolIndex.end());
        md::materializeIncrementalDemandOrder(batched);
        assert(!batched.priorityOrderDirty);
        assert(batched.symbolIndex.contains("Lapi/Foo;->missing()V"));

        const std::array<std::string, 1> blockers{{"Lapi/Foo;->missing()V"}};
        md::RefinementPlan refinement;
        md::RefinementOptions refinementOptions;
        refinementOptions.maximumDepth = 2;
        assert(md::buildRefinementPlan(report, index, blockers, refinementOptions, refinement));
        const auto hasNode = [&](std::string_view symbol, auto predicate) {
            const auto found = std::find_if(refinement.nodes.begin(), refinement.nodes.end(),
                [&](const auto& node) { return node.symbol == symbol; });
            return found != refinement.nodes.end() && predicate(*found);
        };
        assert(hasNode("Lapp/Main;->start()V", [](const auto& node) { return node.upstream; }));
        assert(hasNode("Lapi/Foo;->next()V", [](const auto& node) { return node.downstream; }));
        assert(hasNode("Lapi/Foo;->other()V", [](const auto& node) { return node.familyRelated; }));
        assert(hasNode("Lapi/Peer;->probe()V", [](const auto& node) { return node.contextPeer; }));
        assert(std::find(refinement.frontier.begin(), refinement.frontier.end(),
                         "Lapi/Foo;->next()V") != refinement.frontier.end());
        assert(std::find(refinement.frontier.begin(), refinement.frontier.end(),
                         "Lapi/Peer;->probe()V") != refinement.frontier.end());
    }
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
