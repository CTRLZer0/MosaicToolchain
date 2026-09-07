#include <mosaic/compatibility/ProcessSemantics.h>
#include <mosaic/loader/MachOLoader.h>

#include <iostream>

using mosaic::compatibility::ProcessExecutionStrategy;
using mosaic::compatibility::ProcessSemanticsInspector;
using mosaic::loader::ImageInfo;
using mosaic::loader::MachOLoader;

namespace {
int fail(const char* message) {
    std::cerr << "process_semantics_test: " << message << '\n';
    return 1;
}

bool inspect(const char* path, ProcessExecutionStrategy expected,
             bool brokered, bool cloneRequired) {
    ImageInfo image;
    const auto status = MachOLoader().inspectImage(path, image);
    if (!status) {
        std::cerr << "process_semantics_test: inspect failed: " << status.message << '\n';
        return false;
    }
    const auto profile = ProcessSemanticsInspector().inspect(image);
    if (profile.strategy != expected || profile.brokerVirtualizable != brokered ||
        profile.requiresAddressSpaceClone != cloneRequired ||
        profile.importedProcessSymbols.empty()) {
        std::cerr << "process_semantics_test: unexpected strategy for " << path
                  << " (strategy="
                  << mosaic::compatibility::processExecutionStrategyName(profile.strategy)
                  << ", imports=" << profile.importedProcessSymbols.size() << ")\n";
        return false;
    }
    return true;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc != 4) return fail("expected broker, fork-exec and clone fixtures");
    if (!inspect(argv[1], ProcessExecutionStrategy::Brokered, true, false))
        return fail("broker fixture was not classified as brokered");
    if (!inspect(argv[2], ProcessExecutionStrategy::ForkExecRewrite, true, false))
        return fail("fork/exec fixture was not classified as rewriteable");
    if (!inspect(argv[3], ProcessExecutionStrategy::GuestProcessClone, false, true))
        return fail("fork-only fixture was not classified as clone-required");
    std::cout << "process semantics contracts: ok\n";
    return 0;
}
