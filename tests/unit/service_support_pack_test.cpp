/*
 * Mosaic — service support-pack tests.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#include <mosaic/compatibility/ServiceSupportPack.h>
#include <mosaic/compatibility/SupportPack.h>

#include <cassert>
#include <cstddef>
#include <vector>

using namespace mosaic::compatibility;

int main() {
    ServiceContract alias;
    alias.serviceName = "com.apple.virtual-demo";
    alias.strategy = ServiceStrategy::Alias;
    alias.trust = SemanticTrust::DifferentiallyVerified;
    alias.origin = SemanticOrigin::MacOracle;
    alias.target = "dev.mosaic.virtual-demo";
    alias.precedence = 7;

    ServiceContract host;
    host.serviceName = "com.apple.verified-host";
    host.strategy = ServiceStrategy::HostService;
    host.trust = SemanticTrust::HostExact;
    host.origin = SemanticOrigin::HostIntrospection;
    host.target = "com.apple.verified-host";
    host.precedence = 9;

    const std::vector<ServiceContract> contracts{alias, host};
    const auto bytes = ServiceSupportPack::encode(contracts);
    assert(bytes.size() > 64);

    // Service-only packs remain valid v1 .mosaicpack containers to the generic
    // shim/semantic loader; its descriptor view is intentionally empty.
    SupportPack generic;
    SupportPackError genericError = SupportPackError::None;
    assert(SupportPack::decode(bytes, generic, &genericError));
    assert(generic.descriptors().empty());

    std::vector<ServiceContract> decoded;
    ServiceSupportPackError error = ServiceSupportPackError::None;
    assert(ServiceSupportPack::decode(bytes, decoded, &error));
    assert(decoded.size() == contracts.size());
    assert(decoded[0].serviceName == "com.apple.verified-host" ||
           decoded[0].serviceName == "com.apple.virtual-demo");
    for (const auto& contract : decoded) {
        assert(contract.origin == SemanticOrigin::SupportPack);
    }

    auto corrupted = bytes;
    corrupted.back() ^= std::byte{1};
    decoded.clear();
    error = ServiceSupportPackError::None;
    assert(!ServiceSupportPack::decode(corrupted, decoded, &error));
    assert(error == ServiceSupportPackError::ContainerInvalid);

    // The companion reader ignores packs that contain no ServiceTable while
    // still using the core decoder to validate their container integrity.
    const std::vector<ShimDescriptor> descriptors = {
        {"apple-ios", "appkit", "AppKit", "@rpath/Test.framework/Test",
         ShimImplementation::MosaicReimplementation,
         ShimMaturity::FunctionalSubset, "test"},
    };
    const auto descriptorPack = SupportPack::encode(descriptors);
    decoded.clear();
    assert(ServiceSupportPack::decode(descriptorPack, decoded, &error));
    assert(decoded.empty());

    std::vector<ServiceContract> duplicate{alias, alias};
    assert(ServiceSupportPack::encode(duplicate).empty());

    return 0;
}
