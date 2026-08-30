/*
 * Mosaic — service compatibility contract tests.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#include <mosaic/compatibility/ServiceContract.h>

#include <cassert>
#include <string>

using namespace mosaic::compatibility;

namespace {

ServiceContract contract(std::string name, ServiceStrategy strategy,
                         SemanticTrust trust, std::string target,
                         uint32_t precedence = 0) {
    ServiceContract value;
    value.serviceName = std::move(name);
    value.strategy = strategy;
    value.trust = trust;
    value.origin = SemanticOrigin::SupportPack;
    value.target = std::move(target);
    value.precedence = precedence;
    return value;
}

}  // namespace

int main() {
    auto observedUnsupported = contract("dev.mosaic.unsupported",
                                        ServiceStrategy::Unsupported,
                                        SemanticTrust::Observed, "");
    assert(observedUnsupported.wellFormed());
    assert(observedUnsupported.executable());

    auto verifiedHost = contract("com.apple.host",
                                 ServiceStrategy::HostService,
                                 SemanticTrust::HostExact,
                                 "com.apple.host");
    assert(verifiedHost.executable());

    auto weakAlias = contract("guest.alias", ServiceStrategy::Alias,
                              SemanticTrust::HostExact, "dev.mosaic.provider");
    assert(weakAlias.wellFormed());
    assert(!weakAlias.executable());
    weakAlias.trust = SemanticTrust::DifferentiallyVerified;
    assert(weakAlias.executable());

    auto selfAlias = weakAlias;
    selfAlias.target = selfAlias.serviceName;
    assert(!selfAlias.wellFormed());

    ServiceContractRegistry registry;
    auto first = contract("guest.service", ServiceStrategy::Alias,
                          SemanticTrust::DifferentiallyVerified,
                          "dev.mosaic.first", 10);
    std::string error;
    assert(registry.install(first, &error));
    assert(registry.install(first, &error));

    auto lowerTrust = first;
    lowerTrust.trust = SemanticTrust::Observed;
    lowerTrust.precedence = 100;
    assert(!registry.install(lowerTrust, &error));

    auto conflictingPeer = first;
    conflictingPeer.target = "dev.mosaic.conflict";
    assert(!registry.install(conflictingPeer, &error));

    auto later = first;
    later.target = "dev.mosaic.second";
    later.precedence = 11;
    assert(registry.install(later, &error));
    assert(registry.find("guest.service") != nullptr);
    assert(registry.find("guest.service")->target == "dev.mosaic.second");

    auto alphabetic = contract("aaa.service", ServiceStrategy::Unsupported,
                               SemanticTrust::Observed, "");
    assert(registry.install(alphabetic));
    const auto snapshot = registry.snapshot();
    assert(snapshot.size() == 2);
    assert(snapshot[0].serviceName == "aaa.service");
    assert(snapshot[1].serviceName == "guest.service");

    return 0;
}
