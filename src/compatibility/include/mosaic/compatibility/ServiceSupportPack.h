/*
 * Mosaic — service-table companion for .mosaicpack containers.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: encodes and layers virtual bootstrap/XPC service contracts without
 * coupling the core support-pack descriptor/semantic codec to the IPC module.
 * Changelog:
 * - 2026-08-30: initial ServiceTable (section type 8) companion codec.
 */
#pragma once

#include <cstddef>
#include <filesystem>
#include <span>
#include <string>
#include <vector>

#include <mosaic/compatibility/ServiceContract.h>

namespace mosaic::compatibility {

enum class ServiceSupportPackError {
    None,
    Io,
    TooLarge,
    ContainerInvalid,
    DuplicateSection,
    InvalidSection,
    InvalidStringOffset,
    InvalidContract,
    DuplicateService,
};

struct ServiceSupportPackDirectoryResult {
    size_t filesLoaded = 0;
    size_t filesRejected = 0;
    size_t contractsInstalled = 0;
};

/// ServiceTable is an extension section inside the existing .mosaicpack v1
/// container. The generic SupportPack decoder deliberately tolerates unknown
/// well-formed sections, so descriptor/semantic packs and service-only packs
/// can coexist without changing the core codec or its hot-path consumers.
class ServiceSupportPack {
public:
    static std::vector<std::byte> encode(std::span<const ServiceContract> contracts);

    static bool decode(std::span<const std::byte> bytes,
                       std::vector<ServiceContract>& out,
                       ServiceSupportPackError* error = nullptr);

    static bool load(const std::filesystem::path& path,
                     std::vector<ServiceContract>& out,
                     ServiceSupportPackError* error = nullptr);

    /// Loads .mosaicpack files in lexical order. Each valid file is applied
    /// atomically to a registry; later files receive higher deterministic
    /// precedence at equal semantic trust.
    static ServiceSupportPackDirectoryResult applyDirectory(
        const std::filesystem::path& directory,
        ServiceContractRegistry& registry);
};

const char* serviceSupportPackErrorName(ServiceSupportPackError error) noexcept;

}  // namespace mosaic::compatibility
