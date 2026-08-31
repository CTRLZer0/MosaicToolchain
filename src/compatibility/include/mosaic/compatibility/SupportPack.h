/*
 * Mosaic — hot-loadable compatibility support pack.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: versioned, memory-map-friendly .mosaicpack codec shared by the
 * runtime and Compatibility Studio.
 * Changelog:
 * - 2026-08-30: carry semantic symbol contracts in the reserved SymbolTable section.
 * - 2026-08-30: add explicit resource limits and structural hardening errors.
 * - 2026-08-29: add deterministic directory loading for runtime hot updates.
 * - 2026-08-29: initial binary format, integrity validation and registry bridge.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include <mosaic/compatibility/SemanticContract.h>
#include <mosaic/compatibility/ShimRegistry.h>

namespace mosaic::compatibility {

inline constexpr char kSupportPackExtension[] = ".mosaicpack";
inline constexpr uint16_t kSupportPackFormatMajor = 1;
inline constexpr uint16_t kSupportPackFormatMinor = 0;
inline constexpr size_t kSupportPackMaxBytes = 64 * 1024 * 1024;
inline constexpr uint32_t kSupportPackMaxSections = 64;
inline constexpr uint32_t kSupportPackMaxDescriptors = 65536;
inline constexpr uint32_t kSupportPackMaxSemanticContracts = 65536;
inline constexpr size_t kSupportPackMaxStringBytes = 64 * 1024;

enum class SupportPackError {
    None,
    Io,
    TooSmall,
    TooLarge,
    BadMagic,
    UnsupportedVersion,
    UnsupportedFlags,
    MalformedLayout,
    OverlappingSections,
    InvalidStringOffset,
    InvalidDescriptor,
    InvalidSemanticContract,
    DuplicateComponent,
    DuplicateSemanticContract,
    IntegrityMismatch,
};

struct SupportPackDirectoryResult {
    size_t loaded = 0;
    size_t rejected = 0;
};

/// Decoded compatibility data. DescriptorTable preserves the PR #19 shim
/// channel while SymbolTable stores trust-gated semantic contracts. Both share
/// one string pool and one integrity envelope.
class SupportPack {
public:
    SupportPack() = default;
    explicit SupportPack(std::vector<ShimDescriptor> descriptors,
                         std::vector<SemanticContract> semanticContracts = {})
        : descriptors_(std::move(descriptors)),
          semanticContracts_(std::move(semanticContracts)) {}

    static std::vector<std::byte> encode(std::span<const ShimDescriptor> descriptors);
    static std::vector<std::byte> encode(
        std::span<const ShimDescriptor> descriptors,
        std::span<const SemanticContract> semanticContracts);
    static bool decode(std::span<const std::byte> bytes, SupportPack& out,
                       SupportPackError* error = nullptr);
    static bool load(const std::filesystem::path& path, SupportPack& out,
                     SupportPackError* error = nullptr);

    /// Loads *.mosaicpack files in lexical filename order. Later packs override
    /// earlier shim descriptors and may replace semantic contracts only when
    /// SemanticContractRegistry's trust/precedence rules allow it.
    static SupportPackDirectoryResult applyDirectory(
        const std::filesystem::path& directory,
        ShimRegistry& registry,
        SemanticContractRegistry* semanticRegistry = nullptr);

    /// Applies a pack transactionally. Existing callers that only need shim
    /// routing may omit semanticRegistry and retain the PR #19 behavior.
    bool applyTo(ShimRegistry& registry,
                 SemanticContractRegistry* semanticRegistry = nullptr,
                 std::string* error = nullptr) const;

    const std::vector<ShimDescriptor>& descriptors() const noexcept { return descriptors_; }
    const std::vector<SemanticContract>& semanticContracts() const noexcept {
        return semanticContracts_;
    }

private:
    std::vector<ShimDescriptor> descriptors_;
    std::vector<SemanticContract> semanticContracts_;
};

const char* supportPackErrorName(SupportPackError error) noexcept;

}  // namespace mosaic::compatibility
