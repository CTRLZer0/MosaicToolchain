/*
 * Mosaic — portable compatibility support project codec.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: project validation, filesystem I/O and enum conversion.
 * Changelog:
 * - 2026-08-30: validate UTF-8/NUL/field bounds and persist projects atomically.
 * - 2026-08-30: preserve precise validation errors on save.
 * - 2026-08-30: initial portable codec shared by GUI, CLI and mobile engine.
 */
#include <mosaic/compatibility/SupportProject.h>

#include "AtomicFile.h"
#include "TextValidation.h"

#include <fstream>
#include <span>
#include <unordered_set>

namespace mosaic::compatibility {

namespace {
void setError(SupportProjectError* error, SupportProjectError value) {
    if (error != nullptr) *error = value;
}

bool validProjectText(const SupportProjectDocument& project) {
    using detail::isValidTextField;
    if (!isValidTextField(project.name, kSupportProjectMaxNameBytes, false) ||
        !isValidTextField(project.identifier, kSupportProjectMaxIdentifierBytes, false) ||
        !isValidTextField(project.version, kSupportProjectMaxVersionBytes, false) ||
        !isValidTextField(project.minimumMosaicVersion, kSupportProjectMaxVersionBytes, false)) {
        return false;
    }

    for (const auto& shim : project.shims) {
        if (!isValidTextField(shim.sdk, kSupportProjectMaxSdkBytes, false) ||
            !isValidTextField(shim.category, kSupportProjectMaxCategoryBytes, false) ||
            !isValidTextField(shim.component, kSupportProjectMaxComponentBytes, false) ||
            !isValidTextField(shim.runtimeInstallName, kSupportProjectMaxInstallNameBytes, true) ||
            !isValidTextField(shim.notes, kSupportProjectMaxNotesBytes, true)) {
            return false;
        }
    }
    return true;
}
}  // namespace

bool SupportProjectCodec::validate(const SupportProjectDocument& project,
                                   SupportProjectError* error) {
    setError(error, SupportProjectError::None);
    if (project.formatVersion != kSupportProjectFormatVersion) {
        setError(error, SupportProjectError::UnsupportedVersion);
        return false;
    }
    if (project.shims.size() > kSupportProjectMaxShims || !validProjectText(project)) {
        setError(error, SupportProjectError::InvalidField);
        return false;
    }

    std::unordered_set<std::string_view> components;
    components.reserve(project.shims.size());
    for (const auto& shim : project.shims) {
        if (!components.emplace(shim.component).second) {
            setError(error, SupportProjectError::DuplicateComponent);
            return false;
        }
    }
    return true;
}

bool SupportProjectCodec::load(const std::filesystem::path& path, SupportProjectDocument& out,
                               SupportProjectError* error) {
    setError(error, SupportProjectError::None);
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream) {
        setError(error, SupportProjectError::Io);
        return false;
    }
    const std::streampos end = stream.tellg();
    if (end < 0 || static_cast<uint64_t>(end) > kSupportProjectMaxBytes) {
        setError(error, end < 0 ? SupportProjectError::Io : SupportProjectError::TooLarge);
        return false;
    }
    std::string json(static_cast<size_t>(end), '\0');
    stream.seekg(0, std::ios::beg);
    if (!json.empty() && !stream.read(json.data(), static_cast<std::streamsize>(json.size()))) {
        setError(error, SupportProjectError::Io);
        return false;
    }
    return decode(json, out, error);
}

bool SupportProjectCodec::save(const std::filesystem::path& path,
                               const SupportProjectDocument& project,
                               SupportProjectError* error) {
    setError(error, SupportProjectError::None);
    if (!validate(project, error)) return false;
    const std::string json = encode(project);
    if (json.empty() || json.size() > kSupportProjectMaxBytes) {
        setError(error, json.size() > kSupportProjectMaxBytes
                            ? SupportProjectError::TooLarge
                            : SupportProjectError::InvalidField);
        return false;
    }
    if (!detail::writeFileAtomically(path, std::span<const char>(json.data(), json.size()))) {
        setError(error, SupportProjectError::Io);
        return false;
    }
    return true;
}

const char* supportProjectErrorName(SupportProjectError error) noexcept {
    switch (error) {
        case SupportProjectError::None: return "none";
        case SupportProjectError::Io: return "io";
        case SupportProjectError::TooLarge: return "too-large";
        case SupportProjectError::MalformedJson: return "malformed-json";
        case SupportProjectError::UnsupportedVersion: return "unsupported-version";
        case SupportProjectError::InvalidField: return "invalid-field";
        case SupportProjectError::DuplicateComponent: return "duplicate-component";
    }
    return "unknown";
}

const char* supportProjectImplementationName(ShimImplementation implementation) noexcept {
    switch (implementation) {
        case ShimImplementation::NativeForwarded: return "nativeForwarded";
        case ShimImplementation::NativeAugmented: return "nativeAugmented";
        case ShimImplementation::MosaicReimplementation: return "mosaicReimplementation";
        case ShimImplementation::CompatibilityFallback: return "compatibilityFallback";
    }
    return "compatibilityFallback";
}

const char* supportProjectMaturityName(ShimMaturity maturity) noexcept {
    switch (maturity) {
        case ShimMaturity::Implemented: return "implemented";
        case ShimMaturity::FunctionalSubset: return "functionalSubset";
        case ShimMaturity::Fallback: return "fallback";
        case ShimMaturity::StubOnly: return "stubOnly";
    }
    return "fallback";
}

bool parseSupportProjectImplementation(std::string_view value, ShimImplementation& out) noexcept {
    if (value == "nativeForwarded") out = ShimImplementation::NativeForwarded;
    else if (value == "nativeAugmented") out = ShimImplementation::NativeAugmented;
    else if (value == "mosaicReimplementation") out = ShimImplementation::MosaicReimplementation;
    else if (value == "compatibilityFallback") out = ShimImplementation::CompatibilityFallback;
    else return false;
    return true;
}

bool parseSupportProjectMaturity(std::string_view value, ShimMaturity& out) noexcept {
    if (value == "implemented") out = ShimMaturity::Implemented;
    else if (value == "functionalSubset") out = ShimMaturity::FunctionalSubset;
    else if (value == "fallback") out = ShimMaturity::Fallback;
    else if (value == "stubOnly") out = ShimMaturity::StubOnly;
    else return false;
    return true;
}

}  // namespace mosaic::compatibility
