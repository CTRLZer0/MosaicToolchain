// Mosaic — declarative application compatibility profiles.
// SPDX-License-Identifier: AGPL-3.0-only
#pragma once

#include <optional>
#include <string>
#include <vector>

#include <mosaic/core/Status.h>

namespace mosaic::compatibility {

enum class CompatibilityState {
    Ready,
    PreparationRequired,
    Experimental,
    Unsupported,
};

enum class ExecutionPreference {
    Auto,
    Native,
    AOT,
    DebugJIT,
    Interpreter,
};

struct ApplicationIdentity {
    std::string bundleIdentifier;
    std::string executableName;
    std::string version;
};

struct CompatibilityProfile {
    std::string id;
    ApplicationIdentity match;
    CompatibilityState state = CompatibilityState::Experimental;
    ExecutionPreference executionPreference = ExecutionPreference::Auto;
    std::vector<std::string> requiredFrameworks;
    std::vector<std::string> environmentOverrides;
    std::vector<std::string> featureFlags;
    std::string notes;

    bool matches(const ApplicationIdentity& identity) const;
};

/// Loads small, reviewable profile files instead of embedding application
/// names or workarounds in the runtime. The format is deliberately line based
/// so packs can be inspected and merged without a third-party parser:
/// `key=value`, with repeated keys for framework/flag/override entries.
class CompatibilityDatabase {
public:
    core::Status loadDirectory(const std::string& directoryPath);
    core::Status loadFile(const std::string& path);
    void addProfile(CompatibilityProfile profile);

    std::optional<CompatibilityProfile> resolve(const ApplicationIdentity& identity) const;
    const std::vector<CompatibilityProfile>& profiles() const { return profiles_; }

private:
    std::vector<CompatibilityProfile> profiles_;
};

const char* compatibilityStateName(CompatibilityState state);
const char* executionPreferenceName(ExecutionPreference preference);

}  // namespace mosaic::compatibility
