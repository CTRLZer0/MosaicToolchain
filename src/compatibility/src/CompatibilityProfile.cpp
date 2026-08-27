// Mosaic — declarative application compatibility profiles.
// SPDX-License-Identifier: AGPL-3.0-only
#include <mosaic/compatibility/CompatibilityProfile.h>

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>

namespace mosaic::compatibility {

namespace {

std::string trim(std::string value) {
    const auto notSpace = [](unsigned char character) { return std::isspace(character) == 0; };
    value.erase(value.begin(), std::find_if(value.begin(), value.end(), notSpace));
    value.erase(std::find_if(value.rbegin(), value.rend(), notSpace).base(), value.end());
    return value;
}

std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char character) {
        return static_cast<char>(std::tolower(character));
    });
    return value;
}

std::optional<CompatibilityState> parseState(std::string value) {
    value = lower(trim(std::move(value)));
    if (value == "ready") return CompatibilityState::Ready;
    if (value == "preparation_required" || value == "preparation-required") {
        return CompatibilityState::PreparationRequired;
    }
    if (value == "experimental") return CompatibilityState::Experimental;
    if (value == "unsupported") return CompatibilityState::Unsupported;
    return std::nullopt;
}

std::optional<ExecutionPreference> parsePreference(std::string value) {
    value = lower(trim(std::move(value)));
    if (value == "auto") return ExecutionPreference::Auto;
    if (value == "native") return ExecutionPreference::Native;
    if (value == "aot") return ExecutionPreference::AOT;
    if (value == "debug_jit" || value == "debug-jit") return ExecutionPreference::DebugJIT;
    if (value == "interpreter") return ExecutionPreference::Interpreter;
    return std::nullopt;
}

core::Status parseError(const std::string& path, size_t line, const std::string& message) {
    return core::Status::error(core::StatusCode::InvalidFormat,
                               path + ":" + std::to_string(line) + ": " + message);
}

}  // namespace

bool CompatibilityProfile::matches(const ApplicationIdentity& identity) const {
    const auto matchesField = [](const std::string& pattern, const std::string& value) {
        return pattern.empty() || pattern == "*" || pattern == value;
    };
    return matchesField(match.bundleIdentifier, identity.bundleIdentifier) &&
           matchesField(match.executableName, identity.executableName) &&
           matchesField(match.version, identity.version);
}

core::Status CompatibilityDatabase::loadDirectory(const std::string& directoryPath) {
    std::error_code error;
    if (!std::filesystem::is_directory(directoryPath, error)) {
        return core::Status::error(core::StatusCode::NotFound,
                                   "compatibility profile directory not found: " + directoryPath);
    }
    std::vector<std::filesystem::path> paths;
    for (const auto& entry : std::filesystem::directory_iterator(directoryPath, error)) {
        if (error) break;
        if (entry.is_regular_file(error) && entry.path().extension() == ".profile") {
            paths.push_back(entry.path());
        }
        error.clear();
    }
    if (error) {
        return core::Status::error(core::StatusCode::InternalError,
                                   "unable to enumerate compatibility profiles: " + directoryPath);
    }
    std::sort(paths.begin(), paths.end());
    for (const auto& path : paths) {
        auto status = loadFile(path.string());
        if (!status) return status;
    }
    return core::Status::ok();
}

core::Status CompatibilityDatabase::loadFile(const std::string& path) {
    std::ifstream stream(path);
    if (!stream) {
        return core::Status::error(core::StatusCode::NotFound,
                                   "compatibility profile not found: " + path);
    }

    CompatibilityProfile profile;
    std::string line;
    size_t lineNumber = 0;
    while (std::getline(stream, line)) {
        ++lineNumber;
        line = trim(std::move(line));
        if (line.empty() || line.front() == '#') continue;
        const auto separator = line.find('=');
        if (separator == std::string::npos) {
            return parseError(path, lineNumber, "expected key=value");
        }
        const std::string key = lower(trim(line.substr(0, separator)));
        const std::string value = trim(line.substr(separator + 1));
        if (key == "id") profile.id = value;
        else if (key == "bundle_identifier" || key == "bundle-id") {
            profile.match.bundleIdentifier = value;
        } else if (key == "executable" || key == "executable_name") {
            profile.match.executableName = value;
        } else if (key == "version") profile.match.version = value;
        else if (key == "state") {
            const auto state = parseState(value);
            if (!state) return parseError(path, lineNumber, "unknown compatibility state");
            profile.state = *state;
        } else if (key == "provider" || key == "execution") {
            const auto preference = parsePreference(value);
            if (!preference) return parseError(path, lineNumber, "unknown execution provider");
            profile.executionPreference = *preference;
        } else if (key == "framework" || key == "required_framework") {
            profile.requiredFrameworks.push_back(value);
        } else if (key == "override" || key == "environment") {
            profile.environmentOverrides.push_back(value);
        } else if (key == "flag" || key == "feature_flag") {
            profile.featureFlags.push_back(value);
        } else if (key == "notes" || key == "note") {
            profile.notes = value;
        } else {
            return parseError(path, lineNumber, "unknown profile key '" + key + "'");
        }
    }
    if (profile.id.empty()) return parseError(path, lineNumber, "profile id is required");
    if (profile.match.bundleIdentifier.empty() && profile.match.executableName.empty()) {
        return parseError(path, lineNumber, "a bundle identifier or executable is required");
    }
    addProfile(std::move(profile));
    return core::Status::ok();
}

void CompatibilityDatabase::addProfile(CompatibilityProfile profile) {
    const auto existing = std::find_if(profiles_.begin(), profiles_.end(), [&](const auto& item) {
        return item.id == profile.id;
    });
    if (existing != profiles_.end()) {
        *existing = std::move(profile);
    } else {
        profiles_.push_back(std::move(profile));
    }
}

std::optional<CompatibilityProfile> CompatibilityDatabase::resolve(
    const ApplicationIdentity& identity) const {
    // Prefer the most specific profile: bundle id, executable, then version.
    const CompatibilityProfile* best = nullptr;
    size_t bestScore = 0;
    for (const auto& profile : profiles_) {
        if (!profile.matches(identity)) continue;
        size_t score = 0;
        if (!profile.match.bundleIdentifier.empty() && profile.match.bundleIdentifier != "*") score += 4;
        if (!profile.match.executableName.empty() && profile.match.executableName != "*") score += 2;
        if (!profile.match.version.empty() && profile.match.version != "*") score += 1;
        if (best == nullptr || score > bestScore) {
            best = &profile;
            bestScore = score;
        }
    }
    return best == nullptr ? std::nullopt : std::optional<CompatibilityProfile>(*best);
}

const char* compatibilityStateName(CompatibilityState state) {
    switch (state) {
        case CompatibilityState::Ready: return "Ready";
        case CompatibilityState::PreparationRequired: return "Preparation required";
        case CompatibilityState::Experimental: return "Experimental";
        case CompatibilityState::Unsupported: return "Unsupported";
    }
    return "Unknown";
}

const char* executionPreferenceName(ExecutionPreference preference) {
    switch (preference) {
        case ExecutionPreference::Auto: return "Auto";
        case ExecutionPreference::Native: return "Native";
        case ExecutionPreference::AOT: return "AOT";
        case ExecutionPreference::DebugJIT: return "Debug JIT";
        case ExecutionPreference::Interpreter: return "Interpreter";
    }
    return "Unknown";
}

}  // namespace mosaic::compatibility
