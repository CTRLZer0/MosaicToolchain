#include <mosaic/dependency/Engine.h>
#include <mosaic/dependency/Builtins.h>

#include <algorithm>
#include <fstream>
#include <utility>

namespace mosaic::dependency {
namespace {
constexpr std::size_t kProbeBytes = 4096;

std::vector<std::byte> readPrefix(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return {};
    std::vector<std::byte> bytes(kProbeBytes);
    input.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
    bytes.resize(static_cast<std::size_t>(input.gcount()));
    return bytes;
}

std::filesystem::path normalizedAbsolute(const std::filesystem::path& path) {
    std::error_code ec;
    auto absolute = std::filesystem::absolute(path, ec);
    return (ec ? path : absolute).lexically_normal();
}

void normalizeInputs(const InspectionRequest& request, InspectionReport& report) {
    auto addFile = [&](const std::filesystem::path& path) {
        std::error_code ec;
        if (!std::filesystem::is_regular_file(path, ec) || ec) return;
        report.inputs.push_back({normalizedAbsolute(path), InputObservationKind::File});
    };
    addFile(request.root);
    for (const auto& image : report.images) addFile(image.path);
    for (auto& input : report.inputs) input.path = normalizedAbsolute(input.path);
    std::sort(report.inputs.begin(), report.inputs.end(), [](const auto& lhs, const auto& rhs) {
        if (lhs.path != rhs.path) return lhs.path.generic_string() < rhs.path.generic_string();
        return static_cast<int>(lhs.kind) < static_cast<int>(rhs.kind);
    });
    report.inputs.erase(std::unique(report.inputs.begin(), report.inputs.end(), [](const auto& lhs, const auto& rhs) {
        return lhs.path == rhs.path && lhs.kind == rhs.kind;
    }), report.inputs.end());
}
}

core::Status Engine::registerBackend(std::unique_ptr<Backend> backendValue) {
    if (!backendValue || backendValue->id().empty()) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "dependency backend must have a non-empty id");
    }
    if (backend(backendValue->id()) != nullptr) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "dependency backend id is already registered");
    }
    backends_.push_back(std::move(backendValue));
    return core::Status::ok();
}

const Backend* Engine::backend(std::string_view id) const noexcept {
    const auto match = std::find_if(backends_.begin(), backends_.end(),
        [id](const auto& candidate) { return candidate->id() == id; });
    return match == backends_.end() ? nullptr : match->get();
}

std::vector<std::string> Engine::backendIDs() const {
    std::vector<std::string> result;
    result.reserve(backends_.size());
    for (const auto& item : backends_) result.emplace_back(item->id());
    return result;
}

core::Status Engine::inspect(const InspectionRequest& request, InspectionReport& report) const {
    if (request.root.empty()) {
        return core::Status::error(core::StatusCode::InvalidArgument,
                                   "inspection root must not be empty");
    }
    if (!std::filesystem::is_regular_file(request.root)) {
        return core::Status::error(core::StatusCode::NotFound,
                                   "inspection root is not a regular file");
    }
    const auto prefix = readPrefix(request.root);
    if (prefix.empty()) {
        return core::Status::error(core::StatusCode::InvalidFormat,
                                   "inspection root is empty or unreadable");
    }

    const Backend* selected = nullptr;
    int bestScore = 0;
    for (const auto& candidate : backends_) {
        const int score = std::clamp(candidate->probe(request, prefix), 0, 100);
        if (score > bestScore) {
            bestScore = score;
            selected = candidate.get();
        }
    }
    if (selected == nullptr) {
        return core::Status::error(core::StatusCode::Unsupported,
                                   "no dependency backend recognizes the artifact");
    }
    auto status = selected->inspect(request, report);
    if (status) {
        if (report.backend.empty()) report.backend = std::string(selected->id());
        normalizeInputs(request, report);
    }
    return status;
}

Engine makeDefaultEngine() {
    Engine engine;
    (void)engine.registerBackend(makeMachOBackend());
    (void)engine.registerBackend(makeAndroidBackend());
    (void)engine.registerBackend(makeHeaderProbeBackend());
    return engine;
}

}  // namespace mosaic::dependency
