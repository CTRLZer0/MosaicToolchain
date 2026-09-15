#include <mosaic/dependency/SupportCatalog.h>

#include <algorithm>
#include <fstream>
#include <string_view>

namespace mosaic::dependency {
namespace {

core::Status invalid(std::string message) {
    return core::Status::error(core::StatusCode::InvalidFormat, std::move(message));
}

std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r");
    return value.substr(first, last - first + 1U);
}

std::vector<std::string_view> fields(std::string_view line) {
    std::vector<std::string_view> out;
    std::size_t start = 0;
    while (true) {
        const auto tab = line.find('\t', start);
        out.push_back(line.substr(start, tab == std::string_view::npos ? line.size() - start : tab - start));
        if (tab == std::string_view::npos) break;
        start = tab + 1U;
    }
    return out;
}

void insertUnique(std::vector<std::string>& values, std::string_view value) {
    if (value.empty()) return;
    if (std::find(values.begin(), values.end(), value) == values.end()) values.emplace_back(value);
}

}  // namespace

core::Status loadSupportedSymbols(const std::filesystem::path& path,
                                  std::vector<std::string>& out) {
    out.clear();
    std::ifstream input(path);
    if (!input) return core::Status::error(core::StatusCode::NotFound,
                                           "cannot read dependency support catalog");
    std::string firstLine;
    if (!std::getline(input, firstLine)) return core::Status::ok();
    if (firstLine == "MOSAIC-C-ABI\t1") {
        std::string line;
        std::size_t lineNumber = 1;
        while (std::getline(input, line)) {
            ++lineNumber;
            if (line.empty()) continue;
            const auto parts = fields(line);
            if (parts.size() != 9U || (parts[0] != "F" && parts[0] != "D"))
                return invalid("malformed MOSAIC-C-ABI support record at line " +
                               std::to_string(lineNumber));
            // A typed contract is not necessarily executable. A recipe is the
            // Engine's evidence that the runtime knows how to realize it.
            if (!parts[8].empty()) insertUnique(out, parts[2]);
        }
    } else {
        auto value = trim(std::move(firstLine));
        if (!value.empty() && value.front() != '#') insertUnique(out, value);
        std::string line;
        while (std::getline(input, line)) {
            value = trim(std::move(line));
            if (!value.empty() && value.front() != '#') insertUnique(out, value);
        }
    }
    std::sort(out.begin(), out.end());
    return core::Status::ok();
}

}  // namespace mosaic::dependency
