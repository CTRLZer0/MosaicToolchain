#include <mosaic/dependency/ObjCABICatalog.h>

#include <algorithm>
#include <array>
#include <fstream>
#include <limits>
#include <utility>

namespace mosaic::dependency {
namespace {

constexpr std::size_t kMaximumClassLength = 256;
constexpr std::size_t kMaximumSelectorLength = 1'024;
constexpr std::size_t kMaximumEncodingLength = 4'096;

core::Status invalid(std::string_view message) {
  return core::Status::error(core::StatusCode::InvalidFormat, message);
}

core::Status validateRecord(const ObjCABIRecord &record) {
  if (record.className.empty() || record.selector.empty() ||
      record.encoding.empty()) {
    return invalid("Objective-C ABI catalog record is incomplete");
  }
  if (record.className.size() > kMaximumClassLength) {
    return invalid("Objective-C ABI class name exceeds safety limit");
  }
  if (record.selector.size() > kMaximumSelectorLength) {
    return invalid("Objective-C ABI selector exceeds safety limit");
  }
  if (record.encoding.size() > kMaximumEncodingLength) {
    return invalid("Objective-C ABI encoding exceeds safety limit");
  }
  if (record.className.find('\0') != std::string::npos ||
      record.selector.find('\0') != std::string::npos ||
      record.encoding.find('\0') != std::string::npos) {
    return invalid("Objective-C ABI catalog field contains NUL");
  }
  return core::Status::ok();
}

core::Status unescape(std::string_view value, std::string &output) {
  output.clear();
  output.reserve(value.size());
  for (std::size_t index = 0; index < value.size(); ++index) {
    if (value[index] != '\\') {
      output.push_back(value[index]);
      continue;
    }
    if (++index >= value.size()) {
      return invalid("Objective-C ABI escape ends at end of field");
    }
    switch (value[index]) {
    case '\\':
      output.push_back('\\');
      break;
    case 't':
      output.push_back('\t');
      break;
    case 'n':
      output.push_back('\n');
      break;
    case 'r':
      output.push_back('\r');
      break;
    default:
      return invalid("Objective-C ABI field contains unknown escape");
    }
  }
  return core::Status::ok();
}
std::string escape(std::string_view value) {
  std::string output;
  output.reserve(value.size());
  for (const char ch : value) {
    switch (ch) {
    case '\\':
      output += "\\\\";
      break;
    case '\t':
      output += "\\t";
      break;
    case '\n':
      output += "\\n";
      break;
    case '\r':
      output += "\\r";
      break;
    default:
      output.push_back(ch);
      break;
    }
  }
  return output;
}

core::Status parseRecord(std::string_view line, ObjCABIRecord &record) {
  std::array<std::string_view, 4> fields{};
  std::size_t field = 0;
  std::size_t begin = 0;
  for (std::size_t index = 0; index <= line.size(); ++index) {
    if (index != line.size() && line[index] != '\t')
      continue;
    if (field >= fields.size()) {
      return invalid("Objective-C ABI catalog record has too many fields");
    }
    fields[field++] = line.substr(begin, index - begin);
    begin = index + 1U;
  }
  if (field != fields.size()) {
    return invalid("Objective-C ABI catalog record must have four fields");
  }
  if (fields[0] == "C") {
    record.classMethod = true;
  } else if (fields[0] == "I") {
    record.classMethod = false;
  } else {
    return invalid("Objective-C ABI catalog method kind must be C or I");
  }
  auto status = unescape(fields[1], record.className);
  if (!status)
    return status;
  status = unescape(fields[2], record.selector);
  if (!status)
    return status;
  status = unescape(fields[3], record.encoding);
  if (!status)
    return status;
  return validateRecord(record);
}

bool recordLess(const ObjCABIRecord &left, const ObjCABIRecord &right) {
  if (left.classMethod != right.classMethod)
    return left.classMethod < right.classMethod;
  if (left.className != right.className)
    return left.className < right.className;
  return left.selector < right.selector;
}

} // namespace

std::string ObjCABICatalog::key(std::string_view className,
                                std::string_view selector, bool classMethod) {
  std::string result;
  result.reserve(className.size() + selector.size() + 3U);
  result.push_back(classMethod ? 'C' : 'I');
  result.push_back('\0');
  result.append(className);
  result.push_back('\0');
  result.append(selector);
  return result;
}

core::Status ObjCABICatalog::add(ObjCABIRecord record) {
  auto status = validateRecord(record);
  if (!status)
    return status;
  const std::string lookupKey =
      key(record.className, record.selector, record.classMethod);
  if (const auto found = index_.find(lookupKey); found != index_.end()) {
    const auto &existing = records_[found->second];
    if (existing.encoding != record.encoding) {
      return core::Status::error(core::StatusCode::IntegrityFailure,
                                 "conflicting Objective-C ABI encodings for "
                                 "the same class and selector");
    }
    return core::Status::ok();
  }
  if (records_.size() >= kMaximumRecords) {
    return core::Status::error(
        core::StatusCode::ResourceExhausted,
        "Objective-C ABI catalog exceeds record safety limit");
  }
  const std::size_t index = records_.size();
  records_.push_back(std::move(record));
  index_.emplace(std::move(lookupKey), index);
  return core::Status::ok();
}
core::Status ObjCABICatalog::merge(const ObjCABICatalog &other) {
  ObjCABICatalog updated = *this;
  for (const auto &record : other.records_) {
    auto status = updated.add(record);
    if (!status)
      return status;
  }
  *this = std::move(updated);
  return core::Status::ok();
}

std::optional<ObjCABIRecord> ObjCABICatalog::lookup(std::string_view className,
                                                    std::string_view selector,
                                                    bool classMethod) const {
  const auto found = index_.find(key(className, selector, classMethod));
  if (found == index_.end())
    return std::nullopt;
  return records_[found->second];
}

std::vector<ObjCABIRecord> ObjCABICatalog::records() const {
  auto result = records_;
  std::sort(result.begin(), result.end(), recordLess);
  return result;
}

core::Status ObjCABICatalog::loadText(std::string_view text,
                                      bool allowLegacyHeaderless) {
  if (text.size() > kMaximumBytes) {
    return core::Status::error(
        core::StatusCode::ResourceExhausted,
        "Objective-C ABI catalog exceeds byte safety limit");
  }
  ObjCABICatalog parsed;
  std::size_t cursor = 0;
  bool sawHeader = false;
  bool firstLine = true;
  while (cursor < text.size()) {
    const std::size_t end = text.find('\n', cursor);
    const std::size_t length =
        end == std::string_view::npos ? text.size() - cursor : end - cursor;
    std::string_view line = text.substr(cursor, length);
    if (!line.empty() && line.back() == '\r')
      line.remove_suffix(1U);
    cursor = end == std::string_view::npos ? text.size() : end + 1U;

    if (firstLine) {
      firstLine = false;
      if (line == kHeader) {
        sawHeader = true;
        continue;
      }
      if (!allowLegacyHeaderless) {
        return invalid("Objective-C ABI catalog has an unsupported header");
      }
    }
    if (line.empty()) {
      return invalid("Objective-C ABI catalog contains an empty record");
    }
    ObjCABIRecord record;
    auto status = parseRecord(line, record);
    if (!status)
      return status;
    status = parsed.add(std::move(record));
    if (!status)
      return status;
  }
  if (!sawHeader && !allowLegacyHeaderless) {
    return invalid("Objective-C ABI catalog is missing its header");
  }
  *this = std::move(parsed);
  return core::Status::ok();
}

core::Status ObjCABICatalog::loadFile(const std::filesystem::path &path,
                                      bool allowLegacyHeaderless) {
  std::error_code error;
  const auto size = std::filesystem::file_size(path, error);
  if (error) {
    return core::Status::error(core::StatusCode::NotFound,
                               "Objective-C ABI catalog file is not readable");
  }
  if (size > kMaximumBytes) {
    return core::Status::error(
        core::StatusCode::ResourceExhausted,
        "Objective-C ABI catalog exceeds byte safety limit");
  }
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    return core::Status::error(
        core::StatusCode::NotFound,
        "Objective-C ABI catalog file could not be opened");
  }
  std::string text(static_cast<std::size_t>(size), '\0');
  if (!text.empty())
    input.read(text.data(), static_cast<std::streamsize>(text.size()));
  if (!input && !text.empty()) {
    return core::Status::error(core::StatusCode::InvalidFormat,
                               "Objective-C ABI catalog file is truncated");
  }
  return loadText(text, allowLegacyHeaderless);
}
core::Status ObjCABICatalog::encode(std::string &text) const {
  text.clear();
  text.reserve(
      std::min<std::size_t>(kMaximumBytes, records_.size() * 48U + 32U));
  text.append(kHeader);
  text.push_back('\n');
  for (const auto &record : records()) {
    text.push_back(record.classMethod ? 'C' : 'I');
    text.push_back('\t');
    text.append(escape(record.className));
    text.push_back('\t');
    text.append(escape(record.selector));
    text.push_back('\t');
    text.append(escape(record.encoding));
    text.push_back('\n');
    if (text.size() > kMaximumBytes) {
      text.clear();
      return core::Status::error(
          core::StatusCode::ResourceExhausted,
          "Objective-C ABI catalog exceeds byte safety limit");
    }
  }
  return core::Status::ok();
}

} // namespace mosaic::dependency
