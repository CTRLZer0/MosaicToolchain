#pragma once

#include <cstddef>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <mosaic/core/Status.h>

namespace mosaic::dependency {

struct ObjCABIRecord {
  bool classMethod = false;
  std::string className;
  std::string selector;
  std::string encoding;

  bool operator==(const ObjCABIRecord &) const = default;
};

class ObjCABICatalog final {
public:
  static constexpr std::string_view kHeader = "MOSAIC-OBJC-ABI\t1";
  static constexpr std::size_t kMaximumRecords = 16'384;
  static constexpr std::size_t kMaximumBytes = 4U * 1024U * 1024U;

  core::Status loadText(std::string_view text,
                        bool allowLegacyHeaderless = false);
  core::Status loadFile(const std::filesystem::path &path,
                        bool allowLegacyHeaderless = false);
  core::Status add(ObjCABIRecord record);
  core::Status merge(const ObjCABICatalog &other);

  [[nodiscard]] std::optional<ObjCABIRecord> lookup(std::string_view className,
                                                    std::string_view selector,
                                                    bool classMethod) const;
  [[nodiscard]] std::vector<ObjCABIRecord> records() const;
  [[nodiscard]] std::size_t size() const noexcept { return records_.size(); }
  [[nodiscard]] bool empty() const noexcept { return records_.empty(); }

  core::Status encode(std::string &text) const;

private:
  static std::string key(std::string_view className, std::string_view selector,
                         bool classMethod);

  std::vector<ObjCABIRecord> records_;
  std::unordered_map<std::string, std::size_t> index_;
};

} // namespace mosaic::dependency
