#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <memory>
#include <span>
#include <vector>

#include <mosaic/core/Status.h>
#include <mosaic/dependency/Model.h>

#include "MachOParser.h"

namespace mosaic::dependency::macho {

enum class Endian { Little, Big };

struct ThinHeader {
  bool is64 = false;
  Endian endian = Endian::Little;
};

struct SliceSelection {
  std::uint64_t offset = 0;
  std::uint64_t size = 0;
  std::optional<Architecture> advertisedArchitecture;
};

bool rangeFits(std::uint64_t offset, std::uint64_t size,
               std::uint64_t limit) noexcept;
std::uint8_t u8(std::span<const std::byte> bytes, std::uint64_t offset);
std::uint16_t u16(std::span<const std::byte> bytes, std::uint64_t offset,
                  Endian endian);
std::uint32_t u32(std::span<const std::byte> bytes, std::uint64_t offset,
                  Endian endian);
std::uint64_t u64(std::span<const std::byte> bytes, std::uint64_t offset,
                  Endian endian);

std::optional<ThinHeader> thinHeader(std::span<const std::byte> bytes);
std::optional<Architecture> architectureFor(std::uint32_t cpuType,
                                            std::uint32_t rawSubtype);
bool sameArchitectureFamily(Architecture lhs, Architecture rhs) noexcept;

class ReadOnlyFileMapping {
public:
  static core::Status open(const std::filesystem::path& path, ReadOnlyFileMapping& out);
  std::span<const std::byte> bytes() const noexcept;
  explicit operator bool() const noexcept { return static_cast<bool>(storage_); }

private:
  struct Storage;
  std::shared_ptr<Storage> storage_;
};

core::Status readFile(const std::filesystem::path &path,
                      std::vector<std::byte> &out);
core::Status selectSlice(std::span<const std::byte> file,
                         const ParseOptions &options, SliceSelection &out);

} // namespace mosaic::dependency::macho
