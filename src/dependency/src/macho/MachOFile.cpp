#include "MachOFile.h"

#include <array>
#include <fstream>
#include <limits>
#include <string_view>
#include <utility>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace mosaic::dependency::macho {

struct ReadOnlyFileMapping::Storage {
  const std::byte* data = nullptr;
  std::size_t size = 0U;
#if defined(_WIN32)
  HANDLE file = INVALID_HANDLE_VALUE;
  HANDLE mapping = nullptr;
  ~Storage() {
    if (data) UnmapViewOfFile(data);
    if (mapping) CloseHandle(mapping);
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
  }
#else
  ~Storage() {
    if (data && size != 0U) ::munmap(const_cast<std::byte*>(data), size);
  }
#endif
};

namespace {

constexpr std::uint64_t kMaximumImageBytes = 1024ULL * 1024ULL * 1024ULL;
constexpr std::uint32_t kMaximumFatArchitectures = 128U;
constexpr std::uint32_t kCpuTypeX86 = 7U;
constexpr std::uint32_t kCpuTypeArm = 12U;
constexpr std::uint32_t kCpuTypeX86_64 = 0x01000007U;
constexpr std::uint32_t kCpuTypeArm64 = 0x0100000cU;
constexpr std::uint32_t kCpuSubtypeMask = 0xff000000U;
constexpr std::uint32_t kCpuSubtypeArmV7 = 9U;
constexpr std::uint32_t kCpuSubtypeArmV7S = 11U;
constexpr std::uint32_t kCpuSubtypeArm64E = 2U;

core::Status invalid(std::string_view message) {
  return core::Status::error(core::StatusCode::InvalidFormat, message);
}

core::Status unsupported(std::string_view message) {
  return core::Status::error(core::StatusCode::Unsupported, message);
}

bool startsWith(std::span<const std::byte> bytes,
                std::array<std::uint8_t, 4> magic) {
  if (bytes.size() < magic.size())
    return false;
  for (std::size_t index = 0; index < magic.size(); ++index) {
    if (u8(bytes, index) != magic[index])
      return false;
  }
  return true;
}

int defaultArchitectureRank(Architecture architecture) {
  switch (architecture) {
  case Architecture::Arm64e:
    return 0;
  case Architecture::Arm64:
    return 1;
  case Architecture::X86_64:
    return 2;
  case Architecture::Armv7:
    return 3;
  case Architecture::Armv7s:
    return 4;
  case Architecture::X86:
    return 5;
  default:
    return 100;
  }
}

int candidateRank(Architecture architecture,
                  std::optional<Architecture> preferred) {
  if (!preferred.has_value())
    return defaultArchitectureRank(architecture);
  if (architecture == *preferred)
    return 0;
  if (sameArchitectureFamily(architecture, *preferred))
    return 1;
  return 100;
}

} // namespace

bool rangeFits(std::uint64_t offset, std::uint64_t size,
               std::uint64_t limit) noexcept {
  return offset <= limit && size <= limit - offset;
}

std::uint8_t u8(std::span<const std::byte> bytes, std::uint64_t offset) {
  return std::to_integer<std::uint8_t>(bytes[static_cast<std::size_t>(offset)]);
}

std::uint16_t u16(std::span<const std::byte> bytes, std::uint64_t offset,
                  Endian endian) {
  const std::uint16_t a = u8(bytes, offset);
  const std::uint16_t b = u8(bytes, offset + 1U);
  return endian == Endian::Little ? static_cast<std::uint16_t>(a | (b << 8U))
                                  : static_cast<std::uint16_t>((a << 8U) | b);
}

std::uint32_t u32(std::span<const std::byte> bytes, std::uint64_t offset,
                  Endian endian) {
  std::uint32_t value = 0;
  for (unsigned index = 0; index < 4U; ++index) {
    const unsigned shift =
        endian == Endian::Little ? index * 8U : (3U - index) * 8U;
    value |= static_cast<std::uint32_t>(u8(bytes, offset + index)) << shift;
  }
  return value;
}

std::uint64_t u64(std::span<const std::byte> bytes, std::uint64_t offset,
                  Endian endian) {
  std::uint64_t value = 0;
  for (unsigned index = 0; index < 8U; ++index) {
    const unsigned shift =
        endian == Endian::Little ? index * 8U : (7U - index) * 8U;
    value |= static_cast<std::uint64_t>(u8(bytes, offset + index)) << shift;
  }
  return value;
}

std::optional<ThinHeader> thinHeader(std::span<const std::byte> bytes) {
  if (startsWith(bytes, {0xceU, 0xfaU, 0xedU, 0xfeU}))
    return ThinHeader{false, Endian::Little};
  if (startsWith(bytes, {0xcfU, 0xfaU, 0xedU, 0xfeU}))
    return ThinHeader{true, Endian::Little};
  if (startsWith(bytes, {0xfeU, 0xedU, 0xfaU, 0xceU}))
    return ThinHeader{false, Endian::Big};
  if (startsWith(bytes, {0xfeU, 0xedU, 0xfaU, 0xcfU}))
    return ThinHeader{true, Endian::Big};
  return std::nullopt;
}

std::optional<Architecture> architectureFor(std::uint32_t cpuType,
                                            std::uint32_t rawSubtype) {
  const std::uint32_t subtype = rawSubtype & ~kCpuSubtypeMask;
  if (cpuType == kCpuTypeArm) {
    if (subtype == kCpuSubtypeArmV7)
      return Architecture::Armv7;
    if (subtype == kCpuSubtypeArmV7S)
      return Architecture::Armv7s;
    return std::nullopt;
  }
  if (cpuType == kCpuTypeArm64) {
    return subtype == kCpuSubtypeArm64E ? Architecture::Arm64e
                                        : Architecture::Arm64;
  }
  if (cpuType == kCpuTypeX86)
    return Architecture::X86;
  if (cpuType == kCpuTypeX86_64)
    return Architecture::X86_64;
  return std::nullopt;
}

core::Status ReadOnlyFileMapping::open(const std::filesystem::path& path,
                                              ReadOnlyFileMapping& out) {
  out.storage_.reset();
  std::error_code ec;
  const auto rawSize = std::filesystem::file_size(path, ec);
  if (ec)
    return core::Status::error(core::StatusCode::NotFound,
                               "Mach-O image size could not be read");
  if (rawSize == 0U) return invalid("Mach-O image is empty");
  if (rawSize > kMaximumImageBytes || rawSize > std::numeric_limits<std::size_t>::max())
    return core::Status::error(core::StatusCode::ResourceExhausted,
                               "Mach-O image exceeds inspection size limit");
  auto storage = std::make_shared<Storage>();
  storage->size = static_cast<std::size_t>(rawSize);
#if defined(_WIN32)
  storage->file = CreateFileW(path.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (storage->file == INVALID_HANDLE_VALUE)
    return core::Status::error(core::StatusCode::NotFound, "Mach-O image could not be mapped");
  LARGE_INTEGER mappedSize{};
  if (!GetFileSizeEx(storage->file, &mappedSize) || mappedSize.QuadPart < 0 ||
      static_cast<std::uint64_t>(mappedSize.QuadPart) != rawSize)
    return invalid("Mach-O image size changed while preparing mapping");
  storage->mapping = CreateFileMappingW(storage->file, nullptr, PAGE_READONLY, 0, 0, nullptr);
  if (!storage->mapping)
    return core::Status::error(core::StatusCode::InternalError, "Mach-O file mapping could not be created");
  const auto view = MapViewOfFile(storage->mapping, FILE_MAP_READ, 0, 0, 0);
  if (!view)
    return core::Status::error(core::StatusCode::InternalError, "Mach-O file mapping view could not be created");
  storage->data = reinterpret_cast<const std::byte*>(view);
#else
  const int fd = ::open(path.c_str(), O_RDONLY);
  if (fd < 0)
    return core::Status::error(core::StatusCode::NotFound, "Mach-O image could not be mapped");
  struct stat st{};
  if (::fstat(fd, &st) != 0 || st.st_size < 0 ||
      static_cast<std::uint64_t>(st.st_size) != rawSize) {
    ::close(fd);
    return invalid("Mach-O image size changed while preparing mapping");
  }
  void* view = ::mmap(nullptr, storage->size, PROT_READ, MAP_PRIVATE, fd, 0);
  ::close(fd);
  if (view == MAP_FAILED)
    return core::Status::error(core::StatusCode::InternalError, "Mach-O file mapping could not be created");
  storage->data = reinterpret_cast<const std::byte*>(view);
#endif
  out.storage_ = std::move(storage);
  return core::Status::ok();
}

std::span<const std::byte> ReadOnlyFileMapping::bytes() const noexcept {
  return storage_ ? std::span<const std::byte>(storage_->data, storage_->size)
                  : std::span<const std::byte>{};
}

bool sameArchitectureFamily(Architecture lhs, Architecture rhs) noexcept {
  if (lhs == rhs)
    return true;
  const bool lhsArm32 =
      lhs == Architecture::Armv7 || lhs == Architecture::Armv7s;
  const bool rhsArm32 =
      rhs == Architecture::Armv7 || rhs == Architecture::Armv7s;
  if (lhsArm32 && rhsArm32)
    return true;
  const bool lhsArm64 =
      lhs == Architecture::Arm64 || lhs == Architecture::Arm64e;
  const bool rhsArm64 =
      rhs == Architecture::Arm64 || rhs == Architecture::Arm64e;
  return lhsArm64 && rhsArm64;
}

core::Status readFile(const std::filesystem::path &path,
                      std::vector<std::byte> &out) {
  std::ifstream stream(path, std::ios::binary | std::ios::ate);
  if (!stream)
    return core::Status::error(core::StatusCode::NotFound,
                               "Mach-O image could not be opened");
  const auto end = stream.tellg();
  if (end < 0)
    return invalid("Mach-O image size could not be determined");
  const auto size = static_cast<std::uint64_t>(end);
  if (size == 0U)
    return invalid("Mach-O image is empty");
  if (size > kMaximumImageBytes ||
      size > std::numeric_limits<std::size_t>::max() ||
      size > static_cast<std::uint64_t>(
                 std::numeric_limits<std::streamsize>::max())) {
    return core::Status::error(core::StatusCode::ResourceExhausted,
                               "Mach-O image exceeds inspection size limit");
  }
  std::vector<std::byte> bytes(static_cast<std::size_t>(size));
  stream.seekg(0, std::ios::beg);
  if (!stream.read(reinterpret_cast<char *>(bytes.data()),
                   static_cast<std::streamsize>(bytes.size()))) {
    return invalid("Mach-O image could not be read completely");
  }
  out = std::move(bytes);
  return core::Status::ok();
}

core::Status selectSlice(std::span<const std::byte> file,
                         const ParseOptions &options, SliceSelection &out) {
  if (file.size() < 4U)
    return invalid("file is too small to contain a Mach-O magic");
  if (thinHeader(file).has_value()) {
    out = {0U, file.size(), std::nullopt};
    return core::Status::ok();
  }

  Endian endian;
  bool fat64 = false;
  if (startsWith(file, {0xcaU, 0xfeU, 0xbaU, 0xbeU})) {
    endian = Endian::Big;
  } else if (startsWith(file, {0xcaU, 0xfeU, 0xbaU, 0xbfU})) {
    endian = Endian::Big;
    fat64 = true;
  } else if (startsWith(file, {0xbeU, 0xbaU, 0xfeU, 0xcaU})) {
    endian = Endian::Little;
  } else if (startsWith(file, {0xbfU, 0xbaU, 0xfeU, 0xcaU})) {
    endian = Endian::Little;
    fat64 = true;
  } else {
    return unsupported("artifact is not a supported Mach-O image");
  }

  if (file.size() < 8U)
    return invalid("FAT Mach-O header is truncated");
  const std::uint32_t count = u32(file, 4U, endian);
  if (count == 0U || count > kMaximumFatArchitectures)
    return invalid("FAT Mach-O architecture count is invalid");
  const std::uint64_t entrySize = fat64 ? 32U : 20U;
  const std::uint64_t tableEnd =
      8U + static_cast<std::uint64_t>(count) * entrySize;
  if (!rangeFits(8U, static_cast<std::uint64_t>(count) * entrySize,
                 file.size())) {
    return invalid("FAT Mach-O architecture table exceeds file bounds");
  }

  int bestRank = 100;
  std::optional<SliceSelection> best;
  for (std::uint32_t index = 0; index < count; ++index) {
    const std::uint64_t entry =
        8U + static_cast<std::uint64_t>(index) * entrySize;
    const std::uint32_t cpuType = u32(file, entry, endian);
    const std::uint32_t subtype = u32(file, entry + 4U, endian);
    const std::uint64_t offset =
        fat64 ? u64(file, entry + 8U, endian) : u32(file, entry + 8U, endian);
    const std::uint64_t size =
        fat64 ? u64(file, entry + 16U, endian) : u32(file, entry + 12U, endian);
    if (size == 0U || offset < tableEnd ||
        !rangeFits(offset, size, file.size())) {
      return invalid(
          "FAT Mach-O slice overlaps the header or exceeds file bounds");
    }
    const auto architecture = architectureFor(cpuType, subtype);
    if (!architecture.has_value())
      continue;
    const int rank =
        candidateRank(*architecture, options.preferredArchitecture);
    if (rank < bestRank) {
      bestRank = rank;
      best = SliceSelection{offset, size, architecture};
    }
  }
  if (!best.has_value() || bestRank >= 100) {
    return unsupported(options.preferredArchitecture.has_value()
                           ? "FAT Mach-O has no slice compatible with "
                             "requested architecture family"
                           : "FAT Mach-O has no supported architecture slice");
  }
  out = *best;
  return core::Status::ok();
}

} // namespace mosaic::dependency::macho
