#include "ExportTrie.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <set>
#include <string>

namespace mosaic::dependency::macho {
namespace {

constexpr std::uint64_t kReexportFlag = 0x08U;
constexpr std::uint64_t kStubAndResolverFlag = 0x10U;
constexpr std::size_t kMaximumDepth = 1024U;
constexpr std::size_t kMaximumExports = 1'000'000U;

core::Status invalid(std::string_view message) {
  return core::Status::error(core::StatusCode::InvalidFormat, message);
}

std::uint8_t byte(std::span<const std::byte> bytes, std::size_t offset) {
  return std::to_integer<std::uint8_t>(bytes[offset]);
}

core::Status readULEB128(std::span<const std::byte> bytes, std::size_t &cursor,
                         std::size_t limit, std::uint64_t &out) {
  std::uint64_t value = 0;
  unsigned shift = 0;
  for (unsigned count = 0; count < 10U; ++count) {
    if (cursor >= limit)
      return invalid("Mach-O export trie ULEB128 is truncated");
    const std::uint8_t current = byte(bytes, cursor++);
    const std::uint64_t payload = current & 0x7fU;
    if (shift >= 64U ||
        payload > (std::numeric_limits<std::uint64_t>::max() >> shift)) {
      return invalid("Mach-O export trie ULEB128 overflows");
    }
    value |= payload << shift;
    if ((current & 0x80U) == 0U) {
      out = value;
      return core::Status::ok();
    }
    shift += 7U;
  }
  return invalid("Mach-O export trie ULEB128 exceeds maximum length");
}

bool containsExport(const std::vector<SymbolExport> &exports,
                    std::string_view name) {
  return std::any_of(exports.begin(), exports.end(),
                     [name](const auto &item) { return item.name == name; });
}

} // namespace

core::Status decodeExportTrie(std::span<const std::byte> trie,
                              std::vector<SymbolExport> &out) {
  if (trie.empty()) {
    out.clear();
    return core::Status::ok();
  }

  std::vector<SymbolExport> decoded;
  std::set<std::size_t> activeNodes;
  std::function<core::Status(std::size_t, const std::string &, std::size_t)>
      visit;
  visit = [&](std::size_t nodeOffset, const std::string &prefix,
              std::size_t depth) -> core::Status {
    if (depth > kMaximumDepth) {
      return core::Status::error(core::StatusCode::ResourceExhausted,
                                 "Mach-O export trie depth exceeds limit");
    }
    if (nodeOffset >= trie.size())
      return invalid("Mach-O export trie node exceeds bounds");
    if (!activeNodes.insert(nodeOffset).second)
      return invalid("Mach-O export trie contains a cycle");

    std::size_t cursor = nodeOffset;
    std::uint64_t terminalSize = 0;
    auto status = readULEB128(trie, cursor, trie.size(), terminalSize);
    if (!status) {
      activeNodes.erase(nodeOffset);
      return status;
    }
    if (terminalSize > trie.size() - cursor) {
      activeNodes.erase(nodeOffset);
      return invalid("Mach-O export trie terminal exceeds bounds");
    }
    const std::size_t terminalEnd =
        cursor + static_cast<std::size_t>(terminalSize);
    if (terminalSize != 0U) {
      std::size_t terminalCursor = cursor;
      std::uint64_t flags = 0;
      status = readULEB128(trie, terminalCursor, terminalEnd, flags);
      if (!status) {
        activeNodes.erase(nodeOffset);
        return status;
      }
      if ((flags & kReexportFlag) != 0U) {
        std::uint64_t ordinal = 0;
        status = readULEB128(trie, terminalCursor, terminalEnd, ordinal);
        if (!status) {
          activeNodes.erase(nodeOffset);
          return status;
        }
        (void)ordinal;
        while (terminalCursor < terminalEnd &&
               byte(trie, terminalCursor) != 0U) {
          ++terminalCursor;
        }
        if (terminalCursor >= terminalEnd) {
          activeNodes.erase(nodeOffset);
          return invalid("Mach-O export trie re-export name is not terminated");
        }
        ++terminalCursor;
      } else {
        std::uint64_t address = 0;
        status = readULEB128(trie, terminalCursor, terminalEnd, address);
        if (!status) {
          activeNodes.erase(nodeOffset);
          return status;
        }
        (void)address;
        if ((flags & kStubAndResolverFlag) != 0U) {
          std::uint64_t resolver = 0;
          status = readULEB128(trie, terminalCursor, terminalEnd, resolver);
          if (!status) {
            activeNodes.erase(nodeOffset);
            return status;
          }
        }
      }
      if (!prefix.empty() && !containsExport(decoded, prefix)) {
        if (decoded.size() >= kMaximumExports) {
          activeNodes.erase(nodeOffset);
          return core::Status::error(core::StatusCode::ResourceExhausted,
                                     "Mach-O export count exceeds limit");
        }
        decoded.push_back({prefix});
      }
    }

    cursor = terminalEnd;
    if (cursor >= trie.size()) {
      activeNodes.erase(nodeOffset);
      return invalid("Mach-O export trie child table is truncated");
    }
    const std::uint8_t childCount = byte(trie, cursor++);
    for (std::uint8_t child = 0; child < childCount; ++child) {
      const std::size_t start = cursor;
      while (cursor < trie.size() && byte(trie, cursor) != 0U)
        ++cursor;
      if (cursor >= trie.size()) {
        activeNodes.erase(nodeOffset);
        return invalid("Mach-O export trie edge is not terminated");
      }
      std::string edge(reinterpret_cast<const char *>(trie.data() + start),
                       cursor - start);
      ++cursor;
      std::uint64_t childOffset = 0;
      status = readULEB128(trie, cursor, trie.size(), childOffset);
      if (!status) {
        activeNodes.erase(nodeOffset);
        return status;
      }
      if (childOffset > std::numeric_limits<std::size_t>::max()) {
        activeNodes.erase(nodeOffset);
        return invalid("Mach-O export trie child offset exceeds host range");
      }
      status = visit(static_cast<std::size_t>(childOffset), prefix + edge,
                     depth + 1U);
      if (!status) {
        activeNodes.erase(nodeOffset);
        return status;
      }
    }
    activeNodes.erase(nodeOffset);
    return core::Status::ok();
  };

  auto status = visit(0U, {}, 0U);
  if (!status)
    return status;
  out = std::move(decoded);
  return core::Status::ok();
}

} // namespace mosaic::dependency::macho
