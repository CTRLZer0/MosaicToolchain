#pragma once

#include <cstddef>
#include <span>
#include <string_view>
#include <vector>

#include <mosaic/core/Status.h>
#include <mosaic/dependency/Model.h>

namespace mosaic::dependency {

struct BackendCapabilities {
    std::vector<BinaryFormat> formats;
    std::vector<Platform> platforms;
    std::vector<Architecture> architectures;
    bool dependencyClosure = false;
    bool imports = false;
    bool exports = false;
};

class Backend {
public:
    virtual ~Backend() = default;

    virtual std::string_view id() const noexcept = 0;
    virtual BackendCapabilities capabilities() const = 0;

    // 0 means unsupported. Larger values win. 100 is reserved for a backend
    // that can authoritatively recognize the artifact from the supplied prefix.
    virtual int probe(const InspectionRequest& request,
                      std::span<const std::byte> prefix) const noexcept = 0;

    virtual core::Status inspect(const InspectionRequest& request,
                                 InspectionReport& report) const = 0;
};

}  // namespace mosaic::dependency
