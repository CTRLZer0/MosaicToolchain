#pragma once

#include <memory>
#include <string>
#include <vector>

#include <mosaic/core/Status.h>
#include <mosaic/dependency/Backend.h>

namespace mosaic::dependency {

class Engine {
public:
    core::Status registerBackend(std::unique_ptr<Backend> backend);
    core::Status inspect(const InspectionRequest& request, InspectionReport& report) const;

    std::vector<std::string> backendIDs() const;
    const Backend* backend(std::string_view id) const noexcept;

private:
    std::vector<std::unique_ptr<Backend>> backends_;
};

// Creates a portable engine with the safe header-probe fallback. Real format
// backends (Mach-O, ELF, PE/COFF, Android/DEX...) register alongside it and
// receive a higher probe score when they can provide dependency semantics.
Engine makeDefaultEngine();

}  // namespace mosaic::dependency
