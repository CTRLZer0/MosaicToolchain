#include <mosaic/core/Status.h>

namespace mosaic::core {

Status Status::error(StatusCode code, std::string_view message) {
    Status status;
    status.code = code;
    status.message = std::string(message);
    return status;
}

}  // namespace mosaic::core
