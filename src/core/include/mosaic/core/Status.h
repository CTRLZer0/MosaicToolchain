#pragma once

#include <string>
#include <string_view>

namespace mosaic::core {

enum class StatusCode {
    Ok,
    Unsupported,
    NotFound,
    InvalidArgument,
    InvalidFormat,
    IntegrityFailure,
    ResourceExhausted,
    InternalError,
};

struct Status {
    StatusCode code = StatusCode::Ok;
    std::string message;

    static Status ok() { return {}; }
    static Status error(StatusCode code, std::string_view message);

    explicit operator bool() const { return code == StatusCode::Ok; }
};

}  // namespace mosaic::core
