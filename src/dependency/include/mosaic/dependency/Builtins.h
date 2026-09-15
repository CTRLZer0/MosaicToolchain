#pragma once

#include <memory>

#include <mosaic/dependency/Backend.h>

namespace mosaic::dependency {

std::unique_ptr<Backend> makeMachOBackend();
std::unique_ptr<Backend> makeAndroidBackend();
std::unique_ptr<Backend> makeHeaderProbeBackend();

}  // namespace mosaic::dependency
