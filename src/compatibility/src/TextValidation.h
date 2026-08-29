/*
 * Mosaic — compatibility text validation helpers.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: bounded UTF-8 validation shared by project and support-pack codecs.
 * Changelog:
 * - 2026-08-30: initial strict UTF-8/NUL/length validation.
 */
#pragma once

#include <cstddef>
#include <string_view>

namespace mosaic::compatibility::detail {

bool isValidUtf8(std::string_view value) noexcept;
bool isValidTextField(std::string_view value, size_t maxBytes,
                      bool allowEmpty = true) noexcept;

}  // namespace mosaic::compatibility::detail
