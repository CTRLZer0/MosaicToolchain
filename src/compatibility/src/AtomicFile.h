/*
 * Mosaic — atomic compatibility persistence helper.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: same-directory temporary writes followed by atomic replacement.
 * Changelog:
 * - 2026-08-30: initial crash-safe persistence helper.
 */
#pragma once

#include <filesystem>
#include <span>

namespace mosaic::compatibility::detail {

bool writeFileAtomically(const std::filesystem::path& path,
                         std::span<const char> bytes) noexcept;

}  // namespace mosaic::compatibility::detail
