/*
 * Mosaic — compatibility text validation helpers.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: strict UTF-8 validation without locale or third-party dependencies.
 * Changelog:
 * - 2026-08-30: initial strict UTF-8/NUL/length validation.
 */
#include "TextValidation.h"

#include <cstdint>

namespace mosaic::compatibility::detail {

bool isValidUtf8(std::string_view value) noexcept {
    const auto* bytes = reinterpret_cast<const uint8_t*>(value.data());
    size_t i = 0;
    while (i < value.size()) {
        const uint8_t lead = bytes[i];
        if (lead <= 0x7f) {
            ++i;
            continue;
        }

        uint32_t codePoint = 0;
        size_t continuationCount = 0;
        uint32_t minimum = 0;
        if ((lead & 0xe0) == 0xc0) {
            codePoint = lead & 0x1f;
            continuationCount = 1;
            minimum = 0x80;
        } else if ((lead & 0xf0) == 0xe0) {
            codePoint = lead & 0x0f;
            continuationCount = 2;
            minimum = 0x800;
        } else if ((lead & 0xf8) == 0xf0) {
            codePoint = lead & 0x07;
            continuationCount = 3;
            minimum = 0x10000;
        } else {
            return false;
        }

        if (continuationCount > value.size() - i - 1) return false;
        for (size_t j = 0; j < continuationCount; ++j) {
            const uint8_t continuation = bytes[i + j + 1];
            if ((continuation & 0xc0) != 0x80) return false;
            codePoint = (codePoint << 6) | (continuation & 0x3f);
        }

        if (codePoint < minimum || codePoint > 0x10ffff ||
            (codePoint >= 0xd800 && codePoint <= 0xdfff)) {
            return false;
        }
        i += continuationCount + 1;
    }
    return true;
}

bool isValidTextField(std::string_view value, size_t maxBytes, bool allowEmpty) noexcept {
    if ((!allowEmpty && value.empty()) || value.size() > maxBytes ||
        value.find('\0') != std::string_view::npos) {
        return false;
    }
    return isValidUtf8(value);
}

}  // namespace mosaic::compatibility::detail
