/*
 * Mosaic — portable compatibility intelligence engine.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: immutable knowledge queries for thread-safe compatibility frontends.
 * Changelog:
 * - 2026-08-30: initial snapshot query surface.
 */
#include <mosaic/compatibility/CompatibilityEngine.h>

namespace mosaic::compatibility {

std::vector<CompatibilitySuggestion> CompatibilityEngine::knowledgeSuggestions() const {
    std::lock_guard lock(mutex_);
    return knowledge_.suggestions(registry_);
}

uint64_t CompatibilityEngine::totalEvidence() const {
    std::lock_guard lock(mutex_);
    return knowledge_.totalEvidence();
}

}  // namespace mosaic::compatibility
