/*
 * Mosaic — compatibility intelligence query surface.
 * Copyright (C) 2026 Mosaic contributors.
 * License: GNU Affero General Public License v3.0
 * SPDX-License-Identifier: AGPL-3.0-only
 * Module: thread-safe snapshots of learned compatibility evidence and ranking.
 * Changelog:
 * - 2026-08-30 — implement previously declared knowledge suggestion/evidence queries.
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
