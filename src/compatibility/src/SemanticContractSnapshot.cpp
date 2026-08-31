/*
 * Mosaic — semantic compatibility contract snapshots.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: deterministic cold-path registry export shared by runtime providers.
 * Changelog:
 * - 2026-08-30: initial stable snapshot support.
 */
#include <mosaic/compatibility/SemanticContract.h>

#include <algorithm>
#include <tuple>

namespace mosaic::compatibility {

std::vector<SemanticContract> SemanticContractRegistry::snapshot() const {
    std::vector<SemanticContract> result;
    result.reserve(contracts_.size());
    for (const auto& [key, contract] : contracts_) {
        (void)key;
        result.push_back(contract);
    }
    std::sort(result.begin(), result.end(), [](const auto& left, const auto& right) {
        return std::tuple(static_cast<uint8_t>(left.key.kind), left.key.framework,
                          left.key.className, left.key.member, left.precedence) <
               std::tuple(static_cast<uint8_t>(right.key.kind), right.key.framework,
                          right.key.className, right.key.member, right.precedence);
    });
    return result;
}

}  // namespace mosaic::compatibility
