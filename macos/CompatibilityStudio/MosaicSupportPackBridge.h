/*
 * Mosaic — Compatibility Studio support-pack bridge.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

FOUNDATION_EXPORT BOOL MosaicCompileSupportProjectData(
    NSData *projectData,
    NSURL *outputURL,
    NSError * _Nullable * _Nullable error);

/// Returns the compiled shim baseline using the same descriptor schema as the
/// shared Swift authoring model. Studio never maintains a duplicate framework list.
FOUNDATION_EXPORT NSData * _Nullable MosaicBuiltInShimDescriptorsJSON(
    NSError * _Nullable * _Nullable error);

NS_ASSUME_NONNULL_END
