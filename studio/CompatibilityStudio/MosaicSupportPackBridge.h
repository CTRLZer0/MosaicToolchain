/*
 * Mosaic — Compatibility Studio support-pack bridge.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Validates a .mosaicproj document with the portable C++ schema and returns
/// its canonical JSON representation. Swift remains the editing surface while
/// C++ is the schema source of truth shared with CLI and future mobile hosts.
FOUNDATION_EXPORT NSData * _Nullable MosaicCanonicalSupportProjectJSON(
    NSData *projectData,
    NSError * _Nullable * _Nullable error);

FOUNDATION_EXPORT BOOL MosaicCompileSupportProjectData(
    NSData *projectData,
    NSURL *outputURL,
    NSError * _Nullable * _Nullable error);

/// Returns the compiled shim baseline using the same descriptor schema as the
/// shared Swift authoring model. Studio never maintains a duplicate framework list.
FOUNDATION_EXPORT NSData * _Nullable MosaicBuiltInShimDescriptorsJSON(
    NSError * _Nullable * _Nullable error);

/// Feeds runtime log text into the same portable evidence engine used by the
/// CLI and returns confidence-ranked, reviewable suggestions as JSON.
FOUNDATION_EXPORT NSData * _Nullable MosaicCompatibilitySuggestionsForLogData(
    NSData *logData,
    NSError * _Nullable * _Nullable error);

NS_ASSUME_NONNULL_END
