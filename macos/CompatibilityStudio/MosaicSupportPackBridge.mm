/*
 * Mosaic — Compatibility Studio support-pack bridge.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Converts the contributor-friendly .mosaicproj JSON document into the single
 * C++ .mosaicpack encoder used by the runtime. No binary-format logic lives in
 * Swift, preventing desktop/mobile format drift.
 */
#import "MosaicSupportPackBridge.h"

#include <mosaic/compatibility/SupportPack.h>

namespace {

NSString *const MosaicStudioErrorDomain = @"dev.mosaic.CompatibilityStudio";

enum MosaicStudioErrorCode : NSInteger {
    MosaicStudioErrorInvalidProject = 1,
    MosaicStudioErrorUnsupportedProject = 2,
    MosaicStudioErrorEncodingFailed = 3,
};

void SetError(NSError **error, MosaicStudioErrorCode code, NSString *message) {
    if (error == nullptr) return;
    *error = [NSError errorWithDomain:MosaicStudioErrorDomain
                                 code:code
                             userInfo:@{NSLocalizedDescriptionKey: message}];
}

std::string StringValue(id value) {
    if (![value isKindOfClass:NSString.class]) return {};
    return std::string([(NSString *)value UTF8String]);
}

bool ParseImplementation(NSString *value, mosaic::compatibility::ShimImplementation& out) {
    using mosaic::compatibility::ShimImplementation;
    if ([value isEqualToString:@"nativeForwarded"]) {
        out = ShimImplementation::NativeForwarded;
    } else if ([value isEqualToString:@"nativeAugmented"]) {
        out = ShimImplementation::NativeAugmented;
    } else if ([value isEqualToString:@"mosaicReimplementation"]) {
        out = ShimImplementation::MosaicReimplementation;
    } else if ([value isEqualToString:@"compatibilityFallback"]) {
        out = ShimImplementation::CompatibilityFallback;
    } else {
        return false;
    }
    return true;
}

bool ParseMaturity(NSString *value, mosaic::compatibility::ShimMaturity& out) {
    using mosaic::compatibility::ShimMaturity;
    if ([value isEqualToString:@"implemented"]) {
        out = ShimMaturity::Implemented;
    } else if ([value isEqualToString:@"functionalSubset"]) {
        out = ShimMaturity::FunctionalSubset;
    } else if ([value isEqualToString:@"fallback"]) {
        out = ShimMaturity::Fallback;
    } else if ([value isEqualToString:@"stubOnly"]) {
        out = ShimMaturity::StubOnly;
    } else {
        return false;
    }
    return true;
}

}  // namespace

BOOL MosaicCompileSupportProjectData(NSData *projectData, NSURL *outputURL, NSError **error) {
    NSError *jsonError = nil;
    id rootObject = [NSJSONSerialization JSONObjectWithData:projectData options:0 error:&jsonError];
    if (![rootObject isKindOfClass:NSDictionary.class]) {
        if (error != nullptr) *error = jsonError;
        return NO;
    }

    NSDictionary *root = (NSDictionary *)rootObject;
    NSNumber *formatVersion = root[@"formatVersion"];
    if (![formatVersion isKindOfClass:NSNumber.class] || formatVersion.integerValue != 1) {
        SetError(error, MosaicStudioErrorUnsupportedProject,
                 @"This .mosaicproj format version is not supported by this build of Compatibility Studio.");
        return NO;
    }

    NSArray *shims = root[@"shims"];
    if (![shims isKindOfClass:NSArray.class]) {
        SetError(error, MosaicStudioErrorInvalidProject, @"The project does not contain a valid shim list.");
        return NO;
    }

    std::vector<mosaic::compatibility::ShimDescriptor> descriptors;
    descriptors.reserve(shims.count);
    for (id item in shims) {
        if (![item isKindOfClass:NSDictionary.class]) {
            SetError(error, MosaicStudioErrorInvalidProject, @"A shim entry is not an object.");
            return NO;
        }
        NSDictionary *shim = (NSDictionary *)item;
        mosaic::compatibility::ShimDescriptor descriptor;
        descriptor.sdk = StringValue(shim[@"sdk"]);
        descriptor.category = StringValue(shim[@"category"]);
        descriptor.component = StringValue(shim[@"component"]);
        descriptor.runtimeInstallName = StringValue(shim[@"runtimeInstallName"]);
        descriptor.notes = StringValue(shim[@"notes"]);

        if (descriptor.component.empty() || descriptor.sdk.empty() ||
            !ParseImplementation(shim[@"implementation"], descriptor.implementation) ||
            !ParseMaturity(shim[@"maturity"], descriptor.maturity)) {
            SetError(error, MosaicStudioErrorInvalidProject,
                     @"A shim entry contains an empty identity or unsupported implementation state.");
            return NO;
        }
        descriptors.push_back(std::move(descriptor));
    }

    const auto bytes = mosaic::compatibility::SupportPack::encode(descriptors);
    if (bytes.empty()) {
        SetError(error, MosaicStudioErrorEncodingFailed, @"The support pack could not be encoded.");
        return NO;
    }

    NSData *encoded = [NSData dataWithBytes:bytes.data() length:bytes.size()];
    return [encoded writeToURL:outputURL options:NSDataWritingAtomic error:error];
}
