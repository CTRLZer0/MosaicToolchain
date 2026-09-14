/*
 * Mosaic — Compatibility Studio support-pack bridge.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Converts contributor-facing Apple data into the portable compatibility
 * engine. Project schema, pack encoding and runtime-learning rules remain C++
 * owned so desktop, CLI and future mobile frontends cannot drift.
 * Changelog:
 * - 2026-08-30: use canonical C++ .mosaicproj parser and expose log learning.
 * - 2026-08-29: expose the exact compiled shim baseline to the native editor.
 */
#import "MosaicSupportPackBridge.h"

#include <mosaic/compatibility/CompatibilityLearning.h>
#include <mosaic/compatibility/SupportPack.h>
#include <mosaic/compatibility/SupportProject.h>

#include <string_view>

namespace {

NSString *const MosaicStudioErrorDomain = @"dev.mosaic.CompatibilityStudio";

enum MosaicStudioErrorCode : NSInteger {
    MosaicStudioErrorInvalidProject = 1,
    MosaicStudioErrorUnsupportedProject = 2,
    MosaicStudioErrorEncodingFailed = 3,
    MosaicStudioErrorBaselineEncodingFailed = 4,
    MosaicStudioErrorLearningEncodingFailed = 5,
};

void SetError(NSError **error, MosaicStudioErrorCode code, NSString *message) {
    if (error == nullptr) return;
    *error = [NSError errorWithDomain:MosaicStudioErrorDomain
                                 code:code
                             userInfo:@{NSLocalizedDescriptionKey: message}];
}

NSString *FoundationString(std::string_view value) {
    NSString *result = [[NSString alloc] initWithBytes:value.data()
                                                length:value.size()
                                              encoding:NSUTF8StringEncoding];
    return result ?: @"";
}

NSData *FoundationData(std::string_view value) {
    return [NSData dataWithBytes:value.data() length:value.size()];
}

bool DecodeProject(NSData *projectData,
                   mosaic::compatibility::SupportProjectDocument& project,
                   NSError **error) {
    using namespace mosaic::compatibility;
    if (projectData.length == 0 || projectData.bytes == nullptr) {
        SetError(error, MosaicStudioErrorInvalidProject, @"The .mosaicproj document is empty.");
        return false;
    }

    const auto* bytes = static_cast<const char*>(projectData.bytes);
    const std::string_view json(bytes, projectData.length);
    SupportProjectError projectError = SupportProjectError::None;
    if (SupportProjectCodec::decode(json, project, &projectError)) return true;

    const auto code = projectError == SupportProjectError::UnsupportedVersion
        ? MosaicStudioErrorUnsupportedProject
        : MosaicStudioErrorInvalidProject;
    NSString *detail = FoundationString(supportProjectErrorName(projectError));
    SetError(error, code,
             [NSString stringWithFormat:@"The .mosaicproj document was rejected by the Mosaic engine (%@).",
                                        detail]);
    return false;
}

NSData *EncodeJSONObject(id object, MosaicStudioErrorCode code, NSError **error) {
    NSError *jsonError = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:object
                                                   options:NSJSONWritingSortedKeys
                                                     error:&jsonError];
    if (data == nil && error != nullptr) {
        *error = jsonError ?: [NSError errorWithDomain:MosaicStudioErrorDomain
                                                   code:code
                                               userInfo:@{NSLocalizedDescriptionKey:
                                                   @"The compatibility engine result could not be encoded."}];
    }
    return data;
}

}  // namespace

NSData *MosaicCanonicalSupportProjectJSON(NSData *projectData, NSError **error) {
    mosaic::compatibility::SupportProjectDocument project;
    if (!DecodeProject(projectData, project, error)) return nil;
    const std::string json = mosaic::compatibility::SupportProjectCodec::encode(project);
    if (json.empty()) {
        SetError(error, MosaicStudioErrorEncodingFailed,
                 @"The validated support project could not be canonicalized.");
        return nil;
    }
    return FoundationData(json);
}

NSData *MosaicBuiltInShimDescriptorsJSON(NSError **error) {
    using namespace mosaic::compatibility;
    const auto registry = ShimRegistry::makeBuiltIn();
    NSMutableArray<NSDictionary*> *items =
        [NSMutableArray arrayWithCapacity:registry.descriptors().size()];
    for (const auto& descriptor : registry.descriptors()) {
        [items addObject:@{
            @"sdk" : FoundationString(descriptor.sdk),
            @"category" : FoundationString(descriptor.category),
            @"component" : FoundationString(descriptor.component),
            @"runtimeInstallName" : FoundationString(descriptor.runtimeInstallName),
            @"implementation" : FoundationString(supportProjectImplementationName(descriptor.implementation)),
            @"maturity" : FoundationString(supportProjectMaturityName(descriptor.maturity)),
            @"notes" : FoundationString(descriptor.notes),
        }];
    }
    return EncodeJSONObject(items, MosaicStudioErrorBaselineEncodingFailed, error);
}

BOOL MosaicCompileSupportProjectData(NSData *projectData, NSURL *outputURL, NSError **error) {
    mosaic::compatibility::SupportProjectDocument project;
    if (!DecodeProject(projectData, project, error)) return NO;

    const auto bytes = mosaic::compatibility::SupportPack::encode(project.shims);
    if (bytes.empty()) {
        SetError(error, MosaicStudioErrorEncodingFailed, @"The support pack could not be encoded.");
        return NO;
    }

    NSData *encoded = [NSData dataWithBytes:bytes.data() length:bytes.size()];
    return [encoded writeToURL:outputURL options:NSDataWritingAtomic error:error];
}

NSData *MosaicCompatibilitySuggestionsForLogData(NSData *logData, NSError **error) {
    using namespace mosaic::compatibility;
    CompatibilityKnowledgeBase knowledge;

    if (logData.length != 0 && logData.bytes != nullptr) {
        const auto* bytes = static_cast<const char*>(logData.bytes);
        std::string_view text(bytes, logData.length);
        size_t offset = 0;
        while (offset <= text.size()) {
            const size_t newline = text.find('\n', offset);
            const size_t end = newline == std::string_view::npos ? text.size() : newline;
            auto line = text.substr(offset, end - offset);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            if (!line.empty()) knowledge.ingestLogLine(line);
            if (newline == std::string_view::npos) break;
            offset = newline + 1;
        }
    }

    const auto suggestions = knowledge.suggestions(ShimRegistry::makeBuiltIn());
    NSMutableArray<NSDictionary*> *items =
        [NSMutableArray arrayWithCapacity:suggestions.size()];
    for (const auto& suggestion : suggestions) {
        [items addObject:@{
            @"kind" : FoundationString(compatibilitySuggestionKindName(suggestion.kind)),
            @"component" : FoundationString(suggestion.component),
            @"subject" : FoundationString(suggestion.subject),
            @"confidence" : @(suggestion.confidence),
            @"evidenceCount" : @(suggestion.evidenceCount),
            @"automatic" : @(suggestion.automatic),
            @"rationale" : FoundationString(suggestion.rationale),
        }];
    }
    return EncodeJSONObject(items, MosaicStudioErrorLearningEncodingFailed, error);
}
