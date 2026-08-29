/*
 * Mosaic — support project codec contracts.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 */
#include <mosaic/compatibility/SupportProject.h>

#include <iostream>
#include <string>

using namespace mosaic::compatibility;

namespace {
int fail(const char* message) {
    std::cerr << "support_project_test: " << message << '\n';
    return 1;
}
}  // namespace

int main() {
    SupportProjectDocument project;
    project.name = "FreeCAD & Qt support";
    project.identifier = "dev.mosaic.support.freecad";
    project.version = "1.2.3";
    project.minimumMosaicVersion = "0.1.0";
    project.shims.push_back({"apple-ios", "appkit", "AppKit",
                             "@rpath/MosaicAppKitCompat.framework/MosaicAppKitCompat",
                             ShimImplementation::MosaicReimplementation,
                             ShimMaturity::FunctionalSubset,
                             "selector coverage: getValues:forParameter:"});

    const std::string encoded = SupportProjectCodec::encode(project);
    if (encoded.empty()) return fail("encoder returned empty JSON");

    SupportProjectDocument decoded;
    SupportProjectError error = SupportProjectError::None;
    if (!SupportProjectCodec::decode(encoded, decoded, &error)) {
        return fail(supportProjectErrorName(error));
    }
    if (decoded.identifier != project.identifier || decoded.shims.size() != 1 ||
        decoded.shims[0].notes != project.shims[0].notes) {
        return fail("round-trip changed project data");
    }

    const std::string swiftStyle = R"JSON({
      "formatVersion": 1,
      "identifier": "dev.mosaic.support.test",
      "minimumMosaicVersion": "0.1.0",
      "name": "Swift generated",
      "shims": [{
        "category": "graphics",
        "component": "OpenGL",
        "implementation": "mosaicReimplementation",
        "maturity": "functionalSubset",
        "notes": "escaped \\ slash and unicode \u2603",
        "runtimeInstallName": "@rpath/M8.framework/M8",
        "sdk": "apple-ios"
      }],
      "version": "1.0.0"
    })JSON";
    if (!SupportProjectCodec::decode(swiftStyle, decoded, &error) ||
        decoded.shims[0].component != "OpenGL") {
        return fail("could not parse shared Swift project schema");
    }

    decoded.shims.push_back(decoded.shims.front());
    if (SupportProjectCodec::validate(decoded, &error) ||
        error != SupportProjectError::DuplicateComponent) {
        return fail("duplicate components were not rejected");
    }

    const std::string unsupported = R"JSON({"formatVersion":2,"name":"x","identifier":"x","version":"1","minimumMosaicVersion":"1","shims":[]})JSON";
    if (SupportProjectCodec::decode(unsupported, decoded, &error) ||
        error != SupportProjectError::UnsupportedVersion) {
        return fail("unsupported project version was not rejected");
    }

    std::cout << "support project contracts: ok\n";
    return 0;
}
