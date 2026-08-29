/*
 * Mosaic — shared Apple support-project model.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Shared by the iOS host and macOS Compatibility Studio. Keep platform UI and
 * filesystem policy outside this file so authoring state never forks.
 */
import Foundation

public enum SupportShimImplementation: String, Codable, CaseIterable, Sendable {
    case nativeForwarded
    case nativeAugmented
    case mosaicReimplementation
    case compatibilityFallback

    public var displayName: String {
        switch self {
        case .nativeForwarded: "Native forwarded"
        case .nativeAugmented: "Native augmented"
        case .mosaicReimplementation: "Mosaic reimplementation"
        case .compatibilityFallback: "Compatibility fallback"
        }
    }
}

public enum SupportShimMaturity: String, Codable, CaseIterable, Sendable {
    case implemented
    case functionalSubset
    case fallback
    case stubOnly

    public var displayName: String {
        switch self {
        case .implemented: "Implemented"
        case .functionalSubset: "Functional subset"
        case .fallback: "Fallback"
        case .stubOnly: "Stub only"
        }
    }
}

public struct SupportShim: Codable, Hashable, Identifiable, Sendable {
    public var id: String { component }
    public var sdk: String
    public var category: String
    public var component: String
    public var runtimeInstallName: String
    public var implementation: SupportShimImplementation
    public var maturity: SupportShimMaturity
    public var notes: String

    public init(
        sdk: String = "apple-ios",
        category: String,
        component: String,
        runtimeInstallName: String,
        implementation: SupportShimImplementation,
        maturity: SupportShimMaturity,
        notes: String = ""
    ) {
        self.sdk = sdk
        self.category = category
        self.component = component
        self.runtimeInstallName = runtimeInstallName
        self.implementation = implementation
        self.maturity = maturity
        self.notes = notes
    }
}

public struct SupportProject: Codable, Hashable, Sendable {
    public static let currentFormatVersion = 1

    public var formatVersion: Int
    public var name: String
    public var identifier: String
    public var version: String
    public var minimumMosaicVersion: String
    public var shims: [SupportShim]

    public init(
        formatVersion: Int = SupportProject.currentFormatVersion,
        name: String,
        identifier: String,
        version: String = "1.0.0",
        minimumMosaicVersion: String = "0.1.0",
        shims: [SupportShim] = []
    ) {
        self.formatVersion = formatVersion
        self.name = name
        self.identifier = identifier
        self.version = version
        self.minimumMosaicVersion = minimumMosaicVersion
        self.shims = shims
    }

    public static let starter = SupportProject(
        name: "New Compatibility Pack",
        identifier: "dev.mosaic.support.local",
        shims: [
            SupportShim(
                category: "appkit",
                component: "AppKit",
                runtimeInstallName: "@rpath/MosaicAppKitCompat.framework/MosaicAppKitCompat",
                implementation: .mosaicReimplementation,
                maturity: .functionalSubset,
                notes: "Extend or override the built-in AppKit compatibility surface."
            )
        ]
    )
}

public enum SupportProjectCodec {
    public static func encode(_ project: SupportProject) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(project)
    }

    public static func decode(_ data: Data) throws -> SupportProject {
        let project = try JSONDecoder().decode(SupportProject.self, from: data)
        guard project.formatVersion == SupportProject.currentFormatVersion else {
            throw CocoaError(.fileReadCorruptFile)
        }
        return project
    }
}
