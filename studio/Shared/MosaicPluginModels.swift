/*
 * Mosaic — shared plugin manifest models.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: language-neutral plugin metadata shared by native macOS bundles,
 * Python packages and Compatibility Studio. Execution policy stays platform-local.
 * Changelog:
 * - 2026-08-30: add capability-scoped command invocation context.
 * - 2026-08-30: make manifest enums explicitly Hashable for duplicate validation.
 * - 2026-08-30: bind local enable grants to immutable package fingerprints.
 * - 2026-08-30: initial native/Python plugin schema and capability model.
 */
import Foundation

public enum MosaicPluginRuntime: String, Codable, CaseIterable, Hashable, Sendable {
    case nativeExecutable
    case python3

    public var displayName: String {
        switch self {
        case .nativeExecutable: "Native macOS"
        case .python3: "Python 3"
        }
    }
}

public enum MosaicPluginCapability: String, Codable, CaseIterable, Hashable, Sendable {
    case readWorkspace
    case readCompatibilityProject
    case readDeviceSnapshot
    case readRuntimeLogs
    case readAOTInventory
    case submitEvidence
    case requestExperiment
    case requestDiagnostics
    case publishArtifact
    case invokeExternalTool
}

public enum MosaicPluginContributionPoint: String, Codable, CaseIterable, Hashable, Sendable {
    case command
    case analyzer
    case diagnosticsCollector
    case experimentProvider
    case artifactExporter
    case compatibilityGenerator
}

public struct MosaicPluginCommand: Identifiable, Codable, Hashable, Sendable {
    public var id: String
    public var title: String
    public var summary: String
    public var symbolName: String?

    public init(id: String, title: String, summary: String = "", symbolName: String? = nil) {
        self.id = String(id.prefix(128))
        self.title = String(title.prefix(128))
        self.summary = String(summary.prefix(512))
        self.symbolName = symbolName.map { String($0.prefix(128)) }
    }
}

public struct MosaicPluginManifest: Codable, Hashable, Sendable {
    public static let currentFormatVersion: UInt16 = 1

    public var formatVersion: UInt16
    public var identifier: String
    public var name: String
    public var version: String
    public var minimumMosaicVersion: String
    public var runtime: MosaicPluginRuntime
    public var entryPoint: String
    public var capabilities: [MosaicPluginCapability]
    public var contributions: [MosaicPluginContributionPoint]
    public var commands: [MosaicPluginCommand]
    public var author: String?
    public var homepage: String?

    public init(
        formatVersion: UInt16 = MosaicPluginManifest.currentFormatVersion,
        identifier: String,
        name: String,
        version: String,
        minimumMosaicVersion: String = "0.1.0",
        runtime: MosaicPluginRuntime,
        entryPoint: String,
        capabilities: [MosaicPluginCapability] = [],
        contributions: [MosaicPluginContributionPoint] = [],
        commands: [MosaicPluginCommand] = [],
        author: String? = nil,
        homepage: String? = nil
    ) {
        self.formatVersion = formatVersion
        self.identifier = identifier
        self.name = name
        self.version = version
        self.minimumMosaicVersion = minimumMosaicVersion
        self.runtime = runtime
        self.entryPoint = entryPoint
        self.capabilities = capabilities
        self.contributions = contributions
        self.commands = commands
        self.author = author
        self.homepage = homepage
    }
}

public struct MosaicInstalledPlugin: Identifiable, Hashable, Sendable {
    public var id: String { manifest.identifier }
    public var manifest: MosaicPluginManifest
    public var rootURL: URL
    /// SHA-256 over the validated plugin package. A changed package receives a
    /// different local approval identity even when its manifest ID is reused.
    public var approvalFingerprint: String
    public var isEnabled: Bool
    public var validationMessage: String?

    public init(
        manifest: MosaicPluginManifest,
        rootURL: URL,
        approvalFingerprint: String = "",
        isEnabled: Bool = false,
        validationMessage: String? = nil
    ) {
        self.manifest = manifest
        self.rootURL = rootURL
        self.approvalFingerprint = approvalFingerprint
        self.isEnabled = isEnabled
        self.validationMessage = validationMessage
    }
}

/// Standard payload for `command.execute`. The host includes only capability
/// data it currently implements and the user-approved plugin requested. A nil
/// field means the data is unavailable or was not granted; plugins must not
/// infer permission from package contents or the local Lab Bridge.
public struct MosaicPluginCommandInvocation: Codable, Sendable {
    public var commandID: String
    public var grantedCapabilities: [MosaicPluginCapability]
    public var deviceSnapshot: DeviceLabSnapshot?
    public var aotInventory: [DeviceLabAOTRecord]?

    public init(
        commandID: String,
        grantedCapabilities: [MosaicPluginCapability] = [],
        deviceSnapshot: DeviceLabSnapshot? = nil,
        aotInventory: [DeviceLabAOTRecord]? = nil
    ) {
        self.commandID = String(commandID.prefix(128))
        self.grantedCapabilities = grantedCapabilities
        self.deviceSnapshot = deviceSnapshot
        self.aotInventory = aotInventory
    }
}

public struct MosaicPluginRequest: Codable, Sendable {
    public var protocolVersion: UInt16
    public var requestID: UUID
    public var method: String
    public var payload: Data

    public init(requestID: UUID = UUID(), method: String, payload: Data = Data()) {
        self.protocolVersion = 1
        self.requestID = requestID
        self.method = String(method.prefix(128))
        self.payload = payload
    }
}

public struct MosaicPluginResponse: Codable, Sendable {
    public var protocolVersion: UInt16
    public var requestID: UUID
    public var succeeded: Bool
    public var errorCode: String?
    public var message: String?
    public var payload: Data

    public init(
        requestID: UUID,
        succeeded: Bool,
        errorCode: String? = nil,
        message: String? = nil,
        payload: Data = Data()
    ) {
        self.protocolVersion = 1
        self.requestID = requestID
        self.succeeded = succeeded
        self.errorCode = errorCode
        self.message = message
        self.payload = payload
    }
}
