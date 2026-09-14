/*
 * Mosaic — shared laboratory extension contracts.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: stable models for optional external tools and third-party Lab Bridge
 * clients. No process spawning, transport or UI belongs here.
 * Changelog:
 * - 2026-08-30: make Lab Bridge capability advertisement method-accurate.
 * - 2026-08-30: initial external-tool and bridge capability schema.
 */
import Foundation

public enum MosaicLabToolKind: String, Codable, CaseIterable, Sendable {
    case debugger
    case profiler
    case instrumentation
    case deviceDiagnostics
    case crashAnalysis
    case binaryInspection
    case logAnalysis
    case custom

    public var displayName: String {
        switch self {
        case .debugger: "Debugger"
        case .profiler: "Profiler"
        case .instrumentation: "Instrumentation"
        case .deviceDiagnostics: "Device diagnostics"
        case .crashAnalysis: "Crash analysis"
        case .binaryInspection: "Binary inspection"
        case .logAnalysis: "Log analysis"
        case .custom: "Custom"
        }
    }

    public var symbolName: String {
        switch self {
        case .debugger: "ladybug"
        case .profiler: "gauge.with.dots.needle.67percent"
        case .instrumentation: "waveform.path.ecg"
        case .deviceDiagnostics: "stethoscope"
        case .crashAnalysis: "exclamationmark.triangle"
        case .binaryInspection: "doc.text.magnifyingglass"
        case .logAnalysis: "text.magnifyingglass"
        case .custom: "puzzlepiece.extension"
        }
    }
}

public struct MosaicLabToolCapabilities: OptionSet, Codable, Hashable, Sendable {
    public let rawValue: UInt64
    public init(rawValue: UInt64) { self.rawValue = rawValue }

    public static let localProcess = Self(rawValue: 1 << 0)
    public static let remoteDevice = Self(rawValue: 1 << 1)
    public static let attach = Self(rawValue: 1 << 2)
    public static let launch = Self(rawValue: 1 << 3)
    public static let liveStream = Self(rawValue: 1 << 4)
    public static let exportArtifact = Self(rawValue: 1 << 5)
    public static let structuredOutput = Self(rawValue: 1 << 6)
    public static let usbDevice = Self(rawValue: 1 << 7)
}

public enum MosaicLabToolAvailability: Equatable, Sendable {
    case checking
    case available(version: String?)
    case unavailable(reason: String)
    case disabled
}

public struct MosaicLabToolDescriptor: Identifiable, Codable, Hashable, Sendable {
    public var id: String
    public var displayName: String
    public var kind: MosaicLabToolKind
    public var executableCandidates: [String]
    public var capabilities: MosaicLabToolCapabilities
    public var homepage: String?
    public var notes: String

    public init(
        id: String,
        displayName: String,
        kind: MosaicLabToolKind,
        executableCandidates: [String],
        capabilities: MosaicLabToolCapabilities,
        homepage: String? = nil,
        notes: String = ""
    ) {
        self.id = id
        self.displayName = displayName
        self.kind = kind
        self.executableCandidates = executableCandidates
        self.capabilities = capabilities
        self.homepage = homepage
        self.notes = notes
    }
}

public struct MosaicLabToolStatus: Identifiable, Sendable {
    public var id: String { descriptor.id }
    public var descriptor: MosaicLabToolDescriptor
    public var availability: MosaicLabToolAvailability
    public var resolvedExecutable: String?

    public init(
        descriptor: MosaicLabToolDescriptor,
        availability: MosaicLabToolAvailability,
        resolvedExecutable: String? = nil
    ) {
        self.descriptor = descriptor
        self.availability = availability
        self.resolvedExecutable = resolvedExecutable
    }
}

public enum MosaicLabBridgeCapability: String, Codable, CaseIterable, Sendable {
    case readLabStatus
    case readWorkspace
    case readDeviceSnapshot
    case readRuntimeLogs
    case readPluginCatalog
    case readToolCatalog
    case submitEvidence
    case requestExperiment
    case requestDiagnostics
    case publishArtifact
}

public struct MosaicLabBridgeClientInfo: Codable, Hashable, Sendable {
    public var name: String
    public var version: String
    public var capabilities: [MosaicLabBridgeCapability]

    public init(name: String, version: String,
                capabilities: [MosaicLabBridgeCapability] = []) {
        self.name = String(name.prefix(128))
        self.version = String(version.prefix(64))
        self.capabilities = capabilities
    }
}

public struct MosaicLabBridgeRequest: Codable, Sendable {
    public var protocolVersion: UInt16
    public var requestID: UUID
    public var method: String
    public var token: String
    public var payload: Data

    public init(requestID: UUID = UUID(), method: String, token: String,
                payload: Data = Data()) {
        protocolVersion = 1
        self.requestID = requestID
        self.method = String(method.prefix(128))
        self.token = token
        self.payload = payload
    }
}

public struct MosaicLabBridgeResponse: Codable, Sendable {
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
        protocolVersion = 1
        self.requestID = requestID
        self.succeeded = succeeded
        self.errorCode = errorCode
        self.message = message
        self.payload = payload
    }
}
