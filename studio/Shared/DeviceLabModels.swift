/*
 * Mosaic — shared Device Lab models.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Shared by iOS/iPadOS and Compatibility Studio. Transport and platform
 * collectors stay separate from this stable semantic model.
 * Changelog:
 * - 2026-08-30: include a bounded application inventory for remote experiments.
 */
import Foundation

public enum DeviceLabDeviceClass: String, Codable, Sendable {
    case iPhone
    case iPad
    case mac
    case vision
    case simulator
    case unknown

    public var symbolName: String {
        switch self {
        case .iPhone: "iphone.gen3"
        case .iPad: "ipad.gen2"
        case .mac: "macbook"
        case .vision: "visionpro"
        case .simulator: "rectangle.on.rectangle"
        case .unknown: "display"
        }
    }
}

public struct DeviceLabCapabilities: OptionSet, Codable, Hashable, Sendable {
    public let rawValue: UInt64

    public init(rawValue: UInt64) {
        self.rawValue = rawValue
    }

    public static let healthSnapshot = Self(rawValue: 1 << 0)
    public static let aotInventory = Self(rawValue: 1 << 1)
    public static let liveLogs = Self(rawValue: 1 << 2)
    public static let experimentRun = Self(rawValue: 1 << 3)
    public static let supportPackInstall = Self(rawValue: 1 << 4)
    public static let diagnosticsBundle = Self(rawValue: 1 << 5)
    public static let applicationInventory = Self(rawValue: 1 << 6)
    public static let performanceSampling = Self(rawValue: 1 << 7)

    public static let currentMobile: Self = [
        .healthSnapshot,
        .aotInventory,
        .liveLogs,
        .experimentRun,
        .diagnosticsBundle,
        .applicationInventory,
        .performanceSampling,
    ]
}

public enum DeviceLabHealthSeverity: String, Codable, Comparable, Sendable {
    case info
    case warning
    case error
    case critical

    private var rank: Int {
        switch self {
        case .info: 0
        case .warning: 1
        case .error: 2
        case .critical: 3
        }
    }

    public static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.rank < rhs.rank
    }
}

public enum DeviceLabAOTState: String, Codable, Sendable {
    case ready
    case missing
    case stale
    case corrupt
    case incompatible
    case incomplete
    case unknown
}

public struct DeviceLabHealthIssue: Codable, Hashable, Identifiable, Sendable {
    public var id: String { "\(category):\(code):\(subject)" }
    public var severity: DeviceLabHealthSeverity
    public var category: String
    public var code: String
    public var subject: String
    public var message: String
    public var remediation: String?

    public init(
        severity: DeviceLabHealthSeverity,
        category: String,
        code: String,
        subject: String = "",
        message: String,
        remediation: String? = nil
    ) {
        self.severity = severity
        self.category = category
        self.code = code
        self.subject = subject
        self.message = message
        self.remediation = remediation
    }
}

public struct DeviceLabAOTRecord: Codable, Hashable, Identifiable, Sendable {
    public var id: String { applicationIdentifier + ":" + imagePath }
    public var applicationName: String
    public var applicationIdentifier: String
    public var imagePath: String
    public var state: DeviceLabAOTState
    public var formatVersion: UInt32
    public var imageBytes: UInt64
    public var guestImageBytes: UInt64
    public var segmentCount: UInt64
    public var codeSignatureBytes: UInt64
    public var temporaryArtifactCount: UInt64
    public var reason: String

    public init(
        applicationName: String,
        applicationIdentifier: String,
        imagePath: String,
        state: DeviceLabAOTState,
        formatVersion: UInt32 = 0,
        imageBytes: UInt64 = 0,
        guestImageBytes: UInt64 = 0,
        segmentCount: UInt64 = 0,
        codeSignatureBytes: UInt64 = 0,
        temporaryArtifactCount: UInt64 = 0,
        reason: String = ""
    ) {
        self.applicationName = applicationName
        self.applicationIdentifier = applicationIdentifier
        self.imagePath = imagePath
        self.state = state
        self.formatVersion = formatVersion
        self.imageBytes = imageBytes
        self.guestImageBytes = guestImageBytes
        self.segmentCount = segmentCount
        self.codeSignatureBytes = codeSignatureBytes
        self.temporaryArtifactCount = temporaryArtifactCount
        self.reason = reason
    }
}

public struct DeviceLabApplicationRecord: Codable, Hashable, Identifiable, Sendable {
    /// Library entry IDs are unique even when two imports share a bundle ID.
    public var id: String
    public var name: String
    public var bundleIdentifier: String
    public var version: String
    public var launchCount: Int
    public var totalExecutionTime: TimeInterval

    public init(
        id: String,
        name: String,
        bundleIdentifier: String = "",
        version: String = "",
        launchCount: Int = 0,
        totalExecutionTime: TimeInterval = 0
    ) {
        self.id = String(id.prefix(512))
        self.name = String(name.prefix(512))
        self.bundleIdentifier = String(bundleIdentifier.prefix(512))
        self.version = String(version.prefix(128))
        self.launchCount = max(0, launchCount)
        self.totalExecutionTime = max(0, totalExecutionTime)
    }
}

public struct DeviceLabTechnicalInfo: Codable, Hashable, Sendable {
    public var deviceID: UUID
    public var deviceName: String
    public var deviceClass: DeviceLabDeviceClass
    public var modelIdentifier: String
    public var modelName: String
    public var osName: String
    public var osVersion: String
    public var osBuild: String
    public var architecture: String
    public var processorCount: Int
    public var activeProcessorCount: Int
    public var physicalMemoryBytes: UInt64
    public var storageTotalBytes: Int64
    public var storageAvailableBytes: Int64
    public var batteryLevel: Double?
    public var batteryState: String?
    public var thermalState: String
    public var lowPowerModeEnabled: Bool
    public var mosaicVersion: String
    public var mosaicBuild: String
    public var capabilities: DeviceLabCapabilities

    public init(
        deviceID: UUID,
        deviceName: String,
        deviceClass: DeviceLabDeviceClass,
        modelIdentifier: String,
        modelName: String,
        osName: String,
        osVersion: String,
        osBuild: String,
        architecture: String,
        processorCount: Int,
        activeProcessorCount: Int,
        physicalMemoryBytes: UInt64,
        storageTotalBytes: Int64,
        storageAvailableBytes: Int64,
        batteryLevel: Double?,
        batteryState: String?,
        thermalState: String,
        lowPowerModeEnabled: Bool,
        mosaicVersion: String,
        mosaicBuild: String,
        capabilities: DeviceLabCapabilities
    ) {
        self.deviceID = deviceID
        self.deviceName = deviceName
        self.deviceClass = deviceClass
        self.modelIdentifier = modelIdentifier
        self.modelName = modelName
        self.osName = osName
        self.osVersion = osVersion
        self.osBuild = osBuild
        self.architecture = architecture
        self.processorCount = processorCount
        self.activeProcessorCount = activeProcessorCount
        self.physicalMemoryBytes = physicalMemoryBytes
        self.storageTotalBytes = storageTotalBytes
        self.storageAvailableBytes = storageAvailableBytes
        self.batteryLevel = batteryLevel
        self.batteryState = batteryState
        self.thermalState = thermalState
        self.lowPowerModeEnabled = lowPowerModeEnabled
        self.mosaicVersion = mosaicVersion
        self.mosaicBuild = mosaicBuild
        self.capabilities = capabilities
    }
}

public struct DeviceLabRuntimeHealth: Codable, Hashable, Sendable {
    public var score: Int
    public var activeSessions: Int
    public var runnerSlotsTotal: Int
    public var runnerSlotsAvailable: Int
    public var installedSupportPacks: Int
    public var rejectedSupportPacks: Int
    public var aotImagesReady: Int
    public var aotImagesUnhealthy: Int
    public var aotCacheBytes: UInt64
    public var sandboxEnabled: Bool
    public var issues: [DeviceLabHealthIssue]

    public init(
        score: Int = 100,
        activeSessions: Int = 0,
        runnerSlotsTotal: Int = 0,
        runnerSlotsAvailable: Int = 0,
        installedSupportPacks: Int = 0,
        rejectedSupportPacks: Int = 0,
        aotImagesReady: Int = 0,
        aotImagesUnhealthy: Int = 0,
        aotCacheBytes: UInt64 = 0,
        sandboxEnabled: Bool = true,
        issues: [DeviceLabHealthIssue] = []
    ) {
        self.score = max(0, min(100, score))
        self.activeSessions = max(0, activeSessions)
        self.runnerSlotsTotal = max(0, runnerSlotsTotal)
        self.runnerSlotsAvailable = max(0, min(runnerSlotsAvailable, self.runnerSlotsTotal))
        self.installedSupportPacks = max(0, installedSupportPacks)
        self.rejectedSupportPacks = max(0, rejectedSupportPacks)
        self.aotImagesReady = max(0, aotImagesReady)
        self.aotImagesUnhealthy = max(0, aotImagesUnhealthy)
        self.aotCacheBytes = aotCacheBytes
        self.sandboxEnabled = sandboxEnabled
        self.issues = issues
    }
}

public struct DeviceLabSnapshot: Codable, Hashable, Sendable {
    public var capturedAt: Date
    public var technical: DeviceLabTechnicalInfo
    public var health: DeviceLabRuntimeHealth
    public var aotImages: [DeviceLabAOTRecord]
    public var activeSupportPacks: [String]
    public var applications: [DeviceLabApplicationRecord]

    public init(
        capturedAt: Date = Date(),
        technical: DeviceLabTechnicalInfo,
        health: DeviceLabRuntimeHealth,
        aotImages: [DeviceLabAOTRecord] = [],
        activeSupportPacks: [String] = [],
        applications: [DeviceLabApplicationRecord] = []
    ) {
        self.capturedAt = capturedAt
        self.technical = technical
        self.health = health
        self.aotImages = aotImages
        self.activeSupportPacks = activeSupportPacks
        self.applications = Array(applications.prefix(4096))
    }
}

public struct DeviceLabPeer: Identifiable, Hashable, Sendable {
    public var id: String
    public var displayName: String
    public var endpointDescription: String
    public var deviceClass: DeviceLabDeviceClass?

    public init(
        id: String,
        displayName: String,
        endpointDescription: String,
        deviceClass: DeviceLabDeviceClass? = nil
    ) {
        self.id = id
        self.displayName = displayName
        self.endpointDescription = endpointDescription
        self.deviceClass = deviceClass
    }
}

public enum DeviceLabConnectionState: Equatable, Sendable {
    case idle
    case connecting
    case keyExchange
    case verificationRequired(code: String)
    case waitingForPeerVerification(code: String)
    case connected
    case failed(message: String)
    case closed
}
