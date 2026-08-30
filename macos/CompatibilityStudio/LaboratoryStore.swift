/*
 * Mosaic — Compatibility Studio laboratory coordinator.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: thin orchestration layer for Device Lab, optional external tools,
 * plugins and the local Lab Bridge. Each subsystem owns its own policy/state.
 * Changelog:
 * - 2026-08-30: provide plugins only supported, approved Device Lab context.
 * - 2026-08-30: initial laboratory coordinator.
 */
import AppKit
import Foundation

@MainActor
final class LaboratoryStore: ObservableObject {
    @Published private(set) var activeSession: DeviceLabSession?
    @Published private(set) var selectedPeerID: String?
    @Published private(set) var pluginResults: [String: PluginRunRecord] = [:]
    @Published var statusMessage = "Laboratory ready. Discover a Mosaic device or inspect local tools."

    let browser = DeviceLabBrowser()
    let tools = ExternalToolCatalog()
    let plugins = PluginCatalog()

    /// Capabilities implemented by the current plugin host. A manifest may
    /// request future capabilities, but they are not granted until this set and
    /// the corresponding host adapter are deliberately extended.
    private let supportedPluginCapabilities: Set<MosaicPluginCapability> = [
        .readDeviceSnapshot,
        .readAOTInventory,
    ]

    lazy var bridge: LabBridgeServer = LabBridgeServer { [weak self] request in
        guard let self else {
            return MosaicLabBridgeResponse(
                requestID: request.requestID,
                succeeded: false,
                errorCode: "studio-unavailable",
                message: "Compatibility Studio is shutting down."
            )
        }
        return await self.handleBridgeRequest(request)
    }

    init() {
        browser.start()
    }

    deinit {
        browser.stop()
        activeSession?.close()
        bridge.stop()
    }

    func connect(to peer: DeviceLabPeer) {
        activeSession?.close()
        activeSession = nil
        selectedPeerID = peer.id
        guard let transport = browser.connect(to: peer) else {
            statusMessage = "The selected device is no longer available. Refresh discovery and try again."
            return
        }
        let session = DeviceLabSession(transport: transport, role: .desktop)
        activeSession = session
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
        session.start(displayName: Host.current().localizedName ?? "Compatibility Studio", mosaicVersion: version)
        statusMessage = "Connecting securely to \(peer.displayName)…"
    }

    func disconnect() {
        activeSession?.close()
        activeSession = nil
        selectedPeerID = nil
        statusMessage = "Device disconnected."
    }

    func confirmPairing(_ accepted: Bool) {
        activeSession?.confirmVerification(accepted)
        statusMessage = accepted
            ? "Verification accepted. Waiting for the mobile device if needed…"
            : "Pairing rejected."
    }

    func refreshDeviceSnapshot() {
        activeSession?.refreshSnapshot()
    }

    func refreshLocalIntegrations() {
        tools.refresh()
        plugins.refresh()
        statusMessage = "Refreshed external tools and plugins."
    }

    func setPluginEnabled(_ enabled: Bool, plugin: MosaicInstalledPlugin) {
        plugins.setEnabled(enabled, pluginID: plugin.id)
        statusMessage = enabled
            ? "Approved and enabled \(plugin.manifest.name) for this exact package fingerprint."
            : "Disabled \(plugin.manifest.name)."
    }

    func runPluginCommand(_ plugin: MosaicInstalledPlugin, command: MosaicPluginCommand) {
        pluginResults[plugin.id] = PluginRunRecord(
            state: .running,
            commandTitle: command.title,
            message: "Running…",
            duration: nil
        )
        let runner = PluginRunner(pythonExecutable: plugins.pythonExecutable)
        let invocation = pluginInvocation(plugin: plugin, command: command)
        Task {
            do {
                let payload = try JSONEncoder().encode(invocation)
                let result = try await runner.invoke(
                    plugin,
                    method: "command.execute",
                    payload: payload
                )
                pluginResults[plugin.id] = PluginRunRecord(
                    state: result.response.succeeded ? .succeeded : .failed,
                    commandTitle: command.title,
                    message: result.response.message
                        ?? (result.response.succeeded ? "Completed successfully." : "Plugin reported a failure."),
                    duration: result.duration,
                    diagnostics: result.diagnostics
                )
            } catch {
                pluginResults[plugin.id] = PluginRunRecord(
                    state: .failed,
                    commandTitle: command.title,
                    message: error.localizedDescription,
                    duration: nil
                )
            }
        }
    }

    func toggleBridge() {
        if bridge.isRunning {
            bridge.stop()
            statusMessage = "Lab Bridge stopped."
        } else {
            bridge.start()
            statusMessage = "Starting loopback-only Lab Bridge…"
        }
    }

    private func pluginInvocation(
        plugin: MosaicInstalledPlugin,
        command: MosaicPluginCommand
    ) -> MosaicPluginCommandInvocation {
        let grants = plugin.manifest.capabilities
            .filter { supportedPluginCapabilities.contains($0) }
            .sorted { $0.rawValue < $1.rawValue }
        let snapshot = activeSession?.snapshot
        return MosaicPluginCommandInvocation(
            commandID: command.id,
            grantedCapabilities: grants,
            deviceSnapshot: grants.contains(.readDeviceSnapshot) ? snapshot : nil,
            aotInventory: grants.contains(.readAOTInventory) ? snapshot?.aotImages : nil
        )
    }

    private func handleBridgeRequest(_ request: MosaicLabBridgeRequest) async -> MosaicLabBridgeResponse {
        switch request.method {
        case "lab.status":
            let status = LabBridgeStatus(
                deviceConnected: activeSession.map { if case .connected = $0.state { true } else { false } } ?? false,
                deviceName: activeSession?.peerName,
                pluginCount: plugins.plugins.count,
                externalToolCount: tools.tools.count
            )
            return encodeBridgeResponse(requestID: request.requestID, value: status)

        case "device.snapshot":
            guard let snapshot = activeSession?.snapshot else {
                return MosaicLabBridgeResponse(
                    requestID: request.requestID,
                    succeeded: false,
                    errorCode: "no-device-snapshot",
                    message: "No verified Device Lab snapshot is currently available."
                )
            }
            return encodeBridgeResponse(requestID: request.requestID, value: snapshot)

        case "plugins.list":
            let manifests = plugins.plugins.map(\.manifest)
            return encodeBridgeResponse(requestID: request.requestID, value: manifests)

        case "tools.list":
            let descriptors = tools.tools.map(\.descriptor)
            return encodeBridgeResponse(requestID: request.requestID, value: descriptors)

        default:
            return MosaicLabBridgeResponse(
                requestID: request.requestID,
                succeeded: false,
                errorCode: "method-not-found",
                message: "Unknown Lab Bridge method: \(request.method)"
            )
        }
    }

    private func encodeBridgeResponse<T: Encodable>(
        requestID: UUID,
        value: T
    ) -> MosaicLabBridgeResponse {
        do {
            let payload = try JSONEncoder().encode(value)
            guard payload.count <= LabBridgeServer.maximumRequestBytes else {
                return MosaicLabBridgeResponse(
                    requestID: requestID,
                    succeeded: false,
                    errorCode: "response-too-large",
                    message: "The requested response exceeds the Lab Bridge size limit."
                )
            }
            return MosaicLabBridgeResponse(requestID: requestID, succeeded: true, payload: payload)
        } catch {
            return MosaicLabBridgeResponse(
                requestID: requestID,
                succeeded: false,
                errorCode: "encoding-failed",
                message: error.localizedDescription
            )
        }
    }
}

enum PluginRunState: Sendable {
    case running
    case succeeded
    case failed
}

struct PluginRunRecord: Sendable {
    var state: PluginRunState
    var commandTitle: String
    var message: String
    var duration: TimeInterval?
    var diagnostics: String = ""
}

private struct LabBridgeStatus: Codable {
    var deviceConnected: Bool
    var deviceName: String?
    var pluginCount: Int
    var externalToolCount: Int
}
