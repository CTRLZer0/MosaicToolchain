/*
 * Mosaic — Compatibility Studio laboratory interface.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: responsive, action-oriented UI for Device Lab, external tools,
 * plugins and the local Lab Bridge. All grids adapt to window width.
 * Changelog:
 * - 2026-08-30: initial laboratory UI.
 */
import AppKit
import SwiftUI

enum LaboratoryPage: String, CaseIterable, Identifiable {
    case devices = "Devices"
    case tools = "Tools"
    case plugins = "Plugins"
    case bridge = "Lab Bridge"

    var id: Self { self }

    var symbol: String {
        switch self {
        case .devices: "ipad.and.iphone"
        case .tools: "wrench.and.screwdriver"
        case .plugins: "puzzlepiece.extension"
        case .bridge: "point.3.connected.trianglepath.dotted"
        }
    }
}

struct LaboratoryView: View {
    @ObservedObject var store: LaboratoryStore
    @State private var page: LaboratoryPage = .devices

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                LabPageHeader(
                    title: "Mosaic Laboratory",
                    subtitle: "Connect a device, inspect runtime health, run experiments and extend the lab without rebuilding Compatibility Studio."
                )

                Picker("Laboratory section", selection: $page) {
                    ForEach(LaboratoryPage.allCases) { item in
                        Label(item.rawValue, systemImage: item.symbol).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 720)

                switch page {
                case .devices:
                    DeviceLabView(store: store, browser: store.browser)
                case .tools:
                    ExternalToolsView(store: store, catalog: store.tools)
                case .plugins:
                    PluginsView(store: store, catalog: store.plugins)
                case .bridge:
                    LabBridgeView(store: store, bridge: store.bridge)
                }
            }
            .padding(28)
            .frame(maxWidth: 1180, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
        .safeAreaInset(edge: .bottom) {
            HStack(spacing: 10) {
                Image(systemName: "info.circle")
                    .foregroundStyle(.secondary)
                Text(store.statusMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                Spacer()
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 10)
            .background(.bar)
        }
    }
}

private struct LabPageHeader: View {
    let title: String
    let subtitle: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title)
                .font(.largeTitle.bold())
            Text(subtitle)
                .font(.body)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct DeviceLabView: View {
    @ObservedObject var store: LaboratoryStore
    @ObservedObject var browser: DeviceLabBrowser

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            if let session = store.activeSession {
                ConnectedDeviceView(store: store, session: session)
            } else {
                discovery
            }
        }
    }

    private var discovery: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Available Mosaic devices")
                        .font(.title2.weight(.semibold))
                    Text("Devices advertise only while Device Lab is enabled. Pairing still requires verification on both screens.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 16)
                Button {
                    browser.stop()
                    browser.start()
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
            }

            if let error = browser.errorMessage {
                LabNotice(
                    title: "Discovery needs attention",
                    message: error,
                    symbol: "wifi.exclamationmark",
                    warning: true
                )
            }

            if browser.peers.isEmpty {
                MosaicCard {
                    ContentUnavailableView(
                        "No devices found",
                        systemImage: "ipad.and.iphone.slash",
                        description: Text("Enable Device Lab on a Mosaic iPhone or iPad connected to the same local network. Peer-to-peer discovery is also enabled.")
                    )
                    .frame(maxWidth: .infinity, minHeight: 220)
                }
            } else {
                LazyVGrid(
                    columns: [GridItem(.adaptive(minimum: 240, maximum: 360), spacing: 14)],
                    alignment: .leading,
                    spacing: 14
                ) {
                    ForEach(browser.peers) { peer in
                        DeviceDiscoveryCard(peer: peer) {
                            store.connect(to: peer)
                        }
                    }
                }
            }
        }
    }
}

private struct DeviceDiscoveryCard: View {
    let peer: DeviceLabPeer
    let connect: () -> Void

    var body: some View {
        MosaicCard {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .top, spacing: 12) {
                    Image(systemName: peer.deviceClass?.symbolName ?? "display")
                        .font(.system(size: 34, weight: .medium))
                        .frame(width: 44, height: 44)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(peer.displayName)
                            .font(.headline)
                            .lineLimit(2)
                        Text(peer.deviceClass?.rawValue ?? "Mosaic device")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 0)
                }

                Text(peer.endpointDescription)
                    .font(.caption.monospaced())
                    .foregroundStyle(.tertiary)
                    .lineLimit(2)
                    .textSelection(.enabled)

                Button(action: connect) {
                    Label("Connect securely", systemImage: "lock.badge.clock")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
            }
        }
    }
}

private struct ConnectedDeviceView: View {
    @ObservedObject var store: LaboratoryStore
    @ObservedObject var session: DeviceLabSession

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            deviceHero

            switch session.state {
            case .verificationRequired(let code), .waitingForPeerVerification(let code):
                verificationCard(code: code)
            case .failed(let message):
                LabNotice(
                    title: "Connection failed",
                    message: message,
                    symbol: "exclamationmark.triangle.fill",
                    warning: true
                )
            default:
                EmptyView()
            }

            if let snapshot = session.snapshot {
                SnapshotView(snapshot: snapshot, refresh: store.refreshDeviceSnapshot)
            } else if case .connected = session.state {
                MosaicCard {
                    HStack(spacing: 12) {
                        ProgressView()
                        VStack(alignment: .leading, spacing: 3) {
                            Text("Collecting device snapshot")
                                .font(.headline)
                            Text("Reading runtime health, AOT inventory and technical information…")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }

    private var deviceHero: some View {
        MosaicCard {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .center, spacing: 18) {
                    heroIdentity
                    Spacer()
                    heroActions
                }
                VStack(alignment: .leading, spacing: 16) {
                    heroIdentity
                    heroActions
                }
            }
        }
    }

    private var heroIdentity: some View {
        HStack(spacing: 14) {
            Image(systemName: session.snapshot?.technical.deviceClass.symbolName ?? "ipad.and.iphone")
                .font(.system(size: 42, weight: .medium))
                .frame(width: 56, height: 56)
            VStack(alignment: .leading, spacing: 5) {
                Text(session.snapshot?.technical.deviceName ?? session.peerName ?? "Mosaic device")
                    .font(.title2.weight(.semibold))
                if let technical = session.snapshot?.technical {
                    Text("\(technical.modelName) • \(technical.osName) \(technical.osVersion)")
                        .foregroundStyle(.secondary)
                } else if let version = session.peerMosaicVersion {
                    Text("Mosaic \(version)")
                        .foregroundStyle(.secondary)
                }
                connectionBadge
            }
        }
    }

    private var connectionBadge: some View {
        let label: String
        let status: MosaicStatusBadge.Status
        switch session.state {
        case .connected:
            label = "Connected & verified"
            status = .ready
        case .verificationRequired, .waitingForPeerVerification:
            label = "Verification required"
            status = .warning
        case .failed:
            label = "Connection failed"
            status = .warning
        case .closed:
            label = "Disconnected"
            status = .inactive
        default:
            label = "Connecting"
            status = .inactive
        }
        return MosaicStatusBadge(label, status: status)
    }

    private var heroActions: some View {
        HStack(spacing: 8) {
            if case .connected = session.state {
                Button(action: store.refreshDeviceSnapshot) {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
            }
            Button(role: .destructive, action: store.disconnect) {
                Label("Disconnect", systemImage: "xmark")
            }
        }
    }

    private func verificationCard(code: String) -> some View {
        MosaicCard {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 24) {
                    verificationContent(code: code)
                    Spacer()
                    verificationActions
                }
                VStack(alignment: .leading, spacing: 18) {
                    verificationContent(code: code)
                    verificationActions
                }
            }
        }
    }

    private func verificationContent(code: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Verify this connection", systemImage: "person.badge.key.fill")
                .font(.headline)
            Text("Confirm that the same code is visible on the mobile device. This prevents another machine on the network from silently joining the session.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Text(code)
                .font(.system(size: 32, weight: .bold, design: .monospaced))
                .tracking(4)
                .textSelection(.enabled)
                .accessibilityLabel("Verification code \(code)")
        }
    }

    private var verificationActions: some View {
        HStack(spacing: 8) {
            Button("Reject", role: .destructive) {
                store.confirmPairing(false)
            }
            .buttonStyle(.bordered)
            Button("Codes match") {
                store.confirmPairing(true)
            }
            .buttonStyle(.borderedProminent)
        }
    }
}

private struct SnapshotView: View {
    let snapshot: DeviceLabSnapshot
    let refresh: () -> Void

    private var metricColumns: [GridItem] {
        [GridItem(.adaptive(minimum: 180, maximum: 260), spacing: 12)]
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text("Environment health")
                        .font(.title2.weight(.semibold))
                    Text("Snapshot captured \(snapshot.capturedAt.formatted(date: .abbreviated, time: .standard)).")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button(action: refresh) {
                    Label("Refresh snapshot", systemImage: "arrow.clockwise")
                }
            }

            LazyVGrid(columns: metricColumns, alignment: .leading, spacing: 12) {
                LabMetricCard(
                    title: "Health score",
                    value: "\(snapshot.health.score)",
                    detail: snapshot.health.issues.isEmpty ? "No active issues" : "\(snapshot.health.issues.count) issue(s)",
                    symbol: "heart.text.square"
                )
                LabMetricCard(
                    title: "Memory",
                    value: ByteCountFormatter.string(fromByteCount: Int64(clamping: snapshot.technical.physicalMemoryBytes), countStyle: .memory),
                    detail: "\(snapshot.technical.activeProcessorCount)/\(snapshot.technical.processorCount) CPU cores active",
                    symbol: "memorychip"
                )
                LabMetricCard(
                    title: "Storage available",
                    value: ByteCountFormatter.string(fromByteCount: max(0, snapshot.technical.storageAvailableBytes), countStyle: .file),
                    detail: "of \(ByteCountFormatter.string(fromByteCount: max(0, snapshot.technical.storageTotalBytes), countStyle: .file))",
                    symbol: "internaldrive"
                )
                LabMetricCard(
                    title: "AOT images",
                    value: "\(snapshot.health.aotImagesReady) ready",
                    detail: snapshot.health.aotImagesUnhealthy == 0 ? "All healthy" : "\(snapshot.health.aotImagesUnhealthy) need attention",
                    symbol: "shippingbox.fill"
                )
                LabMetricCard(
                    title: "Runner slots",
                    value: "\(snapshot.health.runnerSlotsAvailable)/\(snapshot.health.runnerSlotsTotal)",
                    detail: "\(snapshot.health.activeSessions) active session(s)",
                    symbol: "rectangle.stack.badge.play"
                )
                LabMetricCard(
                    title: "Thermal state",
                    value: snapshot.technical.thermalState.capitalized,
                    detail: snapshot.technical.lowPowerModeEnabled ? "Low Power Mode enabled" : "Normal power policy",
                    symbol: "thermometer.medium"
                )
            }

            if !snapshot.health.issues.isEmpty {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Needs attention")
                        .font(.headline)
                    ForEach(snapshot.health.issues.sorted { $0.severity > $1.severity }) { issue in
                        HealthIssueRow(issue: issue)
                    }
                }
            }

            TechnicalInfoCard(info: snapshot.technical, packs: snapshot.activeSupportPacks)
            AOTInventoryView(records: snapshot.aotImages)
        }
    }
}

private struct LabMetricCard: View {
    let title: String
    let value: String
    let detail: String
    let symbol: String

    var body: some View {
        MosaicCard {
            VStack(alignment: .leading, spacing: 8) {
                Label(title, systemImage: symbol)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.title3.bold())
                    .lineLimit(2)
                    .minimumScaleFactor(0.78)
                Text(detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct HealthIssueRow: View {
    let issue: DeviceLabHealthIssue

    var body: some View {
        MosaicCard {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: issue.severity >= .error ? "exclamationmark.triangle.fill" : "exclamationmark.circle.fill")
                    .foregroundStyle(issue.severity >= .error ? .red : .orange)
                    .font(.title3)
                VStack(alignment: .leading, spacing: 5) {
                    HStack {
                        Text(issue.message)
                            .font(.headline)
                        Spacer()
                        Text(issue.category.uppercased())
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(.secondary)
                    }
                    if !issue.subject.isEmpty {
                        Text(issue.subject)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                    if let remediation = issue.remediation, !remediation.isEmpty {
                        Text(remediation)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
    }
}

private struct TechnicalInfoCard: View {
    let info: DeviceLabTechnicalInfo
    let packs: [String]

    var body: some View {
        MosaicCard {
            VStack(alignment: .leading, spacing: 12) {
                Label("Technical information", systemImage: "info.square")
                    .font(.headline)
                Divider()
                Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 8) {
                    infoRow("Device", "\(info.modelName) (\(info.modelIdentifier))")
                    infoRow("OS", "\(info.osName) \(info.osVersion) (\(info.osBuild))")
                    infoRow("Architecture", info.architecture)
                    infoRow("Mosaic", "\(info.mosaicVersion) (\(info.mosaicBuild))")
                    infoRow("Device ID", info.deviceID.uuidString)
                    infoRow("Support packs", packs.isEmpty ? "None active" : packs.joined(separator: ", "))
                }
            }
        }
    }

    @ViewBuilder
    private func infoRow(_ label: String, _ value: String) -> some View {
        GridRow {
            Text(label)
                .foregroundStyle(.secondary)
            Text(value)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct AOTInventoryView: View {
    let records: [DeviceLabAOTRecord]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("AOT image health")
                .font(.headline)
            if records.isEmpty {
                MosaicCard {
                    Text("No AOT images are currently registered on this device.")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                ForEach(records) { record in
                    MosaicCard {
                        ViewThatFits(in: .horizontal) {
                            HStack(alignment: .center, spacing: 14) {
                                aotIdentity(record)
                                Spacer()
                                aotStats(record)
                            }
                            VStack(alignment: .leading, spacing: 12) {
                                aotIdentity(record)
                                aotStats(record)
                            }
                        }
                    }
                }
            }
        }
    }

    private func aotIdentity(_ record: DeviceLabAOTRecord) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 8) {
                Text(record.applicationName)
                    .font(.headline)
                MosaicStatusBadge(
                    record.state.rawValue.capitalized,
                    status: record.state == .ready ? .ready : .warning
                )
            }
            Text(record.applicationIdentifier)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
            if !record.reason.isEmpty {
                Text(record.reason)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func aotStats(_ record: DeviceLabAOTRecord) -> some View {
        VStack(alignment: .trailing, spacing: 4) {
            Text(ByteCountFormatter.string(fromByteCount: Int64(clamping: record.imageBytes), countStyle: .file))
                .font(.callout.monospacedDigit())
            Text("v\(record.formatVersion) • \(record.segmentCount) segments")
                .font(.caption)
                .foregroundStyle(.secondary)
            if record.temporaryArtifactCount > 0 {
                Text("\(record.temporaryArtifactCount) temporary artifact(s)")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
        }
    }
}

private struct ExternalToolsView: View {
    @ObservedObject var store: LaboratoryStore
    @ObservedObject var catalog: ExternalToolCatalog

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            sectionTitle(
                "External developer tools",
                "Optional integrations are detected automatically. Mosaic never requires them to launch or analyze an application."
            )

            LazyVGrid(
                columns: [GridItem(.adaptive(minimum: 270, maximum: 390), spacing: 14)],
                alignment: .leading,
                spacing: 14
            ) {
                ForEach(catalog.tools) { tool in
                    MosaicCard {
                        VStack(alignment: .leading, spacing: 12) {
                            HStack(alignment: .top) {
                                Image(systemName: tool.descriptor.kind.symbolName)
                                    .font(.title2)
                                    .frame(width: 32)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(tool.descriptor.displayName)
                                        .font(.headline)
                                    Text(tool.descriptor.kind.displayName)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                                availabilityBadge(tool.availability)
                            }

                            Text(tool.descriptor.notes)
                                .font(.callout)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)

                            if let executable = tool.resolvedExecutable {
                                Text(executable)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.tertiary)
                                    .lineLimit(2)
                                    .textSelection(.enabled)
                            }

                            FlowCapabilities(capabilities: toolCapabilityNames(tool.descriptor.capabilities))
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }

            HStack {
                Button(action: store.refreshLocalIntegrations) {
                    Label("Rescan tools", systemImage: "arrow.clockwise")
                }
                Spacer()
                Text("LLDB and xctrace are resolved through the active Xcode toolchain when possible.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func availabilityBadge(_ availability: MosaicLabToolAvailability) -> some View {
        switch availability {
        case .checking:
            return MosaicStatusBadge("Checking", status: .inactive)
        case .available(let version):
            return MosaicStatusBadge(version ?? "Available", status: .ready)
        case .unavailable:
            return MosaicStatusBadge("Not installed", status: .inactive)
        case .disabled:
            return MosaicStatusBadge("Disabled", status: .inactive)
        }
    }

    private func toolCapabilityNames(_ capabilities: MosaicLabToolCapabilities) -> [String] {
        var values: [String] = []
        if capabilities.contains(.localProcess) { values.append("Local") }
        if capabilities.contains(.remoteDevice) { values.append("Device") }
        if capabilities.contains(.attach) { values.append("Attach") }
        if capabilities.contains(.launch) { values.append("Launch") }
        if capabilities.contains(.liveStream) { values.append("Live stream") }
        if capabilities.contains(.structuredOutput) { values.append("Structured output") }
        if capabilities.contains(.exportArtifact) { values.append("Artifacts") }
        if capabilities.contains(.usbDevice) { values.append("USB") }
        return values
    }
}

private struct PluginsView: View {
    @ObservedObject var store: LaboratoryStore
    @ObservedObject var catalog: PluginCatalog

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .firstTextBaseline) {
                sectionTitle(
                    "Mosaic plugins",
                    "Native macOS bundles and Python packages run outside Studio and communicate through a bounded protocol."
                )
                Spacer(minLength: 16)
                Button {
                    NSWorkspace.shared.open(PluginCatalog.pluginsDirectory)
                } label: {
                    Label("Open Plugins Folder", systemImage: "folder")
                }
            }

            HStack(spacing: 10) {
                MosaicStatusBadge(
                    catalog.pythonExecutable == nil ? "Python unavailable" : "Python ready",
                    status: catalog.pythonExecutable == nil ? .inactive : .ready
                )
                Text(catalog.pythonExecutable ?? "Python plugins remain disabled until Python 3 is installed.")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .textSelection(.enabled)
            }

            if let error = catalog.lastError {
                LabNotice(
                    title: "Plugin discovery failed",
                    message: error,
                    symbol: "puzzlepiece.extension.fill",
                    warning: true
                )
            }

            if catalog.plugins.isEmpty {
                MosaicCard {
                    ContentUnavailableView(
                        "No plugins installed",
                        systemImage: "puzzlepiece.extension",
                        description: Text("Drop a native .bundle or Python .mosaicplugin package into the Plugins folder. Compatibility Studio validates it before enabling execution.")
                    )
                    .frame(maxWidth: .infinity, minHeight: 220)
                }
            } else {
                VStack(spacing: 12) {
                    ForEach(catalog.plugins) { plugin in
                        PluginCard(
                            plugin: plugin,
                            runRecord: store.pluginResults[plugin.id],
                            onToggle: { store.setPluginEnabled($0, plugin: plugin) },
                            onRun: { command in store.runPluginCommand(plugin, command: command) }
                        )
                    }
                }
            }

            Button(action: store.refreshLocalIntegrations) {
                Label("Rescan plugins", systemImage: "arrow.clockwise")
            }
        }
    }
}

private struct PluginCard: View {
    let plugin: MosaicInstalledPlugin
    let runRecord: PluginRunRecord?
    let onToggle: (Bool) -> Void
    let onRun: (MosaicPluginCommand) -> Void

    var body: some View {
        MosaicCard {
            VStack(alignment: .leading, spacing: 14) {
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .top, spacing: 14) {
                        pluginIdentity
                        Spacer()
                        pluginControls
                    }
                    VStack(alignment: .leading, spacing: 12) {
                        pluginIdentity
                        pluginControls
                    }
                }

                Divider()

                FlowCapabilities(capabilities: plugin.manifest.capabilities.map(\.rawValue))

                if !plugin.manifest.commands.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Commands")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                        ForEach(plugin.manifest.commands) { command in
                            HStack(alignment: .center, spacing: 10) {
                                Image(systemName: command.symbolName ?? "play.circle")
                                    .frame(width: 20)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(command.title)
                                        .font(.callout.weight(.medium))
                                    if !command.summary.isEmpty {
                                        Text(command.summary)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                }
                                Spacer()
                                Button("Run") { onRun(command) }
                                    .disabled(!plugin.isEnabled || plugin.validationMessage != nil)
                            }
                        }
                    }
                }

                if let runRecord {
                    PluginRunResultView(record: runRecord)
                }
            }
        }
    }

    private var pluginIdentity: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: plugin.manifest.runtime == .python3 ? "chevron.left.forwardslash.chevron.right" : "shippingbox")
                .font(.title2)
                .frame(width: 34)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Text(plugin.manifest.name)
                        .font(.headline)
                    MosaicStatusBadge(
                        plugin.manifest.runtime.displayName,
                        status: plugin.validationMessage == nil ? .ready : .warning
                    )
                }
                Text("\(plugin.manifest.identifier) • v\(plugin.manifest.version)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                if let message = plugin.validationMessage {
                    Text(message)
                        .font(.callout)
                        .foregroundStyle(.orange)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    private var pluginControls: some View {
        Toggle("Enabled", isOn: Binding(get: { plugin.isEnabled }, set: onToggle))
            .toggleStyle(.switch)
            .disabled(plugin.validationMessage != nil)
    }
}

private struct PluginRunResultView: View {
    let record: PluginRunRecord

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                switch record.state {
                case .running:
                    ProgressView().controlSize(.small)
                case .succeeded:
                    Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                case .failed:
                    Image(systemName: "xmark.circle.fill").foregroundStyle(.red)
                }
                Text(record.commandTitle)
                    .font(.callout.weight(.semibold))
                Spacer()
                if let duration = record.duration {
                    Text(duration.formatted(.number.precision(.fractionLength(3))) + " s")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
            Text(record.message)
                .font(.callout)
                .foregroundStyle(.secondary)
            if !record.diagnostics.isEmpty {
                DisclosureGroup("Plugin diagnostics") {
                    Text(record.diagnostics)
                        .font(.caption.monospaced())
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.top, 4)
                }
            }
        }
        .padding(10)
        .background(.quaternary.opacity(0.35), in: RoundedRectangle(cornerRadius: 10))
    }
}

private struct LabBridgeView: View {
    @ObservedObject var store: LaboratoryStore
    @ObservedObject var bridge: LabBridgeServer

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            sectionTitle(
                "Lab Bridge API",
                "A loopback-only API for scripts, editor extensions and external tools that need structured access to the Mosaic laboratory."
            )

            MosaicCard {
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .center, spacing: 18) {
                        bridgeIdentity
                        Spacer()
                        bridgeAction
                    }
                    VStack(alignment: .leading, spacing: 16) {
                        bridgeIdentity
                        bridgeAction
                    }
                }
            }

            if let error = bridge.lastError {
                LabNotice(
                    title: "Lab Bridge error",
                    message: error,
                    symbol: "network.slash",
                    warning: true
                )
            }

            MosaicCard {
                VStack(alignment: .leading, spacing: 12) {
                    Label("Security boundary", systemImage: "lock.shield")
                        .font(.headline)
                    Text("The server binds only to 127.0.0.1. A 256-bit random token is written to a user-only discovery file with mode 0600. Requests are bounded to 1 MiB and unknown methods are rejected.")
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Divider()
                    LabeledContent("Discovery file", value: LabBridgeServer.discoveryURL.path)
                        .textSelection(.enabled)
                    LabeledContent("Connected clients", value: "\(bridge.connectedClients)")
                    if let port = bridge.port {
                        LabeledContent("Loopback endpoint", value: "127.0.0.1:\(port)")
                            .textSelection(.enabled)
                    }
                }
            }

            MosaicCard {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Available methods")
                        .font(.headline)
                    bridgeMethod("lab.status", "Summarized laboratory status")
                    bridgeMethod("device.snapshot", "Current verified Device Lab snapshot")
                    bridgeMethod("plugins.list", "Installed plugin manifests")
                    bridgeMethod("tools.list", "Detected external-tool descriptors")
                }
            }
        }
    }

    private var bridgeIdentity: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text("Local integration endpoint")
                    .font(.title3.weight(.semibold))
                MosaicStatusBadge(
                    bridge.isRunning ? "Running" : "Stopped",
                    status: bridge.isRunning ? .ready : .inactive
                )
            }
            Text("Use this for VS Code extensions, Python/Rust utilities and custom contributor tooling. It is separate from the encrypted mobile Device Lab transport.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var bridgeAction: some View {
        Button(action: store.toggleBridge) {
            Label(
                bridge.isRunning ? "Stop Bridge" : "Start Bridge",
                systemImage: bridge.isRunning ? "stop.fill" : "play.fill"
            )
        }
        .buttonStyle(.borderedProminent)
    }

    private func bridgeMethod(_ name: String, _ summary: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 14) {
            Text(name)
                .font(.callout.monospaced().weight(.semibold))
                .frame(minWidth: 130, alignment: .leading)
            Text(summary)
                .font(.callout)
                .foregroundStyle(.secondary)
        }
    }
}

private struct LabNotice: View {
    let title: String
    let message: String
    let symbol: String
    let warning: Bool

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: symbol)
                .font(.title3)
                .foregroundStyle(warning ? .orange : .secondary)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.headline)
                Text(message)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(14)
        .background((warning ? Color.orange : Color.secondary).opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
    }
}

private struct FlowCapabilities: View {
    let capabilities: [String]

    var body: some View {
        if capabilities.isEmpty {
            EmptyView()
        } else {
            HStack(spacing: 6) {
                ForEach(capabilities.prefix(5), id: \.self) { capability in
                    Text(capability)
                        .font(.caption2.weight(.medium))
                        .padding(.horizontal, 7)
                        .padding(.vertical, 4)
                        .background(.quaternary, in: Capsule())
                }
                if capabilities.count > 5 {
                    Text("+\(capabilities.count - 5)")
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(.secondary)
                }
            }
        }
    }
}

@ViewBuilder
private func sectionTitle(_ title: String, _ subtitle: String) -> some View {
    VStack(alignment: .leading, spacing: 4) {
        Text(title)
            .font(.title2.weight(.semibold))
        Text(subtitle)
            .font(.callout)
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)
    }
}
