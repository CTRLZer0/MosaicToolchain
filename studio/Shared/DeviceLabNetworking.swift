/*
 * Mosaic — shared Device Lab networking.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: Bonjour discovery/advertising and TCP transport for Device Lab.
 * Pairing, payload semantics and UI remain separate and reusable across other
 * transports such as a future USB tunnel.
 * Changelog:
 * - 2026-08-30: filter incompatible Bonjour peers and bound service text by UTF-8 bytes.
 * - 2026-08-30: make transport start idempotent before NWConnection becomes ready.
 * - 2026-08-30: enforce concurrent connection limits without exhausting NWListener.
 * - 2026-08-30: initial Bonjour browser/host and framed connection transport.
 */
import Foundation
import Network

public enum DeviceLabNetworking {
    public static let bonjourType = "_mosaiclab._tcp"
    public static let maximumConnections = 8
    public static let advertisedProtocolMajor = "1"

    static func boundedUTF8(_ value: String, maximumBytes: Int, fallback: String = "") -> String {
        guard maximumBytes > 0 else { return "" }
        var result = ""
        result.reserveCapacity(min(value.count, maximumBytes))
        var used = 0
        for character in value {
            let text = String(character)
            let bytes = text.utf8.count
            if used + bytes > maximumBytes { break }
            result.append(character)
            used += bytes
        }
        if !result.isEmpty { return result }
        if !fallback.isEmpty, fallback.utf8.count <= maximumBytes { return fallback }
        return ""
    }
}

@MainActor
public final class DeviceLabBrowser: ObservableObject {
    @Published public private(set) var peers: [DeviceLabPeer] = []
    @Published public private(set) var errorMessage: String?

    private let queue = DispatchQueue(label: "dev.mosaic.device-lab.browser", qos: .utility)
    private var browser: NWBrowser?
    private var endpoints: [String: NWEndpoint] = [:]

    public init() {}

    public func start() {
        guard browser == nil else { return }
        let parameters = NWParameters.tcp
        parameters.includePeerToPeer = true
        let browser = NWBrowser(
            for: .bonjourWithTXTRecord(type: DeviceLabNetworking.bonjourType, domain: nil),
            using: parameters
        )
        browser.stateUpdateHandler = { [weak self] state in
            Task { @MainActor in
                guard let self else { return }
                switch state {
                case .ready:
                    self.errorMessage = nil
                case .failed(let error):
                    self.errorMessage = error.localizedDescription
                case .cancelled:
                    break
                default:
                    break
                }
            }
        }
        browser.browseResultsChangedHandler = { [weak self] results, _ in
            let resolved = results.compactMap(Self.resolve)
            Task { @MainActor in
                guard let self else { return }
                self.endpoints = Dictionary(uniqueKeysWithValues: resolved.map { ($0.peer.id, $0.endpoint) })
                self.peers = resolved.map(\.peer).sorted {
                    $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending
                }
            }
        }
        self.browser = browser
        browser.start(queue: queue)
    }

    public func stop() {
        browser?.cancel()
        browser = nil
        peers = []
        endpoints = [:]
        errorMessage = nil
    }

    public func connect(to peer: DeviceLabPeer) -> DeviceLabTransportConnection? {
        guard let endpoint = endpoints[peer.id] else { return nil }
        let parameters = NWParameters.tcp
        parameters.includePeerToPeer = true
        return DeviceLabTransportConnection(
            connection: NWConnection(to: endpoint, using: parameters)
        )
    }

    private nonisolated static func resolve(
        _ result: NWBrowser.Result
    ) -> (peer: DeviceLabPeer, endpoint: NWEndpoint)? {
        guard case let .bonjour(txtRecord) = result.metadata,
              txtRecord["protocol"] == DeviceLabNetworking.advertisedProtocolMajor else {
            return nil
        }

        var displayName = result.endpoint.debugDescription
        var identifier = result.endpoint.debugDescription
        if case let .service(name, type, domain, _) = result.endpoint {
            displayName = name
            identifier = "\(name)|\(type)|\(domain)"
        }

        let deviceClass = txtRecord["class"].flatMap(DeviceLabDeviceClass.init(rawValue:))
        return (
            DeviceLabPeer(
                id: identifier,
                displayName: displayName,
                endpointDescription: result.endpoint.debugDescription,
                deviceClass: deviceClass
            ),
            result.endpoint
        )
    }
}

@MainActor
public final class DeviceLabHost: ObservableObject {
    public typealias NewConnectionHandler = @MainActor (DeviceLabTransportConnection) -> Void

    @Published public private(set) var isRunning = false
    @Published public private(set) var errorMessage: String?

    private let queue = DispatchQueue(label: "dev.mosaic.device-lab.host", qos: .utility)
    private var listener: NWListener?
    private var activeConnections = 0
    private let newConnectionHandler: NewConnectionHandler

    public init(newConnectionHandler: @escaping NewConnectionHandler) {
        self.newConnectionHandler = newConnectionHandler
    }

    public func start(
        serviceName: String,
        deviceClass: DeviceLabDeviceClass,
        mosaicVersion: String
    ) {
        guard listener == nil else { return }
        do {
            let parameters = NWParameters.tcp
            parameters.includePeerToPeer = true
            let listener = try NWListener(using: parameters, on: .any)
            let txtRecord = NWTXTRecord([
                "protocol": DeviceLabNetworking.advertisedProtocolMajor,
                "class": deviceClass.rawValue,
                "mosaic": DeviceLabNetworking.boundedUTF8(mosaicVersion, maximumBytes: 64),
            ])
            listener.service = NWListener.Service(
                name: DeviceLabNetworking.boundedUTF8(
                    serviceName.trimmingCharacters(in: .whitespacesAndNewlines),
                    maximumBytes: 63,
                    fallback: "Mosaic Device"
                ),
                type: DeviceLabNetworking.bonjourType,
                domain: nil,
                txtRecord: txtRecord
            )
            listener.stateUpdateHandler = { [weak self] state in
                Task { @MainActor in
                    guard let self else { return }
                    switch state {
                    case .ready:
                        self.isRunning = true
                        self.errorMessage = nil
                    case .failed(let error):
                        self.errorMessage = error.localizedDescription
                        self.stop()
                    case .cancelled:
                        self.isRunning = false
                    default:
                        break
                    }
                }
            }
            listener.newConnectionHandler = { [weak self] connection in
                Task { @MainActor in
                    guard let self, self.activeConnections < DeviceLabNetworking.maximumConnections else {
                        connection.cancel()
                        return
                    }
                    self.activeConnections += 1
                    let transport = DeviceLabTransportConnection(connection: connection) { [weak self] in
                        Task { @MainActor in
                            self?.activeConnections = max(0, (self?.activeConnections ?? 1) - 1)
                        }
                    }
                    self.newConnectionHandler(transport)
                }
            }
            self.listener = listener
            listener.start(queue: queue)
        } catch {
            errorMessage = error.localizedDescription
            stop()
        }
    }

    public func stop() {
        listener?.cancel()
        listener = nil
        activeConnections = 0
        isRunning = false
    }
}

@MainActor
public final class DeviceLabTransportConnection: ObservableObject, Identifiable {
    public let id = UUID()

    @Published public private(set) var isReady = false
    @Published public private(set) var isClosed = false
    @Published public private(set) var errorMessage: String?

    public var frameHandler: (@MainActor (DeviceLabFrame) async -> Void)?

    private let queue = DispatchQueue(label: "dev.mosaic.device-lab.transport", qos: .userInitiated)
    private let connection: NWConnection
    private var receiveBuffer = Data()
    private let onClose: (() -> Void)?
    private var closeNotified = false
    private var started = false

    public init(connection: NWConnection, onClose: (() -> Void)? = nil) {
        self.connection = connection
        self.onClose = onClose
    }

    deinit { connection.cancel() }

    public func start() {
        guard !started, !isClosed else { return }
        started = true
        connection.stateUpdateHandler = { [weak self] state in
            Task { @MainActor in self?.handle(state) }
        }
        connection.start(queue: queue)
        receive()
    }

    public func send(_ frame: DeviceLabFrame) throws {
        guard started, !isClosed else { throw DeviceLabProtocolError.malformedFrame }
        let data = try DeviceLabWireCodec.encode(frame)
        connection.send(content: data, completion: .contentProcessed { [weak self] error in
            guard let error else { return }
            Task { @MainActor in self?.fail(error.localizedDescription) }
        })
    }

    public func close() {
        guard !isClosed else { return }
        connection.cancel()
        finish()
    }

    private func receive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, complete, error in
            Task { @MainActor in
                guard let self else { return }
                if let error {
                    self.fail(error.localizedDescription)
                    return
                }
                if let data, !data.isEmpty {
                    self.receiveBuffer.append(data)
                    do {
                        let frames = try DeviceLabWireCodec.decodeAvailable(from: &self.receiveBuffer)
                        for frame in frames {
                            if let handler = self.frameHandler { await handler(frame) }
                        }
                    } catch {
                        self.fail(error.localizedDescription)
                        return
                    }
                }
                if complete {
                    self.finish()
                } else if !self.isClosed {
                    self.receive()
                }
            }
        }
    }

    private func handle(_ state: NWConnection.State) {
        switch state {
        case .ready:
            isReady = true
            errorMessage = nil
        case .failed(let error):
            fail(error.localizedDescription)
        case .cancelled:
            finish()
        default:
            break
        }
    }

    private func fail(_ message: String) {
        errorMessage = message
        connection.cancel()
        finish()
    }

    private func finish() {
        guard !isClosed else { return }
        isClosed = true
        isReady = false
        receiveBuffer.removeAll(keepingCapacity: false)
        if !closeNotified {
            closeNotified = true
            onClose?()
        }
    }
}
