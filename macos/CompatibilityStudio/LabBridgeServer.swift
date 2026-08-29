/*
 * Mosaic — Compatibility Studio Lab Bridge.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: authenticated loopback-only bridge for external development tools.
 * The bridge is intentionally JSON and length-prefixed for language-neutral
 * clients while Device Lab's mobile protocol remains binary and encrypted.
 * Changelog:
 * - 2026-08-30: initial bounded local bridge with CSPRNG token discovery file.
 */
import Foundation
import Network
import Security

struct LabBridgeDiscoveryDocument: Codable, Sendable {
    var protocolVersion: UInt16
    var host: String
    var port: UInt16
    var token: String
    var processIdentifier: Int32
    var capabilities: [MosaicLabBridgeCapability]
}

@MainActor
final class LabBridgeServer: ObservableObject {
    typealias Handler = @MainActor (MosaicLabBridgeRequest) async -> MosaicLabBridgeResponse

    @Published private(set) var isRunning = false
    @Published private(set) var port: UInt16?
    @Published private(set) var connectedClients = 0
    @Published private(set) var lastError: String?

    static let maximumRequestBytes = 1024 * 1024
    static let maximumConnections = 8

    private let queue = DispatchQueue(label: "dev.mosaic.compatibility-studio.lab-bridge", qos: .utility)
    private var listener: NWListener?
    private var connections: [ObjectIdentifier: NWConnection] = [:]
    private let token: String
    private let handler: Handler

    init(handler: @escaping Handler) {
        self.handler = handler
        token = Self.makeToken()
    }

    deinit {
        listener?.cancel()
        for connection in connections.values { connection.cancel() }
    }

    func start() {
        guard listener == nil else { return }
        do {
            let parameters = NWParameters.tcp
            parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
            parameters.allowLocalEndpointReuse = false
            let listener = try NWListener(using: parameters)
            listener.newConnectionLimit = Self.maximumConnections
            listener.stateUpdateHandler = { [weak self] state in
                Task { @MainActor in self?.handleListenerState(state) }
            }
            listener.newConnectionHandler = { [weak self] connection in
                Task { @MainActor in self?.accept(connection) }
            }
            self.listener = listener
            listener.start(queue: queue)
        } catch {
            lastError = error.localizedDescription
            stop()
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
        for connection in connections.values { connection.cancel() }
        connections.removeAll()
        connectedClients = 0
        isRunning = false
        port = nil
        try? FileManager.default.removeItem(at: Self.discoveryURL)
    }

    private func handleListenerState(_ state: NWListener.State) {
        switch state {
        case .ready:
            guard let listenerPort = listener?.port else {
                lastError = "Lab Bridge listener started without a bound port."
                stop()
                return
            }
            port = listenerPort.rawValue
            isRunning = publishDiscovery(port: listenerPort.rawValue)
            if !isRunning { stop() }
        case .failed(let error):
            lastError = error.localizedDescription
            stop()
        case .cancelled:
            isRunning = false
        default:
            break
        }
    }

    private func accept(_ connection: NWConnection) {
        guard connections.count < Self.maximumConnections else {
            connection.cancel()
            return
        }
        let identifier = ObjectIdentifier(connection)
        connections[identifier] = connection
        connectedClients = connections.count
        connection.stateUpdateHandler = { [weak self, weak connection] state in
            guard let connection else { return }
            if case .failed = state {
                Task { @MainActor in self?.remove(connection) }
            } else if case .cancelled = state {
                Task { @MainActor in self?.remove(connection) }
            }
        }
        connection.start(queue: queue)
        receiveLength(on: connection)
    }

    private func remove(_ connection: NWConnection) {
        connections.removeValue(forKey: ObjectIdentifier(connection))
        connectedClients = connections.count
    }

    private nonisolated func receiveLength(on connection: NWConnection) {
        connection.receive(minimumIncompleteLength: 4, maximumLength: 4) { [weak self] data, _, complete, error in
            guard let self else { return }
            if let error {
                connection.cancel()
                Task { @MainActor in self.lastError = error.localizedDescription }
                return
            }
            guard let data, data.count == 4 else {
                if complete { connection.cancel() }
                else { self.receiveLength(on: connection) }
                return
            }
            let length = data.withUnsafeBytes { raw -> UInt32 in
                var value: UInt32 = 0
                withUnsafeMutableBytes(of: &value) { $0.copyBytes(from: raw) }
                return UInt32(bigEndian: value)
            }
            guard length > 0, length <= UInt32(Self.maximumRequestBytes) else {
                connection.cancel()
                return
            }
            self.receivePayload(Int(length), on: connection)
        }
    }

    private nonisolated func receivePayload(_ length: Int, on connection: NWConnection) {
        connection.receive(minimumIncompleteLength: length, maximumLength: length) { [weak self] data, _, _, error in
            guard let self else { return }
            if error != nil {
                connection.cancel()
                return
            }
            guard let data, data.count == length else {
                connection.cancel()
                return
            }
            Task { @MainActor in
                await self.process(data, on: connection)
            }
        }
    }

    private func process(_ data: Data, on connection: NWConnection) async {
        let response: MosaicLabBridgeResponse
        do {
            let request = try JSONDecoder().decode(MosaicLabBridgeRequest.self, from: data)
            guard request.protocolVersion == 1 else {
                response = .init(requestID: request.requestID, succeeded: false,
                                 errorCode: "unsupported-version",
                                 message: "Unsupported Mosaic Lab Bridge protocol version.")
                send(response, on: connection, closeAfterSend: true)
                return
            }
            guard Self.constantTimeEqual(request.token, token) else {
                response = .init(requestID: request.requestID, succeeded: false,
                                 errorCode: "unauthorized", message: "Invalid Lab Bridge token.")
                send(response, on: connection, closeAfterSend: true)
                return
            }
            guard request.payload.count <= Self.maximumRequestBytes else {
                response = .init(requestID: request.requestID, succeeded: false,
                                 errorCode: "payload-too-large", message: "Request payload is too large.")
                send(response, on: connection, closeAfterSend: true)
                return
            }
            response = await handler(request)
        } catch {
            response = .init(requestID: UUID(), succeeded: false,
                             errorCode: "malformed-request", message: error.localizedDescription)
        }
        send(response, on: connection, closeAfterSend: false)
    }

    private nonisolated func send(_ response: MosaicLabBridgeResponse,
                                  on connection: NWConnection,
                                  closeAfterSend: Bool) {
        guard let payload = try? JSONEncoder().encode(response),
              payload.count <= Self.maximumRequestBytes else {
            connection.cancel()
            return
        }
        var length = UInt32(payload.count).bigEndian
        var frame = Data()
        withUnsafeBytes(of: &length) { frame.append(contentsOf: $0) }
        frame.append(payload)
        connection.send(content: frame, completion: .contentProcessed { [weak self] error in
            if error != nil || closeAfterSend {
                connection.cancel()
                return
            }
            self?.receiveLength(on: connection)
        })
    }

    private func publishDiscovery(port: UInt16) -> Bool {
        let document = LabBridgeDiscoveryDocument(
            protocolVersion: 1,
            host: "127.0.0.1",
            port: port,
            token: token,
            processIdentifier: ProcessInfo.processInfo.processIdentifier,
            capabilities: MosaicLabBridgeCapability.allCases
        )
        do {
            let directory = Self.discoveryURL.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let data = try JSONEncoder().encode(document)
            try data.write(to: Self.discoveryURL, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: Self.discoveryURL.path)
            return true
        } catch {
            lastError = "Could not publish Lab Bridge discovery file: \(error.localizedDescription)"
            return false
        }
    }

    static var discoveryURL: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base
            .appendingPathComponent("Mosaic", isDirectory: true)
            .appendingPathComponent("CompatibilityStudio", isDirectory: true)
            .appendingPathComponent("lab-bridge.json")
    }

    private static func makeToken() -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        precondition(SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess)
        return Data(bytes).base64EncodedString()
    }

    private static func constantTimeEqual(_ lhs: String, _ rhs: String) -> Bool {
        let left = Array(lhs.utf8)
        let right = Array(rhs.utf8)
        var difference = UInt8(left.count == right.count ? 0 : 1)
        let count = max(left.count, right.count)
        for index in 0..<count {
            let a = index < left.count ? left[index] : 0
            let b = index < right.count ? right[index] : 0
            difference |= a ^ b
        }
        return difference == 0
    }
}
