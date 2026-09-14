/*
 * Mosaic — shared Device Lab secure session coordinator.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: converts framed transport events into semantic pairing, snapshot and
 * experiment operations. UI never handles cryptographic/session details.
 * Changelog:
 * - 2026-08-30: bound pairing/requests and correlate secure responses by request ID.
 * - 2026-08-30: handle verification confirmation from either pending state.
 * - 2026-08-30: initial verified session state machine.
 */
import Foundation

@MainActor
public final class DeviceLabSession: ObservableObject, Identifiable {
    public typealias SnapshotProvider = @MainActor () async throws -> DeviceLabSnapshot
    public typealias ExperimentProvider = @MainActor (DeviceLabExperimentPlan) async throws -> DeviceLabExperimentResult

    public let id = UUID()
    public let role: DeviceLabPairingRole

    @Published public private(set) var state: DeviceLabConnectionState = .idle
    @Published public private(set) var snapshot: DeviceLabSnapshot?
    @Published public private(set) var peerName: String?
    @Published public private(set) var peerMosaicVersion: String?
    @Published public private(set) var lastError: String?
    @Published public private(set) var lastExperiment: DeviceLabExperimentResult?

    private let transport: DeviceLabTransportConnection
    private let secureSession: DeviceLabSecureSession
    private let snapshotProvider: SnapshotProvider?
    private let experimentProvider: ExperimentProvider?
    private var localVerificationAccepted = false
    private var peerVerificationAccepted = false
    private var nextRequestID: UInt64 = 1
    private var helloSent = false
    private var started = false
    private var handshakeTimeoutTask: Task<Void, Never>?
    private var snapshotTimeoutTask: Task<Void, Never>?
    private var experimentTimeoutTask: Task<Void, Never>?
    private var pendingSnapshotRequestID: UInt64?
    private var pendingExperimentRequestID: UInt64?

    public init(
        transport: DeviceLabTransportConnection,
        role: DeviceLabPairingRole,
        snapshotProvider: SnapshotProvider? = nil,
        experimentProvider: ExperimentProvider? = nil
    ) {
        self.transport = transport
        self.role = role
        self.snapshotProvider = snapshotProvider
        self.experimentProvider = experimentProvider
        self.secureSession = DeviceLabSecureSession(role: role)
    }

    deinit {
        handshakeTimeoutTask?.cancel()
        snapshotTimeoutTask?.cancel()
        experimentTimeoutTask?.cancel()
    }

    public func start(displayName: String, mosaicVersion: String) {
        guard !started else { return }
        started = true
        state = .connecting
        transport.frameHandler = { [weak self] frame in
            await self?.handle(frame)
        }
        transport.start()
        scheduleHandshakeTimeout()
        do {
            let hello = secureSession.makeHello(
                displayName: displayName,
                mosaicVersion: mosaicVersion
            )
            let payload = try DeviceLabPayloadCodec.encode(hello)
            try transport.send(DeviceLabFrame(type: .pairingHello, payload: payload))
            helloSent = true
            state = .keyExchange
        } catch {
            fail(error)
        }
    }

    public func confirmVerification(_ accepted: Bool) {
        let code: String
        switch state {
        case .verificationRequired(let value), .waitingForPeerVerification(let value):
            code = value
        default:
            return
        }

        do {
            localVerificationAccepted = accepted
            let decision = DeviceLabVerificationDecision(accepted: accepted)
            let payload = try DeviceLabPayloadCodec.encode(decision)
            try sendSecure(type: .verificationDecision, payload: payload)
            if !accepted {
                closeInternal(sendClose: false)
                return
            }
            if peerVerificationAccepted {
                becomeConnected()
            } else {
                state = .waitingForPeerVerification(code: code)
            }
        } catch {
            fail(error)
        }
    }

    public func refreshSnapshot() {
        guard case .connected = state, pendingSnapshotRequestID == nil else { return }
        do {
            let requestID = allocateRequestID()
            pendingSnapshotRequestID = requestID
            try sendSecure(type: .requestSnapshot, requestID: requestID)
            scheduleSnapshotTimeout(requestID: requestID)
        } catch {
            pendingSnapshotRequestID = nil
            fail(error)
        }
    }

    public func runExperiment(_ plan: DeviceLabExperimentPlan) {
        guard case .connected = state, pendingExperimentRequestID == nil else { return }
        do {
            let requestID = allocateRequestID()
            let payload = try DeviceLabPayloadCodec.encode(plan)
            pendingExperimentRequestID = requestID
            try sendSecure(type: .runExperiment, requestID: requestID, payload: payload)
            scheduleExperimentTimeout(
                requestID: requestID,
                duration: TimeInterval(plan.maximumDurationSeconds) + 15
            )
        } catch {
            pendingExperimentRequestID = nil
            fail(error)
        }
    }

    public func close() {
        closeInternal(sendClose: true)
    }

    private func handle(_ frame: DeviceLabFrame) async {
        do {
            switch frame.type {
            case .pairingHello:
                guard frame.requestID == 0,
                      !frame.payload.isEmpty,
                      !localVerificationAccepted,
                      peerName == nil,
                      helloSent else {
                    throw DeviceLabProtocolError.malformedFrame
                }
                let hello = try DeviceLabPayloadCodec.decode(DeviceLabPairingHello.self, from: frame.payload)
                guard hello.role != role else { throw DeviceLabProtocolError.invalidPairingRole }
                peerName = hello.displayName
                peerMosaicVersion = hello.mosaicVersion
                let code = try secureSession.accept(peer: hello)
                state = .verificationRequired(code: code)

            case .secure:
                let envelope = try secureSession.open(frame.payload)
                guard frame.requestID == envelope.requestID else {
                    throw DeviceLabProtocolError.unexpectedResponse
                }
                try await handleSecure(envelope)

            case .close:
                guard frame.requestID == 0, frame.payload.isEmpty else {
                    throw DeviceLabProtocolError.malformedFrame
                }
                closeInternal(sendClose: false)
            }
        } catch {
            fail(error)
        }
    }

    private func handleSecure(_ envelope: DeviceLabSecureEnvelope) async throws {
        switch envelope.type {
        case .verificationDecision:
            guard envelope.requestID == 0 else { throw DeviceLabProtocolError.unexpectedResponse }
            let decision = try DeviceLabPayloadCodec.decode(
                DeviceLabVerificationDecision.self,
                from: envelope.payload
            )
            peerVerificationAccepted = decision.accepted
            if !decision.accepted {
                closeInternal(sendClose: false)
                return
            }
            if localVerificationAccepted {
                becomeConnected()
            }

        case .requestSnapshot:
            try requireVerified()
            guard envelope.requestID != 0, envelope.payload.isEmpty,
                  let snapshotProvider else {
                throw DeviceLabProtocolError.malformedFrame
            }
            let snapshot = try await snapshotProvider()
            let payload = try DeviceLabPayloadCodec.encode(snapshot)
            try sendSecure(type: .snapshot, requestID: envelope.requestID, payload: payload)

        case .snapshot:
            try requireVerified()
            guard envelope.requestID != 0,
                  pendingSnapshotRequestID == envelope.requestID else {
                throw DeviceLabProtocolError.unexpectedResponse
            }
            pendingSnapshotRequestID = nil
            snapshotTimeoutTask?.cancel()
            snapshotTimeoutTask = nil
            snapshot = try DeviceLabPayloadCodec.decode(DeviceLabSnapshot.self, from: envelope.payload)
            lastError = nil

        case .ping:
            try requireVerified()
            guard envelope.payload.isEmpty else { throw DeviceLabProtocolError.malformedFrame }
            try sendSecure(type: .pong, requestID: envelope.requestID)

        case .pong:
            try requireVerified()
            guard envelope.payload.isEmpty else { throw DeviceLabProtocolError.malformedFrame }

        case .runExperiment:
            try requireVerified()
            guard envelope.requestID != 0,
                  let experimentProvider else {
                throw DeviceLabProtocolError.unsupportedMessage
            }
            let plan = try DeviceLabPayloadCodec.decode(DeviceLabExperimentPlan.self, from: envelope.payload)
            let result = try await experimentProvider(plan)
            let payload = try DeviceLabPayloadCodec.encode(result)
            try sendSecure(type: .experimentResult, requestID: envelope.requestID, payload: payload)

        case .experimentResult:
            try requireVerified()
            guard envelope.requestID != 0,
                  pendingExperimentRequestID == envelope.requestID else {
                throw DeviceLabProtocolError.unexpectedResponse
            }
            pendingExperimentRequestID = nil
            experimentTimeoutTask?.cancel()
            experimentTimeoutTask = nil
            lastExperiment = try DeviceLabPayloadCodec.decode(
                DeviceLabExperimentResult.self,
                from: envelope.payload
            )
            lastError = nil

        case .startLogStream,
             .stopLogStream,
             .logChunk,
             .diagnosticsRequest,
             .diagnosticsResult,
             .supportPackOffer,
             .supportPackResult:
            try requireVerified()
            throw DeviceLabProtocolError.unsupportedMessage
        }
    }

    private func becomeConnected() {
        handshakeTimeoutTask?.cancel()
        handshakeTimeoutTask = nil
        state = .connected
        lastError = nil
        if role == .desktop { refreshSnapshot() }
    }

    private func requireVerified() throws {
        guard localVerificationAccepted, peerVerificationAccepted else {
            throw DeviceLabProtocolError.pairingNotEstablished
        }
    }

    private func sendSecure(
        type: DeviceLabSecureMessageType,
        requestID: UInt64 = 0,
        payload: Data = Data()
    ) throws {
        let encrypted = try secureSession.seal(
            type: type,
            requestID: requestID,
            payload: payload
        )
        try transport.send(DeviceLabFrame(type: .secure, requestID: requestID, payload: encrypted))
    }

    private func allocateRequestID() -> UInt64 {
        if nextRequestID == UInt64.max { nextRequestID = 1 }
        let value = nextRequestID
        nextRequestID += 1
        if nextRequestID == 0 { nextRequestID = 1 }
        return value
    }

    private func scheduleHandshakeTimeout() {
        handshakeTimeoutTask?.cancel()
        handshakeTimeoutTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(30))
            guard let self, !Task.isCancelled else { return }
            guard case .connected = self.state else {
                self.fail(DeviceLabProtocolError.handshakeTimedOut)
                return
            }
        }
    }

    private func scheduleSnapshotTimeout(requestID: UInt64) {
        snapshotTimeoutTask?.cancel()
        snapshotTimeoutTask = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(15))
            guard let self, !Task.isCancelled,
                  self.pendingSnapshotRequestID == requestID else { return }
            self.pendingSnapshotRequestID = nil
            self.snapshotTimeoutTask = nil
            self.lastError = DeviceLabProtocolError.requestTimedOut.localizedDescription
        }
    }

    private func scheduleExperimentTimeout(requestID: UInt64, duration: TimeInterval) {
        experimentTimeoutTask?.cancel()
        experimentTimeoutTask = Task { @MainActor [weak self] in
            let bounded = max(1, min(915, duration))
            try? await Task.sleep(for: .seconds(bounded))
            guard let self, !Task.isCancelled,
                  self.pendingExperimentRequestID == requestID else { return }
            self.pendingExperimentRequestID = nil
            self.experimentTimeoutTask = nil
            self.lastError = DeviceLabProtocolError.requestTimedOut.localizedDescription
        }
    }

    private func closeInternal(sendClose: Bool) {
        guard state != .closed else { return }
        handshakeTimeoutTask?.cancel()
        snapshotTimeoutTask?.cancel()
        experimentTimeoutTask?.cancel()
        handshakeTimeoutTask = nil
        snapshotTimeoutTask = nil
        experimentTimeoutTask = nil
        pendingSnapshotRequestID = nil
        pendingExperimentRequestID = nil
        if sendClose { try? transport.send(DeviceLabFrame(type: .close)) }
        transport.close()
        state = .closed
    }

    private func fail(_ error: Error) {
        handshakeTimeoutTask?.cancel()
        snapshotTimeoutTask?.cancel()
        experimentTimeoutTask?.cancel()
        handshakeTimeoutTask = nil
        snapshotTimeoutTask = nil
        experimentTimeoutTask = nil
        pendingSnapshotRequestID = nil
        pendingExperimentRequestID = nil
        lastError = error.localizedDescription
        state = .failed(message: error.localizedDescription)
        transport.close()
    }
}
