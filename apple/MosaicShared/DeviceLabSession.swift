/*
 * Mosaic — shared Device Lab secure session coordinator.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: converts framed transport events into semantic pairing, snapshot and
 * experiment operations. UI never handles cryptographic/session details.
 * Changelog:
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

    public func start(displayName: String, mosaicVersion: String) {
        guard !started else { return }
        started = true
        state = .connecting
        transport.frameHandler = { [weak self] frame in
            await self?.handle(frame)
        }
        transport.start()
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
        guard case .verificationRequired(let code) = state
                ?? verificationStateFallback() else { return }
        do {
            localVerificationAccepted = accepted
            let decision = DeviceLabVerificationDecision(accepted: accepted)
            let payload = try DeviceLabPayloadCodec.encode(decision)
            try sendSecure(type: .verificationDecision, payload: payload)
            if !accepted {
                state = .closed
                transport.close()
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
        guard case .connected = state else { return }
        do {
            let requestID = allocateRequestID()
            try sendSecure(type: .requestSnapshot, requestID: requestID)
        } catch {
            fail(error)
        }
    }

    public func runExperiment(_ plan: DeviceLabExperimentPlan) {
        guard case .connected = state else { return }
        do {
            let payload = try DeviceLabPayloadCodec.encode(plan)
            try sendSecure(type: .runExperiment, requestID: allocateRequestID(), payload: payload)
        } catch {
            fail(error)
        }
    }

    public func close() {
        guard state != .closed else { return }
        try? transport.send(DeviceLabFrame(type: .close))
        transport.close()
        state = .closed
    }

    private func verificationStateFallback() -> DeviceLabConnectionState? {
        if case .waitingForPeerVerification(let code) = state {
            return .verificationRequired(code: code)
        }
        return nil
    }

    private func handle(_ frame: DeviceLabFrame) async {
        do {
            switch frame.type {
            case .pairingHello:
                guard !localVerificationAccepted,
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
                try await handleSecure(envelope)

            case .close:
                transport.close()
                state = .closed
            }
        } catch {
            fail(error)
        }
    }

    private func handleSecure(_ envelope: DeviceLabSecureEnvelope) async throws {
        switch envelope.type {
        case .verificationDecision:
            let decision = try DeviceLabPayloadCodec.decode(
                DeviceLabVerificationDecision.self,
                from: envelope.payload
            )
            peerVerificationAccepted = decision.accepted
            if !decision.accepted {
                transport.close()
                state = .closed
                return
            }
            if localVerificationAccepted {
                becomeConnected()
            }

        case .requestSnapshot:
            try requireVerified()
            guard let snapshotProvider else {
                throw DeviceLabProtocolError.malformedFrame
            }
            let snapshot = try await snapshotProvider()
            let payload = try DeviceLabPayloadCodec.encode(snapshot)
            try sendSecure(type: .snapshot, requestID: envelope.requestID, payload: payload)

        case .snapshot:
            try requireVerified()
            snapshot = try DeviceLabPayloadCodec.decode(DeviceLabSnapshot.self, from: envelope.payload)

        case .ping:
            try requireVerified()
            try sendSecure(type: .pong, requestID: envelope.requestID)

        case .pong:
            try requireVerified()

        case .runExperiment:
            try requireVerified()
            guard let experimentProvider else {
                throw DeviceLabProtocolError.malformedFrame
            }
            let plan = try DeviceLabPayloadCodec.decode(DeviceLabExperimentPlan.self, from: envelope.payload)
            let result = try await experimentProvider(plan)
            let payload = try DeviceLabPayloadCodec.encode(result)
            try sendSecure(type: .experimentResult, requestID: envelope.requestID, payload: payload)

        case .experimentResult:
            try requireVerified()
            lastExperiment = try DeviceLabPayloadCodec.decode(
                DeviceLabExperimentResult.self,
                from: envelope.payload
            )

        case .startLogStream,
             .stopLogStream,
             .logChunk,
             .diagnosticsRequest,
             .diagnosticsResult,
             .supportPackOffer,
             .supportPackResult:
            try requireVerified()
            // These message types are reserved in v1. Their semantics are kept
            // out of this coordinator and will be handled by dedicated services.
        }
    }

    private func becomeConnected() {
        state = .connected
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
        defer { nextRequestID += 1 }
        return nextRequestID
    }

    private func fail(_ error: Error) {
        lastError = error.localizedDescription
        state = .failed(message: error.localizedDescription)
        transport.close()
    }
}
