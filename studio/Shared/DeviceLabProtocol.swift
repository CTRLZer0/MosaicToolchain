/*
 * Mosaic — shared Device Lab wire protocol.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: bounded framing and authenticated session primitives shared by the
 * desktop laboratory and mobile host. Keep transport/UI out of this file.
 * Changelog:
 * - 2026-08-30: reject unknown v1 frame flags and add explicit timeout/response errors.
 * - 2026-08-30: use explicit mutable byte buffers for CSPRNG output.
 * - 2026-08-30: import Security for platform CSPRNG.
 * - 2026-08-30: initial versioned framing, pairing and secure envelopes.
 */
import CryptoKit
import Foundation
import Security

public enum DeviceLabProtocolError: Error, LocalizedError, Sendable {
    case invalidMagic
    case unsupportedVersion
    case malformedFrame
    case payloadTooLarge
    case bufferLimitExceeded
    case invalidPairingHello
    case invalidPairingRole
    case pairingNotEstablished
    case invalidSecurePayload
    case unexpectedSequence
    case unexpectedResponse
    case handshakeTimedOut
    case requestTimedOut
    case unsupportedMessage

    public var errorDescription: String? {
        switch self {
        case .invalidMagic: "Invalid Device Lab frame magic."
        case .unsupportedVersion: "Unsupported Device Lab protocol version."
        case .malformedFrame: "Malformed Device Lab frame."
        case .payloadTooLarge: "Device Lab payload exceeds the safety limit."
        case .bufferLimitExceeded: "Device Lab receive buffer exceeded the safety limit."
        case .invalidPairingHello: "Device Lab pairing hello is malformed."
        case .invalidPairingRole: "Both peers announced the same Device Lab role."
        case .pairingNotEstablished: "Device Lab secure session is not established."
        case .invalidSecurePayload: "Device Lab secure payload failed authentication."
        case .unexpectedSequence: "Device Lab secure message sequence is discontinuous."
        case .unexpectedResponse: "Device Lab received a response that does not match an outstanding request."
        case .handshakeTimedOut: "Device Lab pairing timed out before both peers verified the session."
        case .requestTimedOut: "Device Lab request timed out."
        case .unsupportedMessage: "The peer sent a Device Lab message that this host does not currently support."
        }
    }
}

public enum DeviceLabPairingRole: UInt8, Codable, Sendable {
    case desktop = 1
    case mobile = 2
}

public enum DeviceLabOuterMessageType: UInt16, Sendable {
    case pairingHello = 1
    case secure = 2
    case close = 3
}

public enum DeviceLabSecureMessageType: UInt16, Codable, Sendable {
    case verificationDecision = 1
    case requestSnapshot = 2
    case snapshot = 3
    case ping = 4
    case pong = 5
    case startLogStream = 6
    case stopLogStream = 7
    case logChunk = 8
    case runExperiment = 9
    case experimentResult = 10
    case diagnosticsRequest = 11
    case diagnosticsResult = 12
    case supportPackOffer = 13
    case supportPackResult = 14
}

public struct DeviceLabPairingHello: Codable, Sendable {
    public var protocolMajor: UInt16
    public var protocolMinor: UInt16
    public var role: DeviceLabPairingRole
    public var instanceID: UUID
    public var publicKey: Data
    public var nonce: Data
    public var displayName: String
    public var mosaicVersion: String

    public init(
        role: DeviceLabPairingRole,
        instanceID: UUID,
        publicKey: Data,
        nonce: Data,
        displayName: String,
        mosaicVersion: String
    ) {
        protocolMajor = DeviceLabWireCodec.protocolMajor
        protocolMinor = DeviceLabWireCodec.protocolMinor
        self.role = role
        self.instanceID = instanceID
        self.publicKey = publicKey
        self.nonce = nonce
        self.displayName = displayName
        self.mosaicVersion = mosaicVersion
    }
}

public struct DeviceLabFrame: Sendable {
    public var type: DeviceLabOuterMessageType
    public var flags: UInt16
    public var requestID: UInt64
    public var payload: Data

    public init(type: DeviceLabOuterMessageType, flags: UInt16 = 0,
                requestID: UInt64 = 0, payload: Data = Data()) {
        self.type = type
        self.flags = flags
        self.requestID = requestID
        self.payload = payload
    }
}

public struct DeviceLabSecureEnvelope: Codable, Sendable {
    public var sequence: UInt64
    public var type: DeviceLabSecureMessageType
    public var requestID: UInt64
    public var payload: Data
}

public struct DeviceLabVerificationDecision: Codable, Sendable {
    public var accepted: Bool
    public init(accepted: Bool) { self.accepted = accepted }
}

public struct DeviceLabExperimentPlan: Codable, Hashable, Sendable {
    public var applicationIdentifier: String
    public var arguments: [String]
    public var environment: [String: String]
    public var collectLiveLogs: Bool
    public var collectHealthBeforeAndAfter: Bool
    public var maximumDurationSeconds: UInt32

    public init(
        applicationIdentifier: String,
        arguments: [String] = [],
        environment: [String: String] = [:],
        collectLiveLogs: Bool = true,
        collectHealthBeforeAndAfter: Bool = true,
        maximumDurationSeconds: UInt32 = 60
    ) {
        self.applicationIdentifier = applicationIdentifier
        self.arguments = arguments
        self.environment = environment
        self.collectLiveLogs = collectLiveLogs
        self.collectHealthBeforeAndAfter = collectHealthBeforeAndAfter
        self.maximumDurationSeconds = max(1, min(900, maximumDurationSeconds))
    }
}

public struct DeviceLabExperimentResult: Codable, Sendable {
    public var succeeded: Bool
    public var exitDescription: String
    public var runtimeLog: String
    public var before: DeviceLabSnapshot?
    public var after: DeviceLabSnapshot?
}

public enum DeviceLabPayloadCodec {
    public static func encode<T: Encodable>(_ value: T) throws -> Data {
        let encoder = PropertyListEncoder()
        encoder.outputFormat = .binary
        let data = try encoder.encode(value)
        guard data.count <= DeviceLabWireCodec.maximumPayloadBytes else {
            throw DeviceLabProtocolError.payloadTooLarge
        }
        return data
    }

    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        guard data.count <= DeviceLabWireCodec.maximumPayloadBytes else {
            throw DeviceLabProtocolError.payloadTooLarge
        }
        return try PropertyListDecoder().decode(type, from: data)
    }
}

public enum DeviceLabWireCodec {
    public static let protocolMajor: UInt16 = 1
    public static let protocolMinor: UInt16 = 0
    public static let headerBytes = 32
    public static let maximumPayloadBytes = 4 * 1024 * 1024
    public static let maximumBufferedBytes = maximumPayloadBytes + headerBytes * 4
    private static let magic: [UInt8] = [0x4d, 0x4f, 0x53, 0x44, 0x4c, 0x41, 0x42, 0x00]

    public static func encode(_ frame: DeviceLabFrame) throws -> Data {
        guard frame.flags == 0 else { throw DeviceLabProtocolError.malformedFrame }
        guard frame.payload.count <= maximumPayloadBytes else {
            throw DeviceLabProtocolError.payloadTooLarge
        }
        var data = Data(capacity: headerBytes + frame.payload.count)
        data.append(contentsOf: magic)
        append(protocolMajor, to: &data)
        append(protocolMinor, to: &data)
        append(frame.type.rawValue, to: &data)
        append(frame.flags, to: &data)
        append(UInt32(frame.payload.count), to: &data)
        append(frame.requestID, to: &data)
        append(UInt32(0), to: &data)
        data.append(frame.payload)
        return data
    }

    public static func decodeAvailable(from buffer: inout Data) throws -> [DeviceLabFrame] {
        guard buffer.count <= maximumBufferedBytes else {
            throw DeviceLabProtocolError.bufferLimitExceeded
        }
        var frames: [DeviceLabFrame] = []
        while buffer.count >= headerBytes {
            guard Array(buffer.prefix(8)) == magic else { throw DeviceLabProtocolError.invalidMagic }
            let major: UInt16 = read(buffer, 8)
            let minor: UInt16 = read(buffer, 10)
            guard major == protocolMajor, minor <= protocolMinor else {
                throw DeviceLabProtocolError.unsupportedVersion
            }
            let rawType: UInt16 = read(buffer, 12)
            guard let type = DeviceLabOuterMessageType(rawValue: rawType) else {
                throw DeviceLabProtocolError.malformedFrame
            }
            let flags: UInt16 = read(buffer, 14)
            let payloadLength: UInt32 = read(buffer, 16)
            let requestID: UInt64 = read(buffer, 20)
            let reserved: UInt32 = read(buffer, 28)
            guard flags == 0, reserved == 0,
                  Int(payloadLength) <= maximumPayloadBytes else {
                throw Int(payloadLength) > maximumPayloadBytes
                    ? DeviceLabProtocolError.payloadTooLarge
                    : .malformedFrame
            }
            let frameLength = headerBytes + Int(payloadLength)
            guard buffer.count >= frameLength else { break }
            // Data can retain a non-zero startIndex after removeFirst(). Use
            // indices relative to the current buffer instead of assuming that
            // its first byte is always addressed by zero.
            let payloadStart = buffer.index(buffer.startIndex, offsetBy: headerBytes)
            let payloadEnd = buffer.index(payloadStart, offsetBy: Int(payloadLength))
            let payload = Data(buffer[payloadStart..<payloadEnd])
            frames.append(DeviceLabFrame(type: type, flags: flags,
                                         requestID: requestID, payload: payload))
            buffer.removeFirst(frameLength)
        }
        return frames
    }

    private static func append<T: FixedWidthInteger>(_ value: T, to data: inout Data) {
        var little = value.littleEndian
        withUnsafeBytes(of: &little) { data.append(contentsOf: $0) }
    }

    private static func read<T: FixedWidthInteger>(_ data: Data, _ offset: Int) -> T {
        let width = MemoryLayout<T>.size
        return data.withUnsafeBytes { raw in
            var value: T = 0
            withUnsafeMutableBytes(of: &value) { destination in
                destination.copyBytes(from: raw[offset..<(offset + width)])
            }
            return T(littleEndian: value)
        }
    }
}

public final class DeviceLabSecureSession: @unchecked Sendable {
    public let role: DeviceLabPairingRole
    public let instanceID: UUID

    private let privateKey = Curve25519.KeyAgreement.PrivateKey()
    private let nonce: Data
    private var sendKey: SymmetricKey?
    private var receiveKey: SymmetricKey?
    private var sendSequence: UInt64 = 0
    private var receiveSequence: UInt64 = 0
    private(set) public var verificationCode: String?

    public init(role: DeviceLabPairingRole, instanceID: UUID = UUID()) {
        self.role = role
        self.instanceID = instanceID
        var bytes = [UInt8](repeating: 0, count: 32)
        let status = bytes.withUnsafeMutableBytes { raw in
            SecRandomCopyBytes(kSecRandomDefault, raw.count, raw.baseAddress!)
        }
        precondition(status == errSecSuccess)
        nonce = Data(bytes)
    }

    public func makeHello(displayName: String, mosaicVersion: String) -> DeviceLabPairingHello {
        DeviceLabPairingHello(
            role: role,
            instanceID: instanceID,
            publicKey: privateKey.publicKey.rawRepresentation,
            nonce: nonce,
            displayName: String(displayName.prefix(256)),
            mosaicVersion: String(mosaicVersion.prefix(128))
        )
    }

    public func accept(peer hello: DeviceLabPairingHello) throws -> String {
        guard hello.protocolMajor == DeviceLabWireCodec.protocolMajor,
              hello.protocolMinor <= DeviceLabWireCodec.protocolMinor,
              hello.role != role,
              hello.publicKey.count == 32,
              hello.nonce.count == 32,
              hello.displayName.utf8.count <= 1024,
              hello.mosaicVersion.utf8.count <= 512 else {
            throw DeviceLabProtocolError.invalidPairingHello
        }
        let peerKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: hello.publicKey)
        let shared = try privateKey.sharedSecretFromKeyAgreement(with: peerKey)

        let localFirst = role == .desktop
        let firstNonce = localFirst ? nonce : hello.nonce
        let secondNonce = localFirst ? hello.nonce : nonce
        let salt = SHA256.hash(data: firstNonce + secondNonce)
        let root = shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: Data(salt),
            sharedInfo: Data("Mosaic Device Lab v1".utf8),
            outputByteCount: 64
        )
        let rootBytes = root.withUnsafeBytes { Data($0) }
        let desktopKey = SymmetricKey(data: rootBytes.prefix(32))
        let mobileKey = SymmetricKey(data: rootBytes.suffix(32))
        sendKey = role == .desktop ? desktopKey : mobileKey
        receiveKey = role == .desktop ? mobileKey : desktopKey
        sendSequence = 0
        receiveSequence = 0

        let transcript = transcriptData(peer: hello)
        let digest = SHA256.hash(data: transcript)
        let value = digest.withUnsafeBytes { raw -> UInt32 in
            var number: UInt32 = 0
            withUnsafeMutableBytes(of: &number) { destination in
                destination.copyBytes(from: raw.prefix(4))
            }
            return UInt32(bigEndian: number) % 1_000_000
        }
        let code = String(format: "%06u", value)
        verificationCode = code
        return code
    }

    public func seal(type: DeviceLabSecureMessageType,
                     requestID: UInt64 = 0,
                     payload: Data = Data()) throws -> Data {
        guard let key = sendKey else { throw DeviceLabProtocolError.pairingNotEstablished }
        guard sendSequence != UInt64.max else { throw DeviceLabProtocolError.unexpectedSequence }
        let envelope = DeviceLabSecureEnvelope(sequence: sendSequence, type: type,
                                                requestID: requestID, payload: payload)
        let clear = try DeviceLabPayloadCodec.encode(envelope)
        let nonce = try ChaChaPoly.Nonce(data: nonceData(sequence: sendSequence, outbound: true))
        let sealed = try ChaChaPoly.seal(clear, using: key, nonce: nonce,
                                         authenticating: aad(sequence: sendSequence, outbound: true))
        sendSequence += 1
        return sealed.combined
    }

    public func open(_ data: Data) throws -> DeviceLabSecureEnvelope {
        guard let key = receiveKey else { throw DeviceLabProtocolError.pairingNotEstablished }
        let expected = receiveSequence
        let nonce = try ChaChaPoly.Nonce(data: nonceData(sequence: expected, outbound: false))
        let box = try ChaChaPoly.SealedBox(combined: data)
        let clear: Data
        do {
            clear = try ChaChaPoly.open(box, using: key,
                                        authenticating: aad(sequence: expected, outbound: false))
        } catch {
            throw DeviceLabProtocolError.invalidSecurePayload
        }
        let envelope = try DeviceLabPayloadCodec.decode(DeviceLabSecureEnvelope.self, from: clear)
        guard envelope.sequence == expected, receiveSequence != UInt64.max else {
            throw DeviceLabProtocolError.unexpectedSequence
        }
        receiveSequence += 1
        return envelope
    }

    private func transcriptData(peer: DeviceLabPairingHello) -> Data {
        let localHello = makeHello(displayName: "", mosaicVersion: "")
        let desktop = role == .desktop ? localHello : peer
        let mobile = role == .mobile ? localHello : peer
        var data = Data("Mosaic Device Lab pairing v1".utf8)
        data.append(desktop.publicKey)
        data.append(desktop.nonce)
        data.append(mobile.publicKey)
        data.append(mobile.nonce)
        return data
    }

    private func nonceData(sequence: UInt64, outbound: Bool) -> Data {
        let direction: UInt32
        if role == .desktop {
            direction = outbound ? 0x4445534b : 0x4d4f424c
        } else {
            direction = outbound ? 0x4d4f424c : 0x4445534b
        }
        var directionBE = direction.bigEndian
        var sequenceBE = sequence.bigEndian
        var data = Data()
        withUnsafeBytes(of: &directionBE) { data.append(contentsOf: $0) }
        withUnsafeBytes(of: &sequenceBE) { data.append(contentsOf: $0) }
        return data
    }

    private func aad(sequence: UInt64, outbound: Bool) -> Data {
        var data = Data("MOSDLAB-AAD-v1".utf8)
        data.append(nonceData(sequence: sequence, outbound: outbound))
        return data
    }
}
