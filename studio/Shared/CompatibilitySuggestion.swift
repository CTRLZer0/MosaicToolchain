/*
 * Mosaic — shared compatibility suggestion presentation model.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Shared by Apple frontends; suggestion generation remains owned by the C++
 * compatibility engine.
 */
import Foundation

public struct CompatibilitySuggestionRecord: Codable, Hashable, Identifiable, Sendable {
    public var id: String { "\(kind)|\(component)|\(subject)" }
    public let kind: String
    public let component: String
    public let subject: String
    public let confidence: Double
    public let evidenceCount: UInt64
    public let automatic: Bool
    public let rationale: String

    public var confidencePercent: Int {
        Int((max(0, min(1, confidence)) * 100).rounded())
    }

    public init(
        kind: String,
        component: String,
        subject: String,
        confidence: Double,
        evidenceCount: UInt64,
        automatic: Bool,
        rationale: String
    ) {
        self.kind = kind
        self.component = component
        self.subject = subject
        self.confidence = confidence
        self.evidenceCount = evidenceCount
        self.automatic = automatic
        self.rationale = rationale
    }
}
