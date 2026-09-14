/*
 * Mosaic — shared Apple visual primitives.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Small semantic components shared by mobile and desktop surfaces. Platform
 * navigation stays local; visual language and status presentation do not.
 */
import SwiftUI

public struct MosaicStatusBadge: View {
    public enum Status: Sendable {
        case ready
        case warning
        case inactive
    }

    private let title: String
    private let status: Status

    public init(_ title: String, status: Status) {
        self.title = title
        self.status = status
    }

    public var body: some View {
        Label(title, systemImage: symbol)
            .font(.caption.weight(.semibold))
            .foregroundStyle(tint)
            .padding(.horizontal, 9)
            .padding(.vertical, 5)
            .background(tint.opacity(0.1), in: Capsule())
            .accessibilityLabel(title)
    }

    private var symbol: String {
        switch status {
        case .ready: "checkmark.circle.fill"
        case .warning: "exclamationmark.triangle.fill"
        case .inactive: "circle.dashed"
        }
    }

    private var tint: Color {
        switch status {
        case .ready: .green
        case .warning: .orange
        case .inactive: .secondary
        }
    }
}

public struct MosaicCard<Content: View>: View {
    private let content: Content

    public init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    public var body: some View {
        content
            .padding(16)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .strokeBorder(.quaternary, lineWidth: 1)
            }
    }
}
