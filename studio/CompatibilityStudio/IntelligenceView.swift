import SwiftUI

struct IntelligenceView: View {
    @StateObject private var store = StudioStore()

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            content
        }
        .frame(minWidth: 760, minHeight: 560)
        .navigationTitle("Compatibility Intelligence")
    }

    private var header: some View {
        HStack(alignment: .center, spacing: 16) {
            VStack(alignment: .leading, spacing: 5) {
                Text("Compatibility Intelligence")
                    .font(.title.bold())
                Text("Turn runtime failures into reusable, reviewable compatibility candidates using Mosaic's portable C++ learning engine.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 24)
            Button("Import Runtime Log…", action: store.analyzeRuntimeLog)
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
        }
        .padding(24)
    }

    @ViewBuilder
    private var content: some View {
        if store.compatibilitySuggestions.isEmpty {
            ContentUnavailableView {
                Label("No Runtime Evidence", systemImage: "waveform.path.ecg")
            } description: {
                Text("Import a Mosaic or guest runtime log. Missing selectors, symbols, dependencies, fallback hits and stability signatures are recognized by the same engine used by mosaic-compat.")
            } actions: {
                Button("Choose Log…", action: store.analyzeRuntimeLog)
                    .buttonStyle(.borderedProminent)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 14) {
                    HStack {
                        if let url = store.analyzedLogURL {
                            Label(url.lastPathComponent, systemImage: "doc.text")
                                .font(.callout)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text("\(store.compatibilitySuggestions.count) candidates")
                            .font(.callout.monospacedDigit())
                            .foregroundStyle(.secondary)
                        Button("Clear", action: store.clearCompatibilitySuggestions)
                    }
                    .padding(.bottom, 4)

                    ForEach(store.compatibilitySuggestions) { suggestion in
                        SuggestionCard(suggestion: suggestion)
                    }
                }
                .padding(24)
                .frame(maxWidth: 980, alignment: .leading)
            }
        }
    }
}

private struct SuggestionCard: View {
    let suggestion: CompatibilitySuggestionRecord

    var body: some View {
        MosaicCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Image(systemName: symbol)
                        .font(.title3)
                        .frame(width: 28)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(title)
                            .font(.headline)
                        if !suggestion.subject.isEmpty {
                            Text(suggestion.subject)
                                .font(.system(.caption, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                        }
                    }
                    Spacer()
                    VStack(alignment: .trailing, spacing: 3) {
                        Text("\(suggestion.confidencePercent)%")
                            .font(.title3.bold().monospacedDigit())
                        Text("\(suggestion.evidenceCount) evidence")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                ProgressView(value: suggestion.confidence, total: 1)
                    .progressViewStyle(.linear)

                Text(suggestion.rationale)
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                HStack(spacing: 8) {
                    Text(suggestion.kind)
                        .font(.caption.monospaced())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(.quaternary, in: Capsule())
                    if !suggestion.component.isEmpty {
                        Text(suggestion.component)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    MosaicStatusBadge(
                        suggestion.automatic ? "Automatic" : "Review required",
                        status: suggestion.automatic ? .ready : .inactive
                    )
                }
            }
        }
    }

    private var title: String {
        suggestion.component.isEmpty || suggestion.component == "unknown"
            ? suggestion.kind
            : suggestion.component
    }

    private var symbol: String {
        switch suggestion.kind {
        case "selector-surface": "cursorarrow.rays"
        case "symbol-surface": "function"
        case "dependency-provider": "shippingbox"
        case "fallback-replacement": "arrow.triangle.2.circlepath"
        default: "stethoscope"
        }
    }
}
