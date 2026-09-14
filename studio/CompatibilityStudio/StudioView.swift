import SwiftUI

enum StudioSection: String, Identifiable {
    case overview = "Overview"
    case baseline = "Mosaic Baseline"
    case project = "Project"
    case shims = "Shim Overrides"
    case build = "Build & Export"
    case laboratory = "Mosaic Laboratory"

    var id: Self { self }

    var symbol: String {
        switch self {
        case .overview: "square.grid.2x2"
        case .baseline: "square.stack.3d.up"
        case .project: "doc.badge.gearshape"
        case .shims: "shippingbox.and.arrow.backward"
        case .build: "hammer"
        case .laboratory: "testtube.2"
        }
    }
}

struct StudioView: View {
    @StateObject private var store = StudioStore()
    @StateObject private var laboratory = LaboratoryStore()
    @State private var section: StudioSection? = .overview

    var body: some View {
        NavigationSplitView {
            List(selection: $section) {
                Section("Studio") {
                    sidebarRow(.overview)
                }
                Section("Compatibility") {
                    sidebarRow(.baseline)
                    sidebarRow(.project)
                    sidebarRow(.shims)
                    sidebarRow(.build)
                }
                Section("Laboratory") {
                    sidebarRow(.laboratory)
                }
            }
            .navigationTitle("Mosaic")
            .navigationSplitViewColumnWidth(min: 190, ideal: 220, max: 260)
            .safeAreaInset(edge: .bottom) {
                sidebarStatus
            }
        } detail: {
            Group {
                switch section ?? .overview {
                case .overview:
                    OverviewView(store: store)
                case .baseline:
                    BaselineShimView(store: store)
                case .project:
                    ProjectSettingsView(store: store)
                case .shims:
                    ShimEditorView(store: store)
                case .build:
                    BuildView(store: store)
                case .laboratory:
                    LaboratoryView(store: laboratory)
                }
            }
            .background(.background)
        }
        .toolbar {
            if section != .laboratory {
                ToolbarItemGroup(placement: .primaryAction) {
                    Button(action: store.openProject) {
                        Label("Open", systemImage: "folder")
                    }
                    Button(action: { store.saveProject() }) {
                        Label("Save", systemImage: "square.and.arrow.down")
                    }
                    Button(action: store.buildPack) {
                        Label("Build Pack", systemImage: "hammer.fill")
                    }
                    .keyboardShortcut("b", modifiers: [.command])
                }
            }
        }
    }

    @ViewBuilder
    private func sidebarRow(_ item: StudioSection) -> some View {
        Label(item.rawValue, systemImage: item.symbol)
            .tag(item)
    }

    private var sidebarStatus: some View {
        VStack(alignment: .leading, spacing: 7) {
            Divider()
            if section == .laboratory {
                MosaicStatusBadge(
                    laboratory.activeSession == nil ? "Laboratory ready" : "Device session active",
                    status: laboratory.activeSession == nil ? .inactive : .ready
                )
                Text(laboratory.statusMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(3)
            } else {
                MosaicStatusBadge(
                    store.lastOperationSucceeded ? "Project ready" : "Needs attention",
                    status: store.lastOperationSucceeded ? .ready : .warning
                )
                Text(store.statusMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(3)
            }
        }
        .padding(12)
    }
}

private struct PageHeader: View {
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

private struct OverviewView: View {
    @ObservedObject var store: StudioStore

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                PageHeader(
                    title: "Compatibility Studio",
                    subtitle: "Author and ship runtime support without rebuilding the Mosaic mobile application."
                )

                LazyVGrid(
                    columns: [GridItem(.adaptive(minimum: 170, maximum: 250), spacing: 14)],
                    alignment: .leading,
                    spacing: 14
                ) {
                    MetricCard(title: "Baseline shims", value: "\(store.builtInShims.count)", symbol: "square.stack.3d.up")
                    MetricCard(title: "Overrides", value: "\(store.project.shims.count)", symbol: "shippingbox")
                    MetricCard(title: "Project format", value: "v\(store.project.formatVersion)", symbol: "doc")
                    MetricCard(title: "Runtime pack", value: "v1", symbol: "bolt.horizontal.circle")
                }

                MosaicCard {
                    VStack(alignment: .leading, spacing: 12) {
                        ViewThatFits(in: .horizontal) {
                            HStack(spacing: 12) {
                                Label("Hot-loadable compatibility", systemImage: "arrow.triangle.2.circlepath")
                                    .font(.headline)
                                Spacer(minLength: 16)
                                MosaicStatusBadge("Binary codec connected", status: .ready)
                            }
                            VStack(alignment: .leading, spacing: 8) {
                                Label("Hot-loadable compatibility", systemImage: "arrow.triangle.2.circlepath")
                                    .font(.headline)
                                MosaicStatusBadge("Binary codec connected", status: .ready)
                            }
                        }
                        Text(".mosaicproj remains readable and contributor-friendly. Build & Export compiles it through the same C++ codec consumed by the runtime into a compact .mosaicpack file.")
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        Text("The Mosaic Baseline page is populated directly from the compiled ShimRegistry, so contributors can extend an existing framework without maintaining a second framework database in the desktop application.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }

                MosaicCard {
                    VStack(alignment: .leading, spacing: 10) {
                        Text(store.project.name)
                            .font(.title3.weight(.semibold))
                        Text(store.project.identifier)
                            .font(.system(.callout, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                        Divider()
                        LabeledContent("Support release", value: store.project.version)
                        LabeledContent("Minimum Mosaic", value: store.project.minimumMosaicVersion)
                        if let lastBuildURL = store.lastBuildURL {
                            LabeledContent("Last build", value: lastBuildURL.lastPathComponent)
                        }
                    }
                }
            }
            .padding(28)
            .frame(maxWidth: 1100, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
    }
}

private struct MetricCard: View {
    let title: String
    let value: String
    let symbol: String

    var body: some View {
        MosaicCard {
            VStack(alignment: .leading, spacing: 8) {
                Label(title, systemImage: symbol)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Text(value)
                    .font(.title2.bold())
                    .monospacedDigit()
                    .lineLimit(1)
                    .minimumScaleFactor(0.75)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct BaselineShimView: View {
    @ObservedObject var store: StudioStore
    @State private var searchText = ""

    private var filteredShims: [SupportShim] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !query.isEmpty else { return store.builtInShims }
        return store.builtInShims.filter { shim in
            shim.component.lowercased().contains(query) ||
                shim.category.lowercased().contains(query) ||
                shim.runtimeInstallName.lowercased().contains(query) ||
                shim.notes.lowercased().contains(query)
        }
    }

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 14) {
                PageHeader(
                    title: "Mosaic Baseline",
                    subtitle: "Browse the exact compatibility registry compiled into this Mosaic engine and promote any existing component into an editable project override."
                )

                HStack(spacing: 10) {
                    MosaicStatusBadge("Live core registry", status: .ready)
                    Text("\(store.builtInShims.count) compiled descriptors")
                        .font(.callout.monospacedDigit())
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(.bottom, 4)

                ForEach(filteredShims) { shim in
                    BaselineShimCard(
                        shim: shim,
                        isOverridden: store.project.shims.contains(where: { $0.component == shim.component }),
                        onImport: { store.importBuiltInShim(shim) }
                    )
                }

                if filteredShims.isEmpty {
                    ContentUnavailableView.search(text: searchText)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 44)
                }
            }
            .padding(28)
            .frame(maxWidth: 1040, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
        .searchable(text: $searchText, placement: .toolbar, prompt: "Framework, component, category…")
        .navigationTitle("Mosaic Baseline")
    }
}

private struct BaselineShimCard: View {
    let shim: SupportShim
    let isOverridden: Bool
    let onImport: () -> Void

    var body: some View {
        MosaicCard {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: 18) {
                    identity
                    Spacer(minLength: 20)
                    action
                }
                VStack(alignment: .leading, spacing: 12) {
                    identity
                    action
                }
            }
        }
    }

    private var identity: some View {
        HStack(alignment: .top, spacing: 18) {
            Image(systemName: symbol)
                .font(.title2)
                .frame(width: 34, height: 34)
                .background(.quaternary, in: RoundedRectangle(cornerRadius: 9, style: .continuous))

            VStack(alignment: .leading, spacing: 8) {
                Text(shim.component)
                    .font(.headline)
                Text(shim.category.uppercased())
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                Text(shim.runtimeInstallName)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .lineLimit(2)
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) {
                        MosaicStatusBadge(shim.maturity.displayName, status: maturityStatus)
                        Text(shim.implementation.displayName)
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                    }
                    VStack(alignment: .leading, spacing: 6) {
                        MosaicStatusBadge(shim.maturity.displayName, status: maturityStatus)
                        Text(shim.implementation.displayName)
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.secondary)
                    }
                }
                if !shim.notes.isEmpty {
                    Text(shim.notes)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .lineLimit(3)
                }
            }
        }
    }

    @ViewBuilder
    private var action: some View {
        if isOverridden {
            MosaicStatusBadge("In project", status: .ready)
        } else {
            Button("Add Override", action: onImport)
                .buttonStyle(.bordered)
        }
    }

    private var maturityStatus: MosaicStatusBadge.Status {
        switch shim.maturity {
        case .implemented:
            .ready
        case .functionalSubset:
            .inactive
        case .fallback, .stubOnly:
            .warning
        }
    }

    private var symbol: String {
        switch shim.implementation {
        case .nativeForwarded:
            "arrow.forward.circle"
        case .nativeAugmented:
            "puzzlepiece.extension"
        case .mosaicReimplementation:
            "square.3.layers.3d"
        case .compatibilityFallback:
            "lifepreserver"
        }
    }
}

private struct ProjectSettingsView: View {
    @ObservedObject var store: StudioStore

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                PageHeader(
                    title: "Project",
                    subtitle: "Metadata stored in the editable .mosaicproj authoring document."
                )
                MosaicCard {
                    Grid(alignment: .leading, horizontalSpacing: 18, verticalSpacing: 14) {
                        field("Name", text: $store.project.name)
                        field("Identifier", text: $store.project.identifier, monospaced: true)
                        field("Support version", text: $store.project.version)
                        field("Minimum Mosaic", text: $store.project.minimumMosaicVersion)
                    }
                }
                HStack {
                    Button("New Project", action: store.newProject)
                    Button("Open…", action: store.openProject)
                    Spacer()
                    Button("Save As…", action: { store.saveProject(saveAs: true) })
                    Button("Save", action: { store.saveProject() })
                        .buttonStyle(.borderedProminent)
                }
            }
            .padding(28)
            .frame(maxWidth: 900, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
    }

    @ViewBuilder
    private func field(_ title: String, text: Binding<String>, monospaced: Bool = false) -> some View {
        GridRow {
            Text(title)
                .foregroundStyle(.secondary)
                .frame(width: 130, alignment: .trailing)
            TextField(title, text: text)
                .textFieldStyle(.roundedBorder)
                .font(monospaced ? .system(.body, design: .monospaced) : .body)
                .frame(minWidth: 320)
        }
    }
}

private struct ShimEditorView: View {
    @ObservedObject var store: StudioStore

    var body: some View {
        HSplitView {
            VStack(spacing: 0) {
                List(store.project.shims, selection: $store.selectedShimID) { shim in
                    VStack(alignment: .leading, spacing: 3) {
                        Text(shim.component)
                            .font(.headline)
                        Text(shim.category)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .tag(shim.id)
                }
                HStack {
                    Button(action: store.addShim) { Image(systemName: "plus") }
                    Button(action: store.removeSelectedShim) { Image(systemName: "minus") }
                        .disabled(store.selectedShimID == nil)
                    Spacer()
                    Text("\(store.project.shims.count)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                .padding(8)
                .background(.bar)
            }
            // Keep the collection column compact so the inspector remains the
            // primary surface when the window is resized.
            .frame(minWidth: 220, idealWidth: 280, maxWidth: 340)

            Group {
                if let shim = store.selectedShimBinding {
                    ShimInspector(shim: shim)
                } else {
                    ContentUnavailableView(
                        "No Shim Selected",
                        systemImage: "shippingbox",
                        description: Text("Add or select a shim override to edit its runtime mapping.")
                    )
                }
            }
            .frame(minWidth: 520, idealWidth: 680, maxWidth: .infinity)
        }
        .frame(minWidth: 760)
        .navigationTitle("Shim Overrides")
    }
}

private struct ShimInspector: View {
    @Binding var shim: SupportShim

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                PageHeader(
                    title: shim.component,
                    subtitle: "Runtime mapping applied on top of Mosaic's built-in legacy shim registry."
                )
                MosaicCard {
                    VStack(alignment: .leading, spacing: 13) {
                        row("SDK") { TextField("SDK", text: $shim.sdk) }
                        row("Category") { TextField("Category", text: $shim.category) }
                        row("Component") { TextField("Component", text: $shim.component) }
                        row("Install name") {
                            TextField("@rpath/…", text: $shim.runtimeInstallName)
                                .font(.system(.body, design: .monospaced))
                        }
                        row("Implementation") {
                            Picker("", selection: $shim.implementation) {
                                ForEach(SupportShimImplementation.allCases, id: \.self) { value in
                                    Text(value.displayName).tag(value)
                                }
                            }
                            .labelsHidden()
                        }
                        row("Maturity") {
                            Picker("", selection: $shim.maturity) {
                                ForEach(SupportShimMaturity.allCases, id: \.self) { value in
                                    Text(value.displayName).tag(value)
                                }
                            }
                            .labelsHidden()
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                MosaicCard {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Notes").font(.headline)
                        TextEditor(text: $shim.notes)
                            .font(.body)
                            .frame(minHeight: 100)
                            .scrollContentBackground(.hidden)
                    }
                }
            }
            .padding(28)
            .frame(maxWidth: 760, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
    }

    @ViewBuilder
    private func row<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        HStack(alignment: .center, spacing: 16) {
            Text(title)
                .foregroundStyle(.secondary)
                .frame(width: 120, alignment: .trailing)
            content()
                .textFieldStyle(.roundedBorder)
                .frame(minWidth: 0, idealWidth: 320, maxWidth: .infinity, alignment: .leading)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct BuildView: View {
    @ObservedObject var store: StudioStore

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                PageHeader(
                    title: "Build & Export",
                    subtitle: "Compile authoring data into the runtime-optimized Mosaic support-pack format."
                )
                MosaicCard {
                    VStack(alignment: .leading, spacing: 14) {
                        ViewThatFits(in: .horizontal) {
                            HStack(spacing: 12) {
                                Label(".mosaicpack v1", systemImage: "bolt.horizontal.circle.fill")
                                    .font(.title3.weight(.semibold))
                                Spacer(minLength: 16)
                                MosaicStatusBadge("Runtime codec", status: .ready)
                            }
                            VStack(alignment: .leading, spacing: 8) {
                                Label(".mosaicpack v1", systemImage: "bolt.horizontal.circle.fill")
                                    .font(.title3.weight(.semibold))
                                MosaicStatusBadge("Runtime codec", status: .ready)
                            }
                        }
                        Text("The generated file uses a fixed 64-byte header, section directory, aligned descriptor table, deduplicated string pool and integrity hash. Runtime loading feeds the existing ShimRegistry instead of introducing a second routing system.")
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        Divider()
                        LabeledContent("Shim overrides", value: "\(store.project.shims.count)")
                        LabeledContent("Project", value: store.project.identifier)
                        LabeledContent("Version", value: store.project.version)
                    }
                }
                ViewThatFits(in: .horizontal) {
                    HStack {
                        lastBuildPath
                        Spacer(minLength: 16)
                        buildButton
                    }
                    VStack(alignment: .leading, spacing: 10) {
                        lastBuildPath
                        buildButton
                    }
                }
            }
            .padding(28)
            .frame(maxWidth: 900, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
    }

    @ViewBuilder
    private var lastBuildPath: some View {
        if let lastBuildURL = store.lastBuildURL {
            Text(lastBuildURL.path)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(2)
                .truncationMode(.middle)
                .textSelection(.enabled)
        } else {
            Text("No support pack built in this session.")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private var buildButton: some View {
        Button("Build Support Pack…", action: store.buildPack)
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
    }
}
