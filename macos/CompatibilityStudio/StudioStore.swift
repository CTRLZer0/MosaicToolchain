import AppKit
import Foundation
import SwiftUI
import UniformTypeIdentifiers

extension UTType {
    static let mosaicSupportProject = UTType(exportedAs: "dev.mosaic.support-project", conformingTo: .json)
    static let mosaicSupportPack = UTType(exportedAs: "dev.mosaic.support-pack", conformingTo: .data)
}

@MainActor
final class StudioStore: ObservableObject {
    @Published var project: SupportProject = .starter
    @Published var selectedShimID: String? = SupportProject.starter.shims.first?.id
    @Published var builtInShims: [SupportShim] = []
    @Published var compatibilitySuggestions: [CompatibilitySuggestionRecord] = []
    @Published var projectURL: URL?
    @Published var lastBuildURL: URL?
    @Published var analyzedLogURL: URL?
    @Published var statusMessage = "Ready to author a hot-loadable compatibility update."
    @Published var lastOperationSucceeded = true

    init() {
        loadBuiltInShims()
    }

    func newProject() {
        project = .starter
        selectedShimID = project.shims.first?.id
        projectURL = nil
        lastBuildURL = nil
        statusMessage = "Created a new compatibility project."
        lastOperationSucceeded = true
    }

    func openProject() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.mosaicSupportProject]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            let rawData = try Data(contentsOf: url)
            let canonicalData = try canonicalProjectData(rawData)
            project = try SupportProjectCodec.decode(canonicalData)
            projectURL = url
            selectedShimID = project.shims.first?.id
            statusMessage = "Opened and engine-validated \(url.lastPathComponent)."
            lastOperationSucceeded = true
        } catch {
            statusMessage = "Could not open project: \(error.localizedDescription)"
            lastOperationSucceeded = false
        }
    }

    func saveProject(saveAs: Bool = false) {
        var destination = projectURL
        if destination == nil || saveAs {
            let panel = NSSavePanel()
            panel.allowedContentTypes = [.mosaicSupportProject]
            panel.nameFieldStringValue = sanitizedFilename(project.name) + ".mosaicproj"
            guard panel.runModal() == .OK else { return }
            destination = panel.url
        }
        guard let destination else { return }

        do {
            let draftData = try SupportProjectCodec.encode(project)
            let canonicalData = try canonicalProjectData(draftData)
            try canonicalData.write(to: destination, options: .atomic)
            projectURL = destination
            statusMessage = "Saved \(destination.lastPathComponent) using the shared engine schema."
            lastOperationSucceeded = true
        } catch {
            statusMessage = "Could not save project: \(error.localizedDescription)"
            lastOperationSucceeded = false
        }
    }

    func buildPack() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.mosaicSupportPack]
        panel.nameFieldStringValue = sanitizedFilename(project.name) + ".mosaicpack"
        guard panel.runModal() == .OK, let destination = panel.url else { return }

        do {
            let projectData = try SupportProjectCodec.encode(project)
            var bridgeError: NSError?
            guard MosaicCompileSupportProjectData(projectData as NSData, destination as NSURL, &bridgeError) else {
                throw bridgeError ?? CocoaError(.fileWriteUnknown)
            }
            lastBuildURL = destination
            statusMessage = "Built \(destination.lastPathComponent) with \(project.shims.count) shim overrides."
            lastOperationSucceeded = true
        } catch {
            statusMessage = "Build failed: \(error.localizedDescription)"
            lastOperationSucceeded = false
        }
    }

    func analyzeRuntimeLog() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.plainText, .data]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.message = "Choose a Mosaic or guest runtime log to extract reusable compatibility evidence."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        analyzeRuntimeLog(at: url)
    }

    func analyzeRuntimeLog(at url: URL) {
        do {
            let logData = try Data(contentsOf: url, options: .mappedIfSafe)
            var bridgeError: NSError?
            guard let suggestionData = MosaicCompatibilitySuggestionsForLogData(logData as NSData, &bridgeError) else {
                throw bridgeError ?? CocoaError(.fileReadCorruptFile)
            }
            compatibilitySuggestions = try JSONDecoder().decode(
                [CompatibilitySuggestionRecord].self,
                from: suggestionData as Data
            )
            analyzedLogURL = url
            statusMessage = compatibilitySuggestions.isEmpty
                ? "No reusable compatibility evidence found in \(url.lastPathComponent)."
                : "Learned \(compatibilitySuggestions.count) candidate fixes from \(url.lastPathComponent)."
            lastOperationSucceeded = true
        } catch {
            compatibilitySuggestions = []
            analyzedLogURL = nil
            statusMessage = "Could not analyze runtime log: \(error.localizedDescription)"
            lastOperationSucceeded = false
        }
    }

    func clearCompatibilitySuggestions() {
        compatibilitySuggestions = []
        analyzedLogURL = nil
        statusMessage = "Cleared the current runtime-learning session."
        lastOperationSucceeded = true
    }

    func addShim() {
        let base = "NewComponent"
        var component = base
        var suffix = 2
        let existing = Set(project.shims.map(\.component))
        while existing.contains(component) {
            component = "\(base)\(suffix)"
            suffix += 1
        }
        let shim = SupportShim(
            category: "desktop-services",
            component: component,
            runtimeInstallName: "@rpath/\(component).framework/\(component)",
            implementation: .compatibilityFallback,
            maturity: .fallback,
            notes: "Describe the compatibility surface and why this override is required."
        )
        project.shims.append(shim)
        selectedShimID = shim.id
    }

    func importBuiltInShim(_ shim: SupportShim) {
        if project.shims.contains(where: { $0.component == shim.component }) {
            selectedShimID = shim.component
            statusMessage = "\(shim.component) is already overridden by this project."
            lastOperationSucceeded = true
            return
        }
        project.shims.append(shim)
        selectedShimID = shim.id
        statusMessage = "Imported \(shim.component) from Mosaic's compiled shim baseline."
        lastOperationSucceeded = true
    }

    func removeSelectedShim() {
        guard let selectedShimID,
              let index = project.shims.firstIndex(where: { $0.id == selectedShimID }) else { return }
        project.shims.remove(at: index)
        self.selectedShimID = project.shims.first?.id
    }

    var selectedShimBinding: Binding<SupportShim>? {
        guard let selectedShimID,
              let index = project.shims.firstIndex(where: { $0.id == selectedShimID }) else { return nil }
        return Binding(
            get: { self.project.shims[index] },
            set: { updated in
                self.project.shims[index] = updated
                self.selectedShimID = updated.id
            }
        )
    }

    private func canonicalProjectData(_ data: Data) throws -> Data {
        var bridgeError: NSError?
        guard let canonical = MosaicCanonicalSupportProjectJSON(data as NSData, &bridgeError) else {
            throw bridgeError ?? CocoaError(.fileReadCorruptFile)
        }
        return canonical as Data
    }

    private func loadBuiltInShims() {
        var bridgeError: NSError?
        guard let data = MosaicBuiltInShimDescriptorsJSON(&bridgeError) else {
            statusMessage = "Could not read Mosaic's shim baseline: \(bridgeError?.localizedDescription ?? "unknown error")"
            lastOperationSucceeded = false
            return
        }
        do {
            builtInShims = try JSONDecoder().decode([SupportShim].self, from: data as Data)
        } catch {
            statusMessage = "Could not decode Mosaic's shim baseline: \(error.localizedDescription)"
            lastOperationSucceeded = false
        }
    }

    private func sanitizedFilename(_ value: String) -> String {
        let invalid = CharacterSet(charactersIn: "/:")
        let parts = value.components(separatedBy: invalid).filter { !$0.isEmpty }
        let result = parts.joined(separator: "-").trimmingCharacters(in: .whitespacesAndNewlines)
        return result.isEmpty ? "CompatibilityPack" : result
    }
}
