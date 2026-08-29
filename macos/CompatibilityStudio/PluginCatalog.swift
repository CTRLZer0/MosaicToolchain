/*
 * Mosaic — Compatibility Studio plugin catalog.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: bounded discovery and validation for native macOS bundle plugins and
 * Python .mosaicplugin packages. Plugins are never loaded into Studio's process.
 * Changelog:
 * - 2026-08-30: initial manifest validation and runtime resolution.
 */
import Foundation

@MainActor
final class PluginCatalog: ObservableObject {
    @Published private(set) var plugins: [MosaicInstalledPlugin] = []
    @Published private(set) var pythonExecutable: String?
    @Published private(set) var lastError: String?

    static let maximumPlugins = 256
    static let maximumManifestBytes = 256 * 1024

    init() {
        refresh()
    }

    func refresh() {
        Task.detached(priority: .utility) {
            let python = Self.resolvePython3()
            let result = Self.scanPlugins(pythonExecutable: python)
            await MainActor.run {
                self.pythonExecutable = python
                self.plugins = result.plugins
                self.lastError = result.error
            }
        }
    }

    func setEnabled(_ enabled: Bool, pluginID: String) {
        guard let index = plugins.firstIndex(where: { $0.id == pluginID }) else { return }
        plugins[index].isEnabled = enabled
        var disabled = Set(UserDefaults.standard.stringArray(forKey: "MosaicDisabledPlugins") ?? [])
        if enabled { disabled.remove(pluginID) } else { disabled.insert(pluginID) }
        UserDefaults.standard.set(Array(disabled).sorted(), forKey: "MosaicDisabledPlugins")
    }

    static var pluginsDirectory: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Mosaic", isDirectory: true)
            .appendingPathComponent("CompatibilityStudio", isDirectory: true)
            .appendingPathComponent("Plugins", isDirectory: true)
    }

    private nonisolated static func scanPlugins(
        pythonExecutable: String?
    ) -> (plugins: [MosaicInstalledPlugin], error: String?) {
        let fileManager = FileManager.default
        do {
            try fileManager.createDirectory(at: pluginsDirectory, withIntermediateDirectories: true)
            let urls = try fileManager.contentsOfDirectory(
                at: pluginsDirectory,
                includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey],
                options: [.skipsHiddenFiles]
            )
            let disabled = Set(UserDefaults.standard.stringArray(forKey: "MosaicDisabledPlugins") ?? [])
            var installed: [MosaicInstalledPlugin] = []
            installed.reserveCapacity(min(urls.count, maximumPlugins))

            for url in urls.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
                if installed.count >= maximumPlugins { break }
                guard let values = try? url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]),
                      values.isDirectory == true,
                      values.isSymbolicLink != true else {
                    continue
                }
                guard url.pathExtension == "bundle" || url.pathExtension == "mosaicplugin" else {
                    continue
                }
                if let plugin = loadPlugin(at: url, pythonExecutable: pythonExecutable,
                                           enabled: true) {
                    var plugin = plugin
                    plugin.isEnabled = !disabled.contains(plugin.id)
                    installed.append(plugin)
                }
            }

            let duplicateIDs = Dictionary(grouping: installed, by: \.id)
                .filter { $0.value.count > 1 }
                .keys
            if !duplicateIDs.isEmpty {
                installed = installed.map { plugin in
                    guard duplicateIDs.contains(plugin.id) else { return plugin }
                    var copy = plugin
                    copy.isEnabled = false
                    copy.validationMessage = "Duplicate plugin identifier. Remove or rename one copy."
                    return copy
                }
            }
            return (installed, nil)
        } catch {
            return ([], error.localizedDescription)
        }
    }

    private nonisolated static func loadPlugin(
        at root: URL,
        pythonExecutable: String?,
        enabled: Bool
    ) -> MosaicInstalledPlugin? {
        let manifestURL: URL
        if root.pathExtension == "bundle" {
            manifestURL = root
                .appendingPathComponent("Contents", isDirectory: true)
                .appendingPathComponent("Resources", isDirectory: true)
                .appendingPathComponent("mosaic-plugin.json")
        } else {
            manifestURL = root.appendingPathComponent("mosaic-plugin.json")
        }
        guard isContained(manifestURL, by: root),
              let attributes = try? FileManager.default.attributesOfItem(atPath: manifestURL.path),
              let size = attributes[.size] as? NSNumber,
              size.intValue > 0,
              size.intValue <= maximumManifestBytes,
              let data = try? Data(contentsOf: manifestURL, options: .mappedIfSafe),
              let manifest = try? JSONDecoder().decode(MosaicPluginManifest.self, from: data) else {
            return MosaicInstalledPlugin(
                manifest: invalidManifest(for: root), rootURL: root, isEnabled: false,
                validationMessage: "Missing, oversized or malformed mosaic-plugin.json."
            )
        }

        var validationMessage: String?
        if manifest.formatVersion != MosaicPluginManifest.currentFormatVersion ||
            !validIdentifier(manifest.identifier) || manifest.name.isEmpty ||
            manifest.name.utf8.count > 256 || manifest.version.isEmpty ||
            manifest.version.utf8.count > 128 || manifest.entryPoint.isEmpty ||
            manifest.entryPoint.utf8.count > 1024 || manifest.commands.count > 256 {
            validationMessage = "Plugin manifest contains unsupported or invalid fields."
        } else if root.pathExtension == "bundle" && manifest.runtime != .nativeExecutable {
            validationMessage = "A .bundle plugin must use the nativeExecutable runtime."
        } else if root.pathExtension == "mosaicplugin" && manifest.runtime == .nativeExecutable {
            validationMessage = "Native executable plugins must be distributed as macOS .bundle packages."
        } else if manifest.runtime == .python3 && pythonExecutable == nil {
            validationMessage = "Python 3 is not installed or could not be located."
        } else if resolveEntryPoint(manifest: manifest, root: root) == nil {
            validationMessage = "Plugin entry point is missing, outside its package, or not executable/readable."
        }

        return MosaicInstalledPlugin(
            manifest: manifest,
            rootURL: root,
            isEnabled: enabled && validationMessage == nil,
            validationMessage: validationMessage
        )
    }

    nonisolated static func resolveEntryPoint(
        manifest: MosaicPluginManifest,
        root: URL
    ) -> URL? {
        let base = root.pathExtension == "bundle"
            ? root.appendingPathComponent("Contents/MacOS", isDirectory: true)
            : root
        let candidate = base.appendingPathComponent(manifest.entryPoint)
            .standardizedFileURL.resolvingSymlinksInPath()
        guard isContained(candidate, by: root),
              FileManager.default.fileExists(atPath: candidate.path) else {
            return nil
        }
        switch manifest.runtime {
        case .nativeExecutable:
            return FileManager.default.isExecutableFile(atPath: candidate.path) ? candidate : nil
        case .python3:
            return candidate.pathExtension == "py" && FileManager.default.isReadableFile(atPath: candidate.path)
                ? candidate : nil
        }
    }

    private nonisolated static func invalidManifest(for root: URL) -> MosaicPluginManifest {
        MosaicPluginManifest(
            identifier: "invalid.\(root.lastPathComponent)",
            name: root.deletingPathExtension().lastPathComponent,
            version: "0",
            runtime: root.pathExtension == "bundle" ? .nativeExecutable : .python3,
            entryPoint: "invalid"
        )
    }

    private nonisolated static func validIdentifier(_ value: String) -> Bool {
        guard !value.isEmpty, value.utf8.count <= 256, !value.hasPrefix("."), !value.hasSuffix(".") else {
            return false
        }
        return value.allSatisfy { character in
            character.isLetter || character.isNumber || character == "." || character == "-" || character == "_"
        }
    }

    private nonisolated static func isContained(_ child: URL, by root: URL) -> Bool {
        let rootPath = root.standardizedFileURL.resolvingSymlinksInPath().pathComponents
        let childPath = child.standardizedFileURL.resolvingSymlinksInPath().pathComponents
        guard childPath.count >= rootPath.count else { return false }
        return Array(childPath.prefix(rootPath.count)) == rootPath
    }

    private nonisolated static func resolvePython3() -> String? {
        let candidates = [
            "/opt/homebrew/bin/python3",
            "/usr/local/bin/python3",
            "/usr/bin/python3",
        ]
        for candidate in candidates where FileManager.default.isExecutableFile(atPath: candidate) {
            return candidate
        }
        let pathDirectories = (ProcessInfo.processInfo.environment["PATH"] ?? "")
            .split(separator: ":").map(String.init)
        for directory in pathDirectories {
            let candidate = URL(fileURLWithPath: directory).appendingPathComponent("python3").path
            if FileManager.default.isExecutableFile(atPath: candidate) { return candidate }
        }
        return nil
    }
}
