/*
 * Mosaic — Compatibility Studio plugin catalog.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: bounded discovery, package fingerprinting and validation for native
 * macOS bundle plugins and Python .mosaicplugin packages. Plugins are never
 * loaded into Studio's process and are disabled until explicitly approved.
 * Changelog:
 * - 2026-08-30: expose deterministic fingerprinting for pre-spawn revalidation.
 * - 2026-08-30: bind approval to a deterministic SHA-256 package fingerprint.
 * - 2026-08-30: require explicit approval for newly discovered plugins.
 * - 2026-08-30: initial manifest validation and runtime resolution.
 */
import CryptoKit
import Foundation

@MainActor
final class PluginCatalog: ObservableObject {
    @Published private(set) var plugins: [MosaicInstalledPlugin] = []
    @Published private(set) var pythonExecutable: String?
    @Published private(set) var lastError: String?

    nonisolated static let maximumPlugins = 256
    nonisolated static let maximumManifestBytes = 256 * 1024
    nonisolated static let maximumPackageFiles = 4096
    nonisolated static let maximumPackageBytes: UInt64 = 512 * 1024 * 1024

    private nonisolated static let approvedPluginsKey = "MosaicApprovedPluginFingerprintsV1"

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
        let plugin = plugins[index]
        guard plugin.validationMessage == nil,
              !plugin.approvalFingerprint.isEmpty else {
            plugins[index].isEnabled = false
            return
        }

        var approved = Set(UserDefaults.standard.stringArray(forKey: Self.approvedPluginsKey) ?? [])
        let approval = Self.approvalKey(for: plugin)
        if enabled {
            approved.insert(approval)
        } else {
            approved.remove(approval)
        }
        UserDefaults.standard.set(Array(approved).sorted(), forKey: Self.approvedPluginsKey)
        plugins[index].isEnabled = enabled
    }

    nonisolated static var pluginsDirectory: URL {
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
            let approved = Set(UserDefaults.standard.stringArray(forKey: approvedPluginsKey) ?? [])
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
                installed.append(loadPlugin(
                    at: url,
                    pythonExecutable: pythonExecutable,
                    approved: approved
                ))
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
        approved: Set<String>
    ) -> MosaicInstalledPlugin {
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
                manifest: invalidManifest(for: root), rootURL: root,
                approvalFingerprint: "", isEnabled: false,
                validationMessage: "Missing, oversized or malformed mosaic-plugin.json."
            )
        }

        var validationMessage: String?
        if manifest.formatVersion != MosaicPluginManifest.currentFormatVersion ||
            !validIdentifier(manifest.identifier) || manifest.name.isEmpty ||
            manifest.name.utf8.count > 256 || manifest.version.isEmpty ||
            manifest.version.utf8.count > 128 || manifest.minimumMosaicVersion.isEmpty ||
            manifest.minimumMosaicVersion.utf8.count > 128 || manifest.entryPoint.isEmpty ||
            manifest.entryPoint.utf8.count > 1024 || manifest.commands.count > 256 ||
            Set(manifest.commands.map(\.id)).count != manifest.commands.count ||
            Set(manifest.capabilities).count != manifest.capabilities.count ||
            Set(manifest.contributions).count != manifest.contributions.count {
            validationMessage = "Plugin manifest contains unsupported, duplicate or invalid fields."
        } else if root.pathExtension == "bundle" && manifest.runtime != .nativeExecutable {
            validationMessage = "A .bundle plugin must use the nativeExecutable runtime."
        } else if root.pathExtension == "mosaicplugin" && manifest.runtime == .nativeExecutable {
            validationMessage = "Native executable plugins must be distributed as macOS .bundle packages."
        } else if manifest.runtime == .python3 && pythonExecutable == nil {
            validationMessage = "Python 3 is not installed or could not be located."
        } else if resolveEntryPoint(manifest: manifest, root: root) == nil {
            validationMessage = "Plugin entry point is missing, outside its package, or not executable/readable."
        }

        let fingerprint: String
        do {
            fingerprint = try packageFingerprint(root: root)
        } catch {
            fingerprint = ""
            if validationMessage == nil {
                validationMessage = "Plugin package could not be fingerprinted safely: \(error.localizedDescription)"
            }
        }

        var plugin = MosaicInstalledPlugin(
            manifest: manifest,
            rootURL: root,
            approvalFingerprint: fingerprint,
            isEnabled: false,
            validationMessage: validationMessage
        )
        if validationMessage == nil,
           !fingerprint.isEmpty,
           approved.contains(approvalKey(for: plugin)) {
            plugin.isEnabled = true
        }
        return plugin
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

    nonisolated static func packageFingerprint(root: URL) throws -> String {
        let fileManager = FileManager.default
        let root = root.standardizedFileURL.resolvingSymlinksInPath()
        guard let enumerator = fileManager.enumerator(
            at: root,
            includingPropertiesForKeys: [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey, .fileSizeKey],
            options: [],
            errorHandler: { _, _ in false }
        ) else {
            throw PluginFingerprintError.enumerationFailed
        }

        var entries: [URL] = []
        while let url = enumerator.nextObject() as? URL {
            entries.append(url)
            if entries.count > maximumPackageFiles {
                throw PluginFingerprintError.tooManyFiles
            }
        }
        entries.sort {
            relativePath(of: $0, root: root) < relativePath(of: $1, root: root)
        }

        var hasher = SHA256()
        var totalBytes: UInt64 = 0
        for url in entries {
            let relative = relativePath(of: url, root: root)
            guard !relative.isEmpty,
                  let values = try? url.resourceValues(
                    forKeys: [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey, .fileSizeKey]
                  ) else {
                throw PluginFingerprintError.invalidEntry
            }

            if values.isSymbolicLink == true {
                let destination = try fileManager.destinationOfSymbolicLink(atPath: url.path)
                let resolved = url.deletingLastPathComponent()
                    .appendingPathComponent(destination)
                    .standardizedFileURL.resolvingSymlinksInPath()
                guard isContained(resolved, by: root) else {
                    throw PluginFingerprintError.externalSymlink
                }
                update(&hasher, marker: "L", path: relative)
                hasher.update(data: Data(destination.utf8))
                hasher.update(data: Data([0]))
                continue
            }
            if values.isDirectory == true {
                update(&hasher, marker: "D", path: relative)
                continue
            }
            guard values.isRegularFile == true else {
                throw PluginFingerprintError.invalidEntry
            }

            let size = UInt64(max(0, values.fileSize ?? 0))
            guard totalBytes <= maximumPackageBytes - min(size, maximumPackageBytes) else {
                throw PluginFingerprintError.packageTooLarge
            }
            totalBytes += size
            guard totalBytes <= maximumPackageBytes else {
                throw PluginFingerprintError.packageTooLarge
            }
            update(&hasher, marker: "F", path: relative)
            var bigEndianSize = size.bigEndian
            withUnsafeBytes(of: &bigEndianSize) { hasher.update(data: Data($0)) }

            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            while true {
                let chunk = handle.readData(ofLength: 64 * 1024)
                if chunk.isEmpty { break }
                hasher.update(data: chunk)
            }
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    private nonisolated static func update(
        _ hasher: inout SHA256,
        marker: String,
        path: String
    ) {
        hasher.update(data: Data(marker.utf8))
        hasher.update(data: Data([0]))
        hasher.update(data: Data(path.utf8))
        hasher.update(data: Data([0]))
    }

    private nonisolated static func approvalKey(for plugin: MosaicInstalledPlugin) -> String {
        plugin.manifest.identifier + "|" + plugin.approvalFingerprint
    }

    private nonisolated static func relativePath(of child: URL, root: URL) -> String {
        let rootPath = root.path.hasSuffix("/") ? root.path : root.path + "/"
        guard child.path.hasPrefix(rootPath) else { return "" }
        return String(child.path.dropFirst(rootPath.count))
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

private enum PluginFingerprintError: LocalizedError {
    case enumerationFailed
    case tooManyFiles
    case packageTooLarge
    case invalidEntry
    case externalSymlink

    var errorDescription: String? {
        switch self {
        case .enumerationFailed: "Could not enumerate the plugin package."
        case .tooManyFiles: "Plugin package contains too many files."
        case .packageTooLarge: "Plugin package exceeds the 512 MiB fingerprint limit."
        case .invalidEntry: "Plugin package contains an unsupported filesystem entry."
        case .externalSymlink: "Plugin package contains a symlink outside its package root."
        }
    }
}
