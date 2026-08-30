/*
 * Mosaic — Compatibility Studio plugin runner.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: one-shot out-of-process execution for native and Python plugins.
 * A plugin crash never occurs inside Studio; stdin/stdout use one bounded,
 * length-prefixed JSON request/response frame.
 * Changelog:
 * - 2026-08-30: re-fingerprint before spawn and allow only package-local Python imports.
 * - 2026-08-30: keep the global Lab Bridge token out of plugin environments and hard-kill timeouts.
 * - 2026-08-30: initial isolated runner with timeout/output bounds.
 */
import Darwin
import Foundation

struct MosaicPluginInvocationResult: Sendable {
    var response: MosaicPluginResponse
    var diagnostics: String
    var duration: TimeInterval
}

enum MosaicPluginRunnerError: Error, LocalizedError {
    case pluginDisabled
    case invalidPlugin(String)
    case packageChanged
    case pythonUnavailable
    case requestTooLarge
    case launchFailed(String)
    case timedOut
    case outputTooLarge
    case malformedResponse
    case pluginExited(Int32, String)

    var errorDescription: String? {
        switch self {
        case .pluginDisabled: "The plugin is disabled."
        case .invalidPlugin(let message): message
        case .packageChanged: "The plugin package changed after it was approved. Rescan and approve the new fingerprint before running it."
        case .pythonUnavailable: "Python 3 is required by this plugin but is unavailable."
        case .requestTooLarge: "The plugin request exceeds the protocol limit."
        case .launchFailed(let message): "Plugin launch failed: \(message)"
        case .timedOut: "The plugin exceeded its execution timeout."
        case .outputTooLarge: "The plugin exceeded the output safety limit."
        case .malformedResponse: "The plugin returned a malformed protocol response."
        case .pluginExited(let code, let diagnostics):
            diagnostics.isEmpty ? "Plugin exited with status \(code)." : "Plugin exited with status \(code): \(diagnostics)"
        }
    }
}

final class PluginRunner: @unchecked Sendable {
    static let maximumRequestBytes = 1024 * 1024
    static let maximumResponseBytes = 8 * 1024 * 1024
    static let maximumDiagnosticsBytes = 1024 * 1024
    static let maximumMethodBytes = 128
    static let defaultTimeout: TimeInterval = 60
    static let maximumTimeout: TimeInterval = 300

    let pythonExecutable: String?

    init(pythonExecutable: String?) {
        self.pythonExecutable = pythonExecutable
    }

    func invoke(
        _ plugin: MosaicInstalledPlugin,
        method: String,
        payload: Data = Data(),
        timeout: TimeInterval = defaultTimeout
    ) async throws -> MosaicPluginInvocationResult {
        try await Task.detached(priority: .userInitiated) {
            try self.invokeSynchronously(
                plugin,
                method: method,
                payload: payload,
                timeout: min(max(1, timeout), Self.maximumTimeout)
            )
        }.value
    }

    private func invokeSynchronously(
        _ plugin: MosaicInstalledPlugin,
        method: String,
        payload: Data,
        timeout: TimeInterval
    ) throws -> MosaicPluginInvocationResult {
        guard plugin.isEnabled else { throw MosaicPluginRunnerError.pluginDisabled }
        guard plugin.validationMessage == nil,
              !plugin.approvalFingerprint.isEmpty else {
            throw MosaicPluginRunnerError.invalidPlugin(
                plugin.validationMessage ?? "Plugin approval fingerprint is invalid."
            )
        }
        let currentFingerprint: String
        do {
            currentFingerprint = try PluginCatalog.packageFingerprint(root: plugin.rootURL)
        } catch {
            throw MosaicPluginRunnerError.invalidPlugin(
                "Plugin package could not be revalidated: \(error.localizedDescription)"
            )
        }
        guard currentFingerprint == plugin.approvalFingerprint else {
            throw MosaicPluginRunnerError.packageChanged
        }
        guard let entryPoint = PluginCatalog.resolveEntryPoint(
            manifest: plugin.manifest,
            root: plugin.rootURL
        ) else {
            throw MosaicPluginRunnerError.invalidPlugin("Plugin entry point is invalid.")
        }
        guard !method.isEmpty,
              method.utf8.count <= Self.maximumMethodBytes,
              payload.count <= Self.maximumRequestBytes else {
            throw MosaicPluginRunnerError.requestTooLarge
        }

        let request = MosaicPluginRequest(method: method, payload: payload)
        let requestData = try JSONEncoder().encode(request)
        guard requestData.count <= Self.maximumRequestBytes else {
            throw MosaicPluginRunnerError.requestTooLarge
        }

        let process = Process()
        switch plugin.manifest.runtime {
        case .nativeExecutable:
            process.executableURL = entryPoint
            process.arguments = []
        case .python3:
            guard let pythonExecutable else { throw MosaicPluginRunnerError.pythonUnavailable }
            process.executableURL = URL(fileURLWithPath: pythonExecutable)
            let bootstrap = "import runpy,sys; root,entry=sys.argv[1:3]; sys.path.insert(0,root); sys.argv=[entry]; runpy.run_path(entry,run_name='__main__')"
            process.arguments = ["-I", "-u", "-c", bootstrap, plugin.rootURL.path, entryPoint.path]
        }
        process.currentDirectoryURL = plugin.rootURL
        process.environment = sanitizedEnvironment(for: plugin)

        let inputPipe = Pipe()
        let outputPipe = Pipe()
        let diagnosticsPipe = Pipe()
        process.standardInput = inputPipe
        process.standardOutput = outputPipe
        process.standardError = diagnosticsPipe

        let start = ContinuousClock.now
        do {
            try process.run()
        } catch {
            throw MosaicPluginRunnerError.launchFailed(error.localizedDescription)
        }

        let output = BoundedPipeCollector(
            handle: outputPipe.fileHandleForReading,
            limit: Self.maximumResponseBytes + 4,
            onOverflow: { Self.forceTerminate(process) }
        )
        let diagnostics = BoundedPipeCollector(
            handle: diagnosticsPipe.fileHandleForReading,
            limit: Self.maximumDiagnosticsBytes,
            onOverflow: { Self.forceTerminate(process) }
        )
        output.start()
        diagnostics.start()

        var framedRequest = Data(capacity: requestData.count + 4)
        var requestLength = UInt32(requestData.count).bigEndian
        withUnsafeBytes(of: &requestLength) { framedRequest.append(contentsOf: $0) }
        framedRequest.append(requestData)
        do {
            try inputPipe.fileHandleForWriting.write(contentsOf: framedRequest)
            try inputPipe.fileHandleForWriting.close()
        } catch {
            Self.forceTerminate(process)
            throw MosaicPluginRunnerError.launchFailed("Could not send plugin request: \(error.localizedDescription)")
        }

        let deadline = Date().addingTimeInterval(timeout)
        while process.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.02)
        }
        if process.isRunning {
            process.terminate()
            let terminationDeadline = Date().addingTimeInterval(0.75)
            while process.isRunning && Date() < terminationDeadline {
                Thread.sleep(forTimeInterval: 0.01)
            }
            if process.isRunning { Self.forceTerminate(process) }
            process.waitUntilExit()
            output.wait()
            diagnostics.wait()
            throw MosaicPluginRunnerError.timedOut
        }

        process.waitUntilExit()
        output.wait()
        diagnostics.wait()
        let outputData = output.data
        let diagnosticText = String(decoding: diagnostics.data, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)

        if output.didOverflow || diagnostics.didOverflow {
            throw MosaicPluginRunnerError.outputTooLarge
        }
        guard process.terminationReason == .exit, process.terminationStatus == 0 else {
            throw MosaicPluginRunnerError.pluginExited(
                process.terminationStatus,
                String(diagnosticText.prefix(4096))
            )
        }
        guard outputData.count >= 4 else { throw MosaicPluginRunnerError.malformedResponse }

        let responseLength = outputData.prefix(4).withUnsafeBytes { raw -> UInt32 in
            var value: UInt32 = 0
            withUnsafeMutableBytes(of: &value) { $0.copyBytes(from: raw) }
            return UInt32(bigEndian: value)
        }
        guard responseLength > 0,
              responseLength <= UInt32(Self.maximumResponseBytes),
              outputData.count == Int(responseLength) + 4 else {
            throw MosaicPluginRunnerError.malformedResponse
        }
        let responseData = Data(outputData.dropFirst(4))
        let response = try JSONDecoder().decode(MosaicPluginResponse.self, from: responseData)
        guard response.protocolVersion == 1,
              response.requestID == request.requestID,
              response.payload.count <= Self.maximumResponseBytes else {
            throw MosaicPluginRunnerError.malformedResponse
        }

        let duration = start.duration(to: .now)
        let seconds = Double(duration.components.seconds) +
            Double(duration.components.attoseconds) / 1_000_000_000_000_000_000
        return MosaicPluginInvocationResult(
            response: response,
            diagnostics: diagnosticText,
            duration: seconds
        )
    }

    private func sanitizedEnvironment(for plugin: MosaicInstalledPlugin) -> [String: String] {
        let source = ProcessInfo.processInfo.environment
        let allowed = ["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "USER", "LOGNAME"]
        var environment: [String: String] = [:]
        for key in allowed {
            if let value = source[key] { environment[key] = value }
        }
        environment["MOSAIC_PLUGIN_ID"] = plugin.manifest.identifier
        environment["MOSAIC_PLUGIN_VERSION"] = plugin.manifest.version
        environment["MOSAIC_PLUGIN_PROTOCOL"] = "1"
        environment["MOSAIC_PLUGIN_REQUESTED_CAPABILITIES"] = plugin.manifest.capabilities
            .map(\.rawValue)
            .sorted()
            .joined(separator: ",")
        return environment
    }

    private static func forceTerminate(_ process: Process) {
        guard process.isRunning else { return }
        let pid = process.processIdentifier
        if pid > 0 { _ = kill(pid, SIGKILL) }
    }
}

private final class BoundedPipeCollector: @unchecked Sendable {
    private let handle: FileHandle
    private let limit: Int
    private let onOverflow: @Sendable () -> Void
    private let group = DispatchGroup()
    private let lock = NSLock()
    private var storage = Data()
    private var overflow = false

    init(handle: FileHandle, limit: Int, onOverflow: @escaping @Sendable () -> Void) {
        self.handle = handle
        self.limit = limit
        self.onOverflow = onOverflow
    }

    var data: Data {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }

    var didOverflow: Bool {
        lock.lock()
        defer { lock.unlock() }
        return overflow
    }

    func start() {
        group.enter()
        DispatchQueue.global(qos: .utility).async { [self] in
            defer {
                try? handle.close()
                group.leave()
            }
            while true {
                let chunk = handle.readData(ofLength: 16 * 1024)
                if chunk.isEmpty { return }
                lock.lock()
                let wouldOverflow = chunk.count > limit || storage.count > limit - chunk.count
                if wouldOverflow {
                    overflow = true
                    lock.unlock()
                    onOverflow()
                    return
                }
                storage.append(chunk)
                lock.unlock()
            }
        }
    }

    func wait() {
        group.wait()
    }
}
