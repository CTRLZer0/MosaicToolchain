/*
 * Mosaic — Compatibility Studio external-tool catalog.
 * Copyright (C) 2026 Mosaic contributors.
 * SPDX-License-Identifier: AGPL-3.0-only
 *
 * Module: discovers optional developer tools without making them runtime
 * dependencies. Execution stays argument-array based; no shell evaluation.
 * Changelog:
 * - 2026-08-30: initial LLDB, Instruments, Frida and libimobiledevice adapters.
 */
import Foundation

@MainActor
final class ExternalToolCatalog: ObservableObject {
    @Published private(set) var tools: [MosaicLabToolStatus] = []

    static let descriptors: [MosaicLabToolDescriptor] = [
        .init(
            id: "org.llvm.lldb",
            displayName: "LLDB",
            kind: .debugger,
            executableCandidates: ["lldb"],
            capabilities: [.localProcess, .remoteDevice, .attach, .launch, .liveStream],
            homepage: "https://lldb.llvm.org/",
            notes: "Native debugger and GDB-remote client for deep runtime investigation."
        ),
        .init(
            id: "com.apple.xctrace",
            displayName: "Instruments / xctrace",
            kind: .profiler,
            executableCandidates: ["xctrace"],
            capabilities: [.localProcess, .remoteDevice, .launch, .exportArtifact],
            homepage: "https://developer.apple.com/documentation/xcode/xcode-command-line-tool-reference",
            notes: "Records Instruments traces for performance, hangs, CPU and memory investigations."
        ),
        .init(
            id: "re.frida.cli",
            displayName: "Frida",
            kind: .instrumentation,
            executableCandidates: ["frida", "frida-trace"],
            capabilities: [.localProcess, .remoteDevice, .attach, .launch, .liveStream],
            homepage: "https://frida.re/",
            notes: "Optional dynamic instrumentation for macOS oracle runs and supported iOS debugging setups."
        ),
        .init(
            id: "org.libimobiledevice.info",
            displayName: "libimobiledevice",
            kind: .deviceDiagnostics,
            executableCandidates: ["ideviceinfo", "idevicediagnostics", "idevicecrashreport"],
            capabilities: [.remoteDevice, .usbDevice, .structuredOutput, .exportArtifact],
            homepage: "https://libimobiledevice.org/",
            notes: "Optional USB/device information, diagnostics and crash-report collector."
        ),
    ]

    init() {
        tools = Self.descriptors.map {
            MosaicLabToolStatus(descriptor: $0, availability: .checking)
        }
        refresh()
    }

    func refresh() {
        let descriptors = Self.descriptors
        Task.detached(priority: .utility) {
            let statuses = descriptors.map(Self.resolve)
            await MainActor.run { self.tools = statuses }
        }
    }

    private nonisolated static func resolve(_ descriptor: MosaicLabToolDescriptor) -> MosaicLabToolStatus {
        for candidate in descriptor.executableCandidates {
            if let path = resolveExecutable(candidate) {
                return MosaicLabToolStatus(
                    descriptor: descriptor,
                    availability: .available(version: version(of: path, toolID: descriptor.id)),
                    resolvedExecutable: path
                )
            }
        }
        return MosaicLabToolStatus(
            descriptor: descriptor,
            availability: .unavailable(reason: "Executable not found in PATH or the active Xcode toolchain.")
        )
    }

    private nonisolated static func resolveExecutable(_ name: String) -> String? {
        if name.contains("/") {
            return FileManager.default.isExecutableFile(atPath: name) ? name : nil
        }

        let environmentPath = ProcessInfo.processInfo.environment["PATH"] ?? ""
        var searchPaths = environmentPath.split(separator: ":").map(String.init)
        searchPaths.append(contentsOf: ["/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"])
        for directory in searchPaths {
            let path = URL(fileURLWithPath: directory).appendingPathComponent(name).path
            if FileManager.default.isExecutableFile(atPath: path) { return path }
        }

        let xcrun = "/usr/bin/xcrun"
        guard FileManager.default.isExecutableFile(atPath: xcrun) else { return nil }
        let result = run(executable: xcrun, arguments: ["--find", name], timeout: 2)
        guard result.exitCode == 0 else { return nil }
        let path = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
        return path.isEmpty || !FileManager.default.isExecutableFile(atPath: path) ? nil : path
    }

    private nonisolated static func version(of executable: String, toolID: String) -> String? {
        let arguments: [String]
        switch toolID {
        case "com.apple.xctrace": arguments = ["version"]
        default: arguments = ["--version"]
        }
        let result = run(executable: executable, arguments: arguments, timeout: 2)
        guard result.exitCode == 0 else { return nil }
        return result.output
            .split(whereSeparator: \.isNewline)
            .first
            .map { String($0.prefix(160)) }
    }

    private nonisolated static func run(
        executable: String,
        arguments: [String],
        timeout: TimeInterval
    ) -> (exitCode: Int32, output: String) {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardOutput = pipe
        process.standardError = pipe
        do {
            try process.run()
        } catch {
            return (-1, "")
        }

        let deadline = Date().addingTimeInterval(timeout)
        while process.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.02)
        }
        if process.isRunning {
            process.terminate()
            let killDeadline = Date().addingTimeInterval(0.5)
            while process.isRunning && Date() < killDeadline {
                Thread.sleep(forTimeInterval: 0.01)
            }
            if process.isRunning { process.interrupt() }
        }
        process.waitUntilExit()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        return (process.terminationStatus, String(decoding: data.prefix(16 * 1024), as: UTF8.self))
    }
}
