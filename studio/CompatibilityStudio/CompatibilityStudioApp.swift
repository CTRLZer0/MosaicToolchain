import SwiftUI

@main
struct CompatibilityStudioApp: App {
    var body: some Scene {
        WindowGroup {
            StudioView()
                .frame(minWidth: 980, minHeight: 640)
        }
        .windowStyle(.automatic)
        .commands {
            CommandGroup(replacing: .newItem) { }
            CompatibilityStudioCommands()
        }

        Window("Compatibility Intelligence", id: "compatibility-intelligence") {
            IntelligenceView()
        }
        .defaultSize(width: 900, height: 680)
    }
}

private struct CompatibilityStudioCommands: Commands {
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandMenu("Compatibility") {
            Button("Compatibility Intelligence…") {
                openWindow(id: "compatibility-intelligence")
            }
            .keyboardShortcut("i", modifiers: [.command, .shift])
        }
    }
}
