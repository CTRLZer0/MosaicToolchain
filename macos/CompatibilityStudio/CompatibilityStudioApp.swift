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
        }
    }
}
