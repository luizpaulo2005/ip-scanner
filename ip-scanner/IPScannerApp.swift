import AppKit
import SwiftUI

@main struct IPScannerApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @State private var scanner = NetworkScanner()

    var body: some Scene {
        WindowGroup {
            ContentView(scanner: scanner)
        }
        .defaultSize(width: 900, height: 560)
        .commands {
            CommandGroup(after: .appInfo) {
                Button("Check for Updates…") { Task { await appDelegate.updater.check(manual: true) } }
            }

            // File and View keep only the window items (Close, Full Screen)
            CommandGroup(replacing: .newItem) {}
            CommandGroup(replacing: .importExport) {}
            CommandGroup(replacing: .printItem) {}
            CommandGroup(replacing: .toolbar) {}
            CommandGroup(replacing: .sidebar) {}
            // Help keeps only the system menu search: AppKit puts the menu back if it is removed
            CommandGroup(replacing: .help) {}

            CommandMenu("Scan") {
                Button("Start Scan") { scanner.start() }
                    .keyboardShortcut("r")
                    .disabled(scanner.isScanning || !scanner.isValidRange)
                Button("Stop Scan") { scanner.stop() }
                    .keyboardShortcut(".")
                    .disabled(!scanner.isScanning)
                Divider()
                Button("Export CSV…") { scanner.exportCSV(scanner.devices) }
                    .keyboardShortcut("e", modifiers: [.command, .shift])
                    .disabled(scanner.devices.isEmpty)
            }
        }
    }
}

/// SwiftUI can't remove whole menus, so Edit and Format are removed through AppKit.
final class AppDelegate: NSObject, NSApplicationDelegate {
    // ponytail: matches menu titles; a new localization needs its titles added here
    private let hidden: Set<String> = ["Edit", "Format", "Editar", "Formatar"]
    let updater = Updater()

    func applicationDidFinishLaunching(_ notification: Notification) {
        updater.checkInBackground()
    }

    func applicationWillUpdate(_ notification: Notification) {
        guard let menu = NSApp.mainMenu else { return }
        for item in menu.items where hidden.contains(item.title) {
            menu.removeItem(item)
        }
    }
}
