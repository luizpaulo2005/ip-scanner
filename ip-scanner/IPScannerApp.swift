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
            // File e View ficam só com os itens de janela (Fechar, Tela Cheia)
            CommandGroup(replacing: .newItem) {}
            CommandGroup(replacing: .importExport) {}
            CommandGroup(replacing: .printItem) {}
            CommandGroup(replacing: .toolbar) {}
            CommandGroup(replacing: .sidebar) {}

            CommandMenu("Varredura") {
                Button("Escanear") { scanner.start() }
                    .keyboardShortcut("r")
                    .disabled(scanner.isScanning || !scanner.isValidRange)
                Button("Parar") { scanner.stop() }
                    .keyboardShortcut(".")
                    .disabled(!scanner.isScanning)
                Divider()
                Button("Exportar CSV…") { scanner.exportCSV(scanner.devices) }
                    .keyboardShortcut("e", modifiers: [.command, .shift])
                    .disabled(scanner.devices.isEmpty)
            }
        }
    }
}

/// O SwiftUI não remove menus inteiros: Editar, Formatar e Ajuda saem direto pelo AppKit.
final class AppDelegate: NSObject, NSApplicationDelegate {
    // ponytail: casa pelo título (pt-BR e inglês, caso o sistema use outro idioma); outro idioma exige incluir o título aqui
    private let hidden: Set<String> = ["Editar", "Formatar", "Ajuda", "Edit", "Format", "Help"]

    func applicationWillUpdate(_ notification: Notification) {
        guard let menu = NSApp.mainMenu else { return }
        for item in menu.items where hidden.contains(item.title) {
            menu.removeItem(item)
        }
    }
}
