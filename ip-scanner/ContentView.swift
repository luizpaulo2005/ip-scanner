import AppKit
import SwiftUI

struct ContentView: View {
    @Bindable var scanner: NetworkScanner
    @State private var selection = Set<Device.ID>()
    @State private var sortOrder = [KeyPathComparator(\Device.ip)]
    @State private var query = ""
    @Environment(\.openURL) private var openURL

    private var rows: [Device] {
        scanner.devices
            .filter { device in
                query.isEmpty || [device.name, device.address, device.vendor, device.mac]
                    .contains { $0.localizedCaseInsensitiveContains(query) }
            }
            .sorted(using: sortOrder)
    }

    var body: some View {
        Table(rows, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("Nome", value: \.name) { device in
                Label {
                    Text(device.name.isEmpty ? "—" : device.name)
                        .foregroundStyle(device.name.isEmpty || !device.isOnline ? .secondary : .primary)
                } icon: {
                    Image(systemName: "circle.fill")
                        .font(.system(size: 7))
                        .foregroundStyle(device.isOnline ? .green : .secondary)
                }
                .help(device.isOnline ? "Online" : "Offline · visto em \(device.lastSeen.formatted(date: .abbreviated, time: .shortened))")
            }
            TableColumn("IP", value: \.ip) { Text($0.address).monospacedDigit() }
                .width(min: 100, ideal: 120)
            TableColumn("Fabricante", value: \.vendor)
            TableColumn("MAC", value: \.mac) { Text($0.mac).monospaced() }
                .width(min: 130, ideal: 150)
        }
        .contextMenu(forSelectionType: Device.ID.self) { ids in
            if let device = scanner.devices.first(where: { ids.contains($0.id) }) {
                menu(for: device)
                Divider()
                Button("Remover da lista", systemImage: "trash", role: .destructive) { scanner.remove(ids) }
            }
        }
        .overlay { emptyState }
        .searchable(text: $query, placement: .toolbar, prompt: "Buscar")
        .navigationTitle("IP Scanner")
        .navigationSubtitle(subtitle)
        .toolbar {
            ToolbarItem(placement: .principal) {
                TextField("Faixa de IP", text: $scanner.range)
                    .frame(width: 240)
                    .onSubmit { scanner.start() }
            }
            if !scanner.canReadMAC {
                ToolbarItem(placement: .primaryAction) {
                    Button("Mostrar MAC", systemImage: "lock.open", action: scanner.enableMAC)
                        .labelStyle(.titleAndIcon)
                        .help("Libera o acesso à placa de rede para ler MAC e fabricante. Pede a senha de administrador uma vez.")
                }
            }
            ToolbarItem(placement: .primaryAction) {
                Button(scanner.isScanning ? "Parar" : "Escanear",
                       systemImage: scanner.isScanning ? "stop.fill" : "arrow.clockwise",
                       action: scanner.toggle)
                    .disabled(!scanner.isScanning && !scanner.isValidRange)
            }
            ToolbarItem(placement: .primaryAction) {
                Button("Exportar CSV", systemImage: "square.and.arrow.up") { scanner.exportCSV(rows) }
                    .disabled(scanner.devices.isEmpty)
            }
        }
        .task { scanner.start() }
    }

    private var subtitle: String {
        if scanner.isScanning { return "Procurando…" }
        let online = scanner.devices.count { $0.isOnline }
        let count = "\(online) online · \(scanner.devices.count - online) offline"
        return scanner.canReadMAC ? count : count + " · MAC desativado"
    }

    @ViewBuilder
    private var emptyState: some View {
        if rows.isEmpty {
            if scanner.isScanning {
                ProgressView("Procurando dispositivos…")
            } else if !query.isEmpty {
                ContentUnavailableView.search(text: query)
            } else {
                ContentUnavailableView("Nenhum dispositivo", systemImage: "network",
                                       description: Text("Confira a faixa de IP e clique em Escanear."))
            }
        }
    }

    @ViewBuilder
    private func menu(for device: Device) -> some View {
        let ip = device.address
        Button("Abrir no navegador", systemImage: "safari") { open("http://\(ip)") }
        Button("Abrir com HTTPS", systemImage: "lock") { open("https://\(ip)") }
        Button("Compartilhamentos (SMB)", systemImage: "folder") { open("smb://\(ip)") }
        Button("Terminal (SSH)", systemImage: "terminal") { open("ssh://\(ip)") }
        Button("Compartilhamento de Tela", systemImage: "rectangle.on.rectangle") { open("vnc://\(ip)") }
        Button("Área de Trabalho Remota (RDP)", systemImage: "pc") { openRDP(ip) }
        Divider()
        Button("Copiar IP", systemImage: "doc.on.doc") { copy(ip) }
        if !device.mac.isEmpty {
            Button("Copiar MAC", systemImage: "doc.on.doc") { copy(device.mac) }
        }
    }

    private func open(_ address: String) {
        if let url = URL(string: address) { openURL(url) }
    }

    /// O link rdp://full%20address=s:IP não é um URL válido (URL(string:) devolve nil);
    /// um arquivo .rdp temporário abre direto no Windows App, que é o dono desse formato.
    private func openRDP(_ ip: String) {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("\(ip).rdp")
        guard (try? "full address:s:\(ip)\n".write(to: file, atomically: true, encoding: .utf8)) != nil else { return }
        NSWorkspace.shared.open(file)
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

}

#Preview {
    ContentView(scanner: NetworkScanner())
}
