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
                query.isEmpty || [device.name, device.kindTitle, device.address, device.vendor, device.mac]
                    .contains { $0.localizedCaseInsensitiveContains(query) }
            }
            .sorted(using: sortOrder)
    }

    var body: some View {
        Table(rows, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("Name", value: \.name) { device in
                Label {
                    Text(device.name.isEmpty ? "—" : device.name)
                        .foregroundStyle(device.name.isEmpty || !device.isOnline ? .secondary : .primary)
                } icon: {
                    Image(systemName: "circle.fill")
                        .font(.system(size: 7))
                        .foregroundStyle(device.isOnline ? .green : .secondary)
                }
                .help(status(of: device))
            }
            TableColumn("Type", value: \.kindTitle) { device in
                if let kind = device.kind {
                    Label(kind.title, systemImage: kind.symbol)
                        .help("Suggested from the vendor, name and open ports")
                }
            }
            .width(min: 110, ideal: 140)
            TableColumn("IP", value: \.ip) { Text($0.address).monospacedDigit() }
                .width(min: 100, ideal: 120)
            TableColumn("Vendor", value: \.vendor)
            TableColumn("MAC", value: \.mac) { Text($0.mac).monospaced() }
                .width(min: 130, ideal: 150)
        }
        .contextMenu(forSelectionType: Device.ID.self) { ids in
            if let device = scanner.devices.first(where: { ids.contains($0.id) }) {
                menu(for: device)
                Divider()
                Button("Remove from List", systemImage: "trash", role: .destructive) { scanner.remove(ids) }
            }
        }
        .overlay { emptyState }
        .searchable(text: $query, placement: .toolbar, prompt: "Search")
        .navigationTitle("IP Scanner")
        .navigationSubtitle(subtitle)
        .toolbar {
            ToolbarItem(placement: .principal) {
                TextField("IP Range", text: $scanner.range)
                    .frame(width: 240)
                    .onSubmit { scanner.start() }
            }
            if !scanner.canReadMAC {
                ToolbarItem(placement: .primaryAction) {
                    Button("Show MAC", systemImage: "lock.open", action: scanner.enableMAC)
                        .labelStyle(.titleAndIcon)
                        .help("Grants access to the network interface to read MAC and vendor. Asks for the administrator password once.")
                }
            } else if scanner.isMACAccessOutdated {
                ToolbarItem(placement: .primaryAction) {
                    Button("Update MAC Access", systemImage: "arrow.triangle.2.circlepath", action: scanner.enableMAC)
                        .labelStyle(.titleAndIcon)
                        .help("Updates the network interface access installed by an older version. Asks for the administrator password once.")
                }
            }
            ToolbarItem(placement: .primaryAction) {
                Button(scanner.isScanning ? "Stop Scan" : "Start Scan",
                       systemImage: scanner.isScanning ? "stop.fill" : "arrow.clockwise",
                       action: scanner.toggle)
                    .disabled(!scanner.isScanning && !scanner.isValidRange)
            }
            ToolbarItem(placement: .primaryAction) {
                Button("Export CSV", systemImage: "square.and.arrow.up") { scanner.exportCSV(rows) }
                    .disabled(scanner.devices.isEmpty)
            }
        }
        .task { scanner.start() }
    }

    private var subtitle: String {
        if scanner.isScanning { return String(localized: "Scanning…") }
        if !scanner.portScans.isEmpty { return String(localized: "Scanning ports…") }
        let online = scanner.devices.count { $0.isOnline }
        let count = String(localized: "\(online) online · \(scanner.devices.count - online) offline")
        return scanner.canReadMAC ? count : String(localized: "\(count) · MAC disabled")
    }

    private func status(of device: Device) -> String {
        guard !device.isOnline else { return "Online" }
        return String(localized: "Offline · last seen \(device.lastSeen.formatted(date: .abbreviated, time: .shortened))")
    }

    @ViewBuilder
    private var emptyState: some View {
        if rows.isEmpty {
            if scanner.isScanning {
                ProgressView("Scanning for devices…")
            } else if !query.isEmpty {
                ContentUnavailableView.search(text: query)
            } else {
                ContentUnavailableView("No Devices", systemImage: "network",
                                       description: Text("Check the IP range and click Start Scan."))
            }
        }
    }

    @ViewBuilder
    private func menu(for device: Device) -> some View {
        let ip = device.address
        // services found by the port scan; the default ports until the device has been scanned
        ForEach(device.services ?? Net.defaultServices, id: \.self) { service in
            Button(title(of: service), systemImage: icon(of: service.kind)) { open(service, on: device) }
        }
        if !device.mac.isEmpty {
            Button("Wake on LAN", systemImage: "power") { wake(device) }
        }
        Divider()
        Button("Scan All Ports", systemImage: "magnifyingglass") { scanner.scanAllPorts(device.ip) }
            .disabled(scanner.portScans.contains(device.ip))
        Divider()
        Button("Copy IP", systemImage: "doc.on.doc") { copy(ip) }
        if !device.mac.isEmpty {
            Button("Copy MAC", systemImage: "doc.on.doc") { copy(device.mac) }
        }
    }

    private func title(of service: Service) -> String {
        let name = switch service.kind {
        case .http: String(localized: "Open in Browser")
        case .https: String(localized: "Open with HTTPS")
        case .smb: String(localized: "File Sharing (SMB)")
        case .ssh: String(localized: "Terminal (SSH)")
        case .vnc: String(localized: "Screen Sharing")
        case .rdp: String(localized: "Remote Desktop (RDP)")
        }
        return service.port == service.kind.defaultPort ? name : "\(name) · \(service.port)"
    }

    private func icon(of kind: ServiceKind) -> String {
        switch kind {
        case .http: "safari"
        case .https: "lock"
        case .smb: "folder"
        case .ssh: "terminal"
        case .vnc: "rectangle.on.rectangle"
        case .rdp: "pc"
        }
    }

    private func open(_ service: Service, on device: Device) {
        let host = device.address + (service.port == service.kind.defaultPort ? "" : ":\(service.port)")
        switch service.kind {
        case .http: open("http://\(host)")
        case .https: open("https://\(host)")
        case .smb: open("smb://\(host)")
        case .ssh: openSSH(device, host: host)
        case .vnc: open("vnc://\(host)")
        case .rdp: openRDP(host)
        }
    }

    /// ssh://host alone logs in as this Mac's user, so ask for the remote one (remembered per device).
    private func openSSH(_ device: Device, host: String) {
        let alert = NSAlert()
        alert.messageText = String(localized: "SSH user for \(device.address)")
        alert.addButton(withTitle: String(localized: "Connect"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 240, height: 24))
        field.stringValue = device.sshUser ?? ""
        field.placeholderString = String(localized: "user")
        alert.accessoryView = field
        alert.window.initialFirstResponder = field
        guard alert.runModal() == .alertFirstButtonReturn else { return }

        let user = field.stringValue.trimmingCharacters(in: .whitespaces)
        // the name ends up in Terminal's ssh command line: plain account names only
        guard user.wholeMatch(of: #/[A-Za-z0-9._-]+/#) != nil else { return }
        scanner.setSSHUser(user, for: device.ip)
        open("ssh://\(user)@\(host)")
    }

    private func open(_ address: String) {
        if let url = URL(string: address) { openURL(url) }
    }

    /// rdp://full%20address=s:IP isn't a valid URL (URL(string:) returns nil);
    /// a temporary .rdp file opens straight in Windows App, which owns that file type.
    private func openRDP(_ host: String) {
        let name = host.replacingOccurrences(of: ":", with: "_")
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("\(name).rdp")
        guard (try? "full address:s:\(host)\n".write(to: file, atomically: true, encoding: .utf8)) != nil else { return }
        NSWorkspace.shared.open(file)
    }

    private func wake(_ device: Device) {
        guard !scanner.wake(device) else { return }
        let alert = NSAlert()
        alert.messageText = String(localized: "Couldn't send the Wake-on-LAN packet.")
        alert.runModal()
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

#Preview {
    ContentView(scanner: NetworkScanner())
}
