import AppKit
import Foundation
import Observation
import UniformTypeIdentifiers

@Observable
final class NetworkScanner {
    var range = ""
    private(set) var devices: [Device] = []
    private(set) var isScanning = false
    /// Without /dev/bpf access there are no MACs: macOS 27 hides the ARP table from third-party apps.
    private(set) var canReadMAC = Net.hasBPFAccess
    private var task: Task<Void, Never>?
    private let network = Net.localNetwork()

    private static let storageKey = "devices"

    init() {
        if let r = network.range { range = "\(Net.format(r.lowerBound)) - \(Net.format(r.upperBound))" }
        if let data = UserDefaults.standard.data(forKey: Self.storageKey),
           let saved = try? JSONDecoder().decode([Device].self, from: data) {
            devices = saved
        }
    }

    func enableMAC() {
        guard Net.installBPFAccess() else { return }
        canReadMAC = true
        start()
    }

    var isValidRange: Bool { Net.parseRange(range) != nil }

    func toggle() { isScanning ? stop() : start() }

    func start() {
        guard let ips = Net.parseRange(range) else { return }
        task?.cancel()
        isScanning = true
        task = Task {
            let found = await Net.discover(ips, on: network)
            guard !Task.isCancelled else { return }
            merge(found)

            await withTaskGroup(of: (UInt32, String?).self) { group in
                for device in devices where device.isOnline && device.name.isEmpty {
                    group.addTask { (device.ip, await Net.hostname(device.ip)) }
                }
                for await (ip, name) in group {
                    guard !Task.isCancelled else { break }
                    if let name, let i = devices.firstIndex(where: { $0.ip == ip }) { devices[i].name = name }
                }
            }
            if !Task.isCancelled {
                isScanning = false
                save()
            }
        }
    }

    func stop() {
        task?.cancel()
        isScanning = false
        save()
    }

    func remove(_ ids: Set<Device.ID>) {
        devices.removeAll { ids.contains($0.id) }
        save()
    }

    /// Merges a scan into the history (keyed by IP): missing devices go offline; returning ones keep their saved name/MAC.
    private func merge(_ found: [Device]) {
        var byIP = Dictionary(devices.map { ($0.ip, $0) }, uniquingKeysWith: { first, _ in first })
        for ip in byIP.keys { byIP[ip]?.isOnline = false }
        for var device in found {
            if network.ips.contains(device.ip) {
                device.name = String(localized: "This Mac")
            } else if let old = byIP[device.ip], device.mac.isEmpty || device.mac == old.mac {
                device.name = old.name
                if device.mac.isEmpty {
                    device.mac = old.mac
                    device.vendor = old.vendor
                }
            }
            byIP[device.ip] = device
        }
        devices = byIP.values.sorted { $0.ip < $1.ip }
    }

    private func save() {
        UserDefaults.standard.set(try? JSONEncoder().encode(devices), forKey: Self.storageKey)
    }

    /// Saves the given rows as CSV (the toolbar passes the filtered/sorted rows, the menu passes all of them).
    func exportCSV(_ rows: [Device]) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.nameFieldStringValue = String(localized: "devices.csv")
        guard panel.runModal() == .OK, let url = panel.url else { return }

        let header = ["Status", String(localized: "Name"), "IP", String(localized: "Vendor"), "MAC"]
        let lines = [header] + rows.map { [$0.isOnline ? "online" : "offline", $0.name, $0.address, $0.vendor, $0.mac] }
        let csv = lines
            .map { $0.map { "\"\($0.replacingOccurrences(of: "\"", with: "\"\""))\"" }.joined(separator: ",") }
            .joined(separator: "\n")
        do {
            try csv.write(to: url, atomically: true, encoding: .utf8)
        } catch {
            NSAlert(error: error).runModal()
        }
    }
}
