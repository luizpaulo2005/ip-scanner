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
    /// macOS 26 still shows it, so MACs come from the kernel table there.
    private(set) var canReadMAC = Net.hasBPFAccess || !Net.arpTable().isEmpty
    /// Installed by an older version: MACs still work, a reinstall brings the daemon's fixes.
    private(set) var isMACAccessOutdated = Net.isBPFDaemonOutdated
    private(set) var portScans: Set<Device.ID> = []
    private var task: Task<Void, Never>?
    private var network = Net.localNetwork()
    /// History from other networks: kept and saved, listed again when the Mac is back on that network.
    private var otherNetworks: [Device] = []
    /// The gateway's MAC: tells apart networks that share a subnet (192.168.1.0/24 at home and at work).
    /// nil until a scan finds it (no MACs without BPF on macOS 27): the subnet alone decides then.
    private var networkID: String?

    private static let storageKey = "devices"

    init() {
        resetRange()
        if let data = UserDefaults.standard.data(forKey: Self.storageKey),
           let saved = try? JSONDecoder().decode([Device].self, from: data) {
            show(saved)
        }
    }

    private func resetRange() {
        if let r = network.range { range = "\(Net.format(r.lowerBound)) - \(Net.format(r.upperBound))" }
    }

    /// Lists only the current network's devices from the whole history (one per IP, the table's ID).
    private func show(_ all: [Device]) {
        var listed: [UInt32: Device] = [:]
        otherNetworks = []
        for device in all {
            let belongs = network.contains(device.ip)
                && (networkID == nil || device.networkID == nil || device.networkID == networkID)
            if belongs && listed[device.ip] == nil { listed[device.ip] = device } else { otherNetworks.append(device) }
        }
        devices = listed.values.sorted { $0.ip < $1.ip }
    }

    func enableMAC() {
        guard Net.installBPFAccess() else { return }
        canReadMAC = true
        isMACAccessOutdated = false
        start()
    }

    var isValidRange: Bool { Net.parseRange(range) != nil }

    func toggle() { isScanning ? stop() : start() }

    func start() {
        // the Mac may have joined another network since the last scan (Wi-Fi switched with the app open)
        let current = Net.localNetwork()
        if !current.sameSubnet(as: network) {
            network = current
            networkID = nil
            show(devices + otherNetworks)
            resetRange()
        }
        guard let ips = Net.parseRange(range) else { return }
        task?.cancel()
        isScanning = true
        task = Task {
            let found = await Net.discover(ips, on: network)
            guard !Task.isCancelled else { return }
            // same subnet, another router: a different network (e.g. home → work, both on 192.168.1.0/24)
            if let gateway = network.gateway, let mac = found.first(where: { $0.ip == gateway })?.mac,
               !mac.isEmpty, mac != networkID {
                networkID = mac
                show(devices + otherNetworks)
            }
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

            await withTaskGroup(of: (UInt32, (open: [UInt16], services: [Service])).self) { group in
                for device in devices where device.isOnline {
                    // ports found by "Scan All Ports" are checked again on every search
                    let ports = Set(Net.commonPorts + (device.services ?? []).map(\.port))
                    group.addTask { (device.ip, await Net.services(device.ip, ports: Array(ports))) }
                }
                for await (ip, found) in group {
                    guard !Task.isCancelled else { break }
                    if let i = devices.firstIndex(where: { $0.ip == ip }) {
                        devices[i].openPorts = found.open
                        devices[i].services = found.services
                    }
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

    /// Full 1–65535 scan, for services moved to a port outside `Net.commonPorts`.
    func scanAllPorts(_ ip: UInt32) {
        portScans.insert(ip)
        Task {
            let found = await Net.services(ip, ports: Array(1...UInt16.max))
            portScans.remove(ip)
            if let i = devices.firstIndex(where: { $0.ip == ip }) {
                devices[i].openPorts = found.open
                devices[i].services = found.services
                save()
            }
        }
    }

    func setSSHUser(_ user: String, for ip: UInt32) {
        guard let i = devices.firstIndex(where: { $0.ip == ip }) else { return }
        devices[i].sshUser = user
        save()
    }

    func wake(_ device: Device) -> Bool {
        Net.wake(device.mac, broadcast: network.broadcast)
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
            device.isGateway = device.ip == network.gateway ? true : nil
            if network.ips.contains(device.ip) {
                device.name = String(localized: "This Mac")
            } else if let old = byIP[device.ip], device.mac.isEmpty || device.mac == old.mac {
                device.name = old.name
                device.services = old.services
                device.openPorts = old.openPorts
                device.sshUser = old.sshUser
                if device.mac.isEmpty {
                    device.mac = old.mac
                    device.vendor = old.vendor
                }
            }
            byIP[device.ip] = device
        }
        // history saved before networks were told apart gets the current one on its first scan here
        for ip in byIP.keys where byIP[ip]?.networkID == nil { byIP[ip]?.networkID = networkID }
        devices = byIP.values.sorted { $0.ip < $1.ip }
    }

    private func save() {
        UserDefaults.standard.set(try? JSONEncoder().encode(devices + otherNetworks), forKey: Self.storageKey)
    }

    /// Saves the given rows as CSV (the toolbar passes the filtered/sorted rows, the menu passes all of them).
    func exportCSV(_ rows: [Device]) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.nameFieldStringValue = String(localized: "devices.csv")
        guard panel.runModal() == .OK, let url = panel.url else { return }

        let header = ["Status", String(localized: "Name"), String(localized: "Type"), "IP", String(localized: "Vendor"), "MAC"]
        let lines = [header] + rows.map {
            [$0.isOnline ? "online" : "offline", $0.name, $0.kindTitle, $0.address, $0.vendor, $0.mac]
        }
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
