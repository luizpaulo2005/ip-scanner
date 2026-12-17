import Foundation
import Observation

@Observable
final class NetworkScanner {
    var range = ""
    private(set) var devices: [Device] = []
    private(set) var isScanning = false
    private var task: Task<Void, Never>?
    private let network = Net.localNetwork()

    init() {
        if let r = network.range { range = "\(Net.format(r.lowerBound)) - \(Net.format(r.upperBound))" }
    }

    /// Sem acesso ao /dev/bpf não há MAC: o macOS 27 esconde a tabela ARP de apps de terceiros.
    private(set) var canReadMAC = Net.hasBPFAccess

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
        devices = []
        isScanning = true
        task = Task {
            var found = await Net.discover(ips, on: network)
            guard !Task.isCancelled else { return }
            for i in found.indices where network.ips.contains(found[i].ip) { found[i].name = "Este Mac" }
            devices = found

            await withTaskGroup(of: (UInt32, String?).self) { group in
                for device in found where device.name.isEmpty {
                    group.addTask { (device.ip, await Net.hostname(device.ip)) }
                }
                for await (ip, name) in group {
                    guard !Task.isCancelled else { break }
                    if let name, let i = devices.firstIndex(where: { $0.ip == ip }) { devices[i].name = name }
                }
            }
            if !Task.isCancelled { isScanning = false }
        }
    }

    func stop() {
        task?.cancel()
        isScanning = false
    }
}
