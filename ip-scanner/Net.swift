import Foundation
import Playgrounds
import SystemConfiguration

nonisolated struct Device: Identifiable, Codable, Sendable {
    let ip: UInt32
    var mac = ""
    var vendor = ""
    var name = ""
    var isOnline = true
    var lastSeen = Date()
    /// nil until the first port scan; optional so history saved by older versions still decodes
    var services: [Service]?
    var openPorts: [UInt16]?
    var isGateway: Bool?
    var sshUser: String?
    /// MAC of the gateway of the network it was seen on (see NetworkScanner.networkID)
    var networkID: String?

    var id: UInt32 { ip }
    var address: String { Net.format(ip) }
    var kind: DeviceKind? {
        DeviceKind.guess(name: name, vendor: vendor, gateway: isGateway == true,
                         ports: Set((openPorts ?? []) + (services ?? []).map(\.port)))
    }
    var kindTitle: String { kind?.title ?? "" }
}

nonisolated struct LocalNetwork: Sendable {
    var ips: Set<UInt32> = []
    var interface = ""
    var ip: UInt32 = 0
    var range: ClosedRange<UInt32>?
    var gateway: UInt32?
    var broadcast: UInt32?
    /// The interface's real netmask (0 when offline: every IP then "belongs", so the whole history shows)
    var mask: UInt32 = 0

    // subnet only: NetworkScanner splits networks sharing a subnet by the gateway's MAC
    func contains(_ other: UInt32) -> Bool { other & mask == ip & mask }
    func sameSubnet(as other: LocalNetwork) -> Bool { mask == other.mask && contains(other.ip) }
}

nonisolated enum Net {
    // ponytail: 4096 IPs per scan (/20); raising it needs batched pings
    static let maxHosts: UInt32 = 4096

    static func format(_ ip: UInt32) -> String {
        "\(ip >> 24).\(ip >> 16 & 255).\(ip >> 8 & 255).\(ip & 255)"
    }

    static func parse(_ text: String) -> UInt32? {
        let octets = text.split(separator: ".", omittingEmptySubsequences: false).compactMap { UInt8($0) }
        guard octets.count == 4 else { return nil }
        return octets.reduce(0) { $0 << 8 | UInt32($1) }
    }

    /// Accepts "192.168.1.1 - 192.168.1.254", "192.168.1.1-254" or a single IP.
    static func parseRange(_ text: String) -> ClosedRange<UInt32>? {
        let parts = text.split(separator: "-").map { $0.trimmingCharacters(in: .whitespaces) }
        guard (1...2).contains(parts.count), let start = parse(parts[0]) else { return nil }
        var endText = parts[parts.count - 1]
        if !endText.contains(".") {
            endText = parts[0].split(separator: ".").dropLast().joined(separator: ".") + "." + endText
        }
        guard let end = parse(endText), start <= end, end - start < maxHosts else { return nil }
        return start...end
    }

    /// This Mac's IPs (Wi-Fi, Ethernet…) and the range of the first active en* interface.
    static func localNetwork() -> LocalNetwork {
        var network = LocalNetwork()
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return network }
        defer { freeifaddrs(list) }

        for ifa in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let flags = Int32(ifa.pointee.ifa_flags)
            guard String(cString: ifa.pointee.ifa_name).hasPrefix("en"),
                  flags & (IFF_UP | IFF_RUNNING) == (IFF_UP | IFF_RUNNING),
                  let addr = ifa.pointee.ifa_addr, addr.pointee.sa_family == sa_family_t(AF_INET),
                  let netmask = ifa.pointee.ifa_netmask else { continue }

            let ip = ipv4(addr)
            network.ips.insert(ip)
            let realMask = ipv4(netmask)
            var mask = realMask
            // ponytail: networks larger than /22 fall back to the IP's own /24; the user can edit the range
            if mask.nonzeroBitCount < 22 { mask = 0xFFFF_FF00 }
            guard network.range == nil, mask.nonzeroBitCount <= 30 else { continue }
            network.broadcast = ip | ~realMask
            network.mask = realMask
            let base = ip & mask
            network.range = (base + 1)...(base | ~mask) - 1
            network.interface = String(cString: ifa.pointee.ifa_name)
            network.ip = ip
        }
        network.gateway = defaultGateway()
        return network
    }

    /// The default route's router, from the system network state.
    private static func defaultGateway() -> UInt32? {
        let state = SCDynamicStoreCopyValue(nil, "State:/Network/Global/IPv4" as CFString) as? [String: Any]
        return (state?["Router"] as? String).flatMap(parse)
    }

    /// Ping + ARP scan (BPF) in parallel. Without BPF access, falls back to the kernel ARP table.
    static func discover(_ range: ClosedRange<UInt32>, on network: LocalNetwork) async -> [Device] {
        // a second ping round catches power-saving devices (phones) that answer late
        async let pinged = offMain { ping(range).union(ping(range)) }
        async let arped = offMain { arpScan(Array(range), on: network) }
        let (alive, scanned) = await (pinged, arped)
        // without BPF, read the kernel table only after the pings have filled it
        var macs = (scanned ?? arpTable()).filter { range.contains($0.key) }
        // retry: devices that answered ping after the ARP scan had finished
        let missing = alive.filter { macs[$0] == nil }.sorted()
        if !missing.isEmpty, let late = await offMain({ arpScan(missing, on: network) }) {
            macs.merge(late) { current, _ in current }
        }
        return alive.union(macs.keys).sorted().map { ip in
            let mac = macs[ip] ?? ""
            return Device(ip: ip, mac: mac, vendor: vendor(mac))
        }
    }

    static func macString(_ bytes: some Collection<UInt8>) -> String {
        bytes.map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    /// Device name: Bonjour (Apple, printers, Linux) → NetBIOS (Windows) → reverse DNS.
    static func hostname(_ ip: UInt32) async -> String? {
        await offMain { mdnsName(ip) ?? netbiosName(ip) ?? reverseDNS(ip) }
    }

    private static func reverseDNS(_ ip: UInt32) -> String? {
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let result = withSockaddr(ip) { getnameinfo($0, $1, &host, socklen_t(host.count), nil, 0, NI_NAMEREQD) }
        return result == 0 ? String(cString: host) : nil
    }

    /// PTR query sent straight to the device's mDNS port (5353).
    private static func mdnsName(_ ip: UInt32) -> String? {
        let labels = [ip & 255, ip >> 8 & 255, ip >> 16 & 255, ip >> 24].map(String.init) + ["in-addr", "arpa"]
        var packet: [UInt8] = [0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in labels { packet += [UInt8(label.utf8.count)] + Array(label.utf8) }
        packet += [0, 0, 12, 0, 1]

        guard let reply = udpQuery(ip, port: 5353, packet), reply.count > 12,
              Int(reply[6]) << 8 | Int(reply[7]) > 0 else { return nil }
        var offset = 12
        for _ in 0..<(Int(reply[4]) << 8 | Int(reply[5])) { offset = skipName(reply, offset) + 4 }
        offset = skipName(reply, offset)
        guard offset + 10 <= reply.count, reply[offset] == 0, reply[offset + 1] == 12,
              let name = readName(reply, offset + 10), !name.isEmpty else { return nil }
        return name.hasSuffix(".local") ? String(name.dropLast(6)) : name
    }

    /// NetBIOS node status (port 137): returns the Windows/Samba computer name.
    private static func netbiosName(_ ip: UInt32) -> String? {
        var packet: [UInt8] = [0x13, 0x37, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, 0x43, 0x4B]
        packet += [UInt8](repeating: 0x41, count: 30) + [0, 0, 0x21, 0, 1]

        guard let reply = udpQuery(ip, port: 137, packet), reply.count > 12 else { return nil }
        let start = skipName(reply, 12) + 10
        guard start < reply.count else { return nil }
        for i in 0..<Int(reply[start]) {
            let entry = start + 1 + i * 18
            guard entry + 18 <= reply.count else { break }
            if reply[entry + 15] == 0, reply[entry + 16] & 0x80 == 0 {
                let name = String(decoding: reply[entry..<entry + 15], as: UTF8.self).trimmingCharacters(in: .whitespaces)
                return name.isEmpty ? nil : name
            }
        }
        return nil
    }

    private static func udpQuery(_ ip: UInt32, port: UInt16, _ packet: [UInt8]) -> [UInt8]? {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var timeout = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        guard withSockaddr(ip, port: port, { sendto(fd, packet, packet.count, 0, $0, $1) }) > 0 else { return nil }
        var buffer = [UInt8](repeating: 0, count: 1500)
        let count = recv(fd, &buffer, buffer.count, 0)
        return count > 0 ? Array(buffer.prefix(count)) : nil
    }

    /// Reads a DNS name, following compression pointers.
    static func readName(_ data: [UInt8], _ start: Int) -> String? {
        var labels: [String] = []
        var offset = start
        var jumps = 0
        while offset < data.count {
            let length = Int(data[offset])
            if length == 0 { return labels.joined(separator: ".") }
            if length & 0xC0 == 0xC0 {
                guard offset + 1 < data.count, jumps < 16 else { return nil }
                offset = (length & 0x3F) << 8 | Int(data[offset + 1])
                jumps += 1
                continue
            }
            guard offset + 1 + length <= data.count else { return nil }
            labels.append(String(decoding: data[offset + 1..<offset + 1 + length], as: UTF8.self))
            offset += 1 + length
        }
        return nil
    }

    private static func skipName(_ data: [UInt8], _ start: Int) -> Int {
        var offset = start
        while offset < data.count {
            let length = Int(data[offset])
            if length == 0 { return offset + 1 }
            if length & 0xC0 == 0xC0 { return offset + 2 }
            offset += 1 + length
        }
        return offset
    }

    static func vendor(_ mac: String) -> String {
        let hex = mac.replacingOccurrences(of: ":", with: "")
        guard hex.count == 12, let first = UInt8(hex.prefix(2), radix: 16) else { return "" }
        if first & 0x02 != 0 { return String(localized: "Private MAC") }
        return vendors[String(hex.prefix(6))] ?? ""
    }

    private static let vendors: [String: String] = {
        guard let url = Bundle.main.url(forResource: "oui", withExtension: "tsv"),
              let text = try? String(contentsOf: url, encoding: .utf8) else { return [:] }
        var table: [String: String] = [:]
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: "\t", maxSplits: 1)
            if parts.count == 2 { table[String(parts[0])] = String(parts[1]) }
        }
        return table
    }()

    /// Sends an ICMP echo to every IP and returns the ones that replied.
    private static func ping(_ range: ClosedRange<UInt32>, wait: TimeInterval = 1) -> Set<UInt32> {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        guard fd >= 0 else { return [] }
        defer { close(fd) }

        var packet: [UInt8] = [8, 0, 0, 0, 0x49, 0x50, 0, 0]
        for ip in range {
            packet[2] = 0
            packet[3] = 0
            packet[6] = UInt8(truncatingIfNeeded: ip >> 8)
            packet[7] = UInt8(truncatingIfNeeded: ip)
            let sum = checksum(packet)
            packet[2] = UInt8(sum >> 8)
            packet[3] = UInt8(sum & 0xFF)
            _ = withSockaddr(ip) { sendto(fd, packet, packet.count, 0, $0, $1) }
            usleep(200)
        }

        var timeout = timeval(tv_sec: 0, tv_usec: 100_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var alive = Set<UInt32>()
        var buffer = [UInt8](repeating: 0, count: 1500)
        let deadline = Date().addingTimeInterval(wait)
        while Date() < deadline {
            var from = sockaddr_in()
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let count = withUnsafeMutablePointer(to: &from) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(fd, &buffer, buffer.count, 0, $0, &length) }
            }
            guard count > 0 else { continue }
            // on macOS the reply arrives with the IPv4 header in front
            let offset = buffer[0] >> 4 == 4 ? Int(buffer[0] & 0x0F) * 4 : 0
            let ip = UInt32(bigEndian: from.sin_addr.s_addr)
            if count > offset, buffer[offset] == 0, range.contains(ip) { alive.insert(ip) }
        }
        return alive
    }

    /// Fallback without BPF: the kernel ARP table (IP → MAC). On macOS 27 it comes back empty for apps without the entitlement.
    static func arpTable() -> [UInt32: String] {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, AF_INET, NET_RT_FLAGS, RTF_LLINFO]
        var size = 0
        guard sysctl(&mib, 6, nil, &size, nil, 0) == 0, size > 0 else { return [:] }
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 6, &buffer, &size, nil, 0) == 0 else { return [:] }

        // each message: rt_msghdr + sockaddr_in (IP) + sockaddr_dl (MAC)
        let headerSize = MemoryLayout<rt_msghdr>.size
        var table: [UInt32: String] = [:]
        var offset = 0
        while offset + headerSize < size {
            let length = Int(buffer[offset]) | Int(buffer[offset + 1]) << 8
            guard length > 0 else { break }
            let inet = offset + headerSize
            let inetLength = Int(buffer[inet])
            let link = inet + (inetLength > 0 ? 1 + ((inetLength - 1) | 3) : 4)
            if link + 8 <= offset + length {
                let ip = buffer[inet + 4..<inet + 8].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
                let mac = link + 8 + Int(buffer[link + 5])
                if buffer[link + 6] == 6, mac + 6 <= offset + length {
                    table[ip] = macString(buffer[mac..<mac + 6])
                }
            }
            offset += length
        }
        return table
    }

    private static func checksum(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        for i in stride(from: 0, to: bytes.count, by: 2) {
            sum += UInt32(bytes[i]) << 8 | UInt32(i + 1 < bytes.count ? bytes[i + 1] : 0)
        }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        return ~UInt16(sum)
    }

    private static func ipv4(_ sa: UnsafeMutablePointer<sockaddr>) -> UInt32 {
        sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
    }

    static func withSockaddr<T>(_ ip: UInt32, port: UInt16 = 0, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = ip.bigEndian
        return withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
    }

    /// Wake-on-LAN magic packet: six 0xFF bytes, then the MAC 16 times.
    static func magicPacket(_ mac: String) -> [UInt8]? {
        let bytes = mac.split(separator: ":").compactMap { UInt8($0, radix: 16) }
        guard bytes.count == 6 else { return nil }
        return [UInt8](repeating: 0xFF, count: 6) + Array(repeatElement(bytes, count: 16).joined())
    }

    /// Broadcasts the magic packet on UDP 9, to the subnet and to 255.255.255.255.
    static func wake(_ mac: String, broadcast: UInt32?) -> Bool {
        guard let packet = magicPacket(mac) else { return false }
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, socklen_t(MemoryLayout<Int32>.size))
        let targets = Set([broadcast, 0xFFFF_FFFF].compactMap { $0 })
        return targets.map { ip in withSockaddr(ip, port: 9) { sendto(fd, packet, packet.count, 0, $0, $1) } }
            .contains { $0 == packet.count }
    }

    /// Blocking network calls run on GCD, outside the Swift Concurrency thread pool.
    static func offMain<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
        await withCheckedContinuation { continuation in
            DispatchQueue.global().async { continuation.resume(returning: work()) }
        }
    }
}

#Playground {
    assert(Net.parse("192.168.1.10") == 0xC0A8_010A)
    assert(Net.parse("192.168.1.256") == nil)
    assert(Net.parse("192.168.1") == nil)
    assert(Net.format(0xC0A8_010A) == "192.168.1.10")
    assert(Net.parseRange("192.168.1.1-254") == 0xC0A8_0101...0xC0A8_01FE)
    assert(Net.parseRange("192.168.1.1 - 192.168.1.254") == 0xC0A8_0101...0xC0A8_01FE)
    let home = LocalNetwork(ip: 0xC0A8_010A, mask: 0xFFFF_FF00)
    assert(home.contains(0xC0A8_0101) && !home.contains(0x0A0A_0001))
    assert(!home.sameSubnet(as: LocalNetwork(ip: 0x0A0A_0005, mask: 0xFFFF_FF00)))
    assert(home.sameSubnet(as: LocalNetwork(ip: 0xC0A8_0163, mask: 0xFFFF_FF00)))
    assert(Net.parseRange("192.168.1.9") == 0xC0A8_0109...0xC0A8_0109)
    assert(Net.parseRange("192.168.1.9-1") == nil)
    assert(Net.parseRange("10.0.0.1-10.1.0.1") == nil)
    assert(Net.vendor("AA:BB:CC:00:00:01") == String(localized: "Private MAC"))
    assert(Net.readName([3, 97, 98, 99, 0, 0xC0, 0], 5) == "abc")
    let magic = Net.magicPacket("0a:1B:2c:3D:4e:5F")!
    assert(magic.count == 102 && magic.prefix(6).allSatisfy { $0 == 0xFF })
    assert(Array(magic[96...]) == [0x0A, 0x1B, 0x2C, 0x3D, 0x4E, 0x5F])
    assert(Net.magicPacket("") == nil && Net.magicPacket("0a:1b:2c") == nil)
}
