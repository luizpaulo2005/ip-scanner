import Foundation

nonisolated enum ServiceKind: Int, Codable, Sendable, CaseIterable {
    case http, https, smb, ssh, vnc, rdp

    var defaultPort: UInt16 {
        switch self {
        case .http: 80
        case .https: 443
        case .smb: 445
        case .ssh: 22
        case .vnc: 5900
        case .rdp: 3389
        }
    }
}

nonisolated struct Service: Codable, Sendable, Hashable {
    let kind: ServiceKind
    let port: UInt16
}

/// Finds which ports a device's services really listen on (SSH, VNC, RDP… are often moved off their default port).
/// Open ports come from non-blocking TCP connects; each one is identified by its banner or by a probe.
nonisolated extension Net {
    static let defaultServices = ServiceKind.allCases.map { Service(kind: $0, port: $0.defaultPort) }

    // ponytail: the quick scan after each search only tries these; anything else needs "Scan All Ports"
    static let commonPorts: [UInt16] = [22, 80, 443, 445, 3389, 5900,
                                        2222, 22222, 2022, 81, 8000, 8008, 8080, 8081, 8443, 8888, 3390, 5901, 5902]
            + hintPorts

    /// Ports that only hint at the device type (DNS on routers, RTSP on cameras, printing, iPhone sync, Chromecast):
    /// scanned, but never offered as a service.
    static let hintPorts: [UInt16] = [53, 554, 37777, 34567, 9100, 515, 631, 62078, 8009]

    /// Returns every open port, and the services identified among them.
    static func services(_ ip: UInt32, ports: [UInt16]) async -> (open: [UInt16], services: [Service]) {
        let open = await offMain { openPorts(ip, ports) }.sorted()
        let services = await withTaskGroup(of: Service?.self) { group in
            for port in open where !hintPorts.contains(port) {
                group.addTask { await offMain { identify(ip, port).map { Service(kind: $0, port: port) } } }
            }
            var found: [Service] = []
            for await service in group {
                if let service { found.append(service) }
            }
            return found.sorted { ($0.kind.rawValue, $0.port) < ($1.kind.rawValue, $1.port) }
        }
        return (open, services)
    }

    /// Connects to up to 2000 ports at a time and returns the ones that accepted.
    private static func openPorts(_ ip: UInt32, _ ports: [UInt16], timeout: TimeInterval = 0.4) -> [UInt16] {
        _ = raisedFileLimit
        var open: [UInt16] = []
        for start in stride(from: 0, to: ports.count, by: 2000) {
            var fds: [pollfd] = []
            var portOf: [Int32: UInt16] = [:]
            for port in ports[start..<min(start + 2000, ports.count)] {
                guard let fd = startConnect(ip, port) else { continue }
                fds.append(pollfd(fd: fd, events: Int16(POLLOUT), revents: 0))
                portOf[fd] = port
            }
            let deadline = Date().addingTimeInterval(timeout)
            while !fds.isEmpty {
                let left = Int32(deadline.timeIntervalSinceNow * 1000)
                guard left > 0, poll(&fds, nfds_t(fds.count), left) > 0 else { break }
                fds.removeAll { entry in
                    guard entry.revents != 0 else { return false }
                    if connected(entry.fd), let port = portOf[entry.fd] { open.append(port) }
                    close(entry.fd)
                    return true
                }
            }
            fds.forEach { close($0.fd) }
        }
        return open
    }

    private static func identify(_ ip: UInt32, _ port: UInt16) -> ServiceKind? {
        // SSH and VNC servers speak first
        if let banner = exchange(ip, port, wait: 0.4) {
            if banner.starts(with: Array("SSH-".utf8)) { return .ssh }
            if banner.starts(with: Array("RFB ".utf8)) { return .vnc }
            return nil
        }
        // RDP first: Windows RDP also answers a bare TLS ClientHello, so the TLS probe would call it HTTPS
        if let reply = exchange(ip, port, send: rdpRequest), reply.starts(with: [3, 0]) { return .rdp }
        if let reply = exchange(ip, port, send: tlsHello), reply.count > 1, [0x15, 0x16].contains(reply[0]), reply[1] == 3 {
            return .https
        }
        if let reply = exchange(ip, port, send: Array("HEAD / HTTP/1.0\r\n\r\n".utf8)), reply.starts(with: Array("HTTP/".utf8)) {
            return .http
        }
        // no probe matched (SMB, or a server that stayed silent): trust the default port
        return ServiceKind.allCases.first { $0.defaultPort == port }
    }

    /// TLS ClientHello: any TLS server answers with a handshake or alert record (0x16/0x15, 0x03).
    private static let tlsHello: [UInt8] = {
        let body: [UInt8] = [3, 3] + [UInt8](repeating: 0, count: 32)
            + [0, 0, 10, 0xC0, 0x2F, 0xC0, 0x30, 0xC0, 0x2B, 0xC0, 0x2C, 0, 0x9C, 1, 0, 0, 0]
        let handshake = [1, 0, 0, UInt8(body.count)] + body
        return [0x16, 3, 1, 0, UInt8(handshake.count)] + handshake
    }()

    /// RDP X.224 Connection Request; the server answers with a TPKT header (0x03 0x00).
    private static let rdpRequest: [UInt8] = [3, 0, 0, 19, 14, 0xE0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0]

    /// Connects, optionally sends a probe, and returns the first bytes the server sends back.
    private static func exchange(_ ip: UInt32, _ port: UInt16, send packet: [UInt8]? = nil, wait: TimeInterval = 1) -> [UInt8]? {
        guard let fd = startConnect(ip, port) else { return nil }
        defer { close(fd) }
        var entry = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        guard poll(&entry, 1, 500) > 0, connected(fd) else { return nil }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK)

        var timeout = timeval(tv_sec: Int(wait), tv_usec: Int32((wait - wait.rounded(.down)) * 1_000_000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        if let packet, send(fd, packet, packet.count, 0) != packet.count { return nil }
        var buffer = [UInt8](repeating: 0, count: 256)
        let count = recv(fd, &buffer, buffer.count, 0)
        return count > 0 ? Array(buffer.prefix(count)) : nil
    }

    /// Non-blocking connect; the socket is ready once poll() reports it writable.
    private static func startConnect(_ ip: UInt32, _ port: UInt16) -> Int32? {
        let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return nil }
        var on: Int32 = 1
        // a peer closing mid-probe must not kill the app with SIGPIPE
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(fd, F_SETFL, O_NONBLOCK)
        guard withSockaddr(ip, port: port, { connect(fd, $0, $1) }) == 0 || errno == EINPROGRESS else {
            close(fd)
            return nil
        }
        return fd
    }

    private static func connected(_ fd: Int32) -> Bool {
        var error: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        return getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0 && error == 0
    }

    /// Apps start with a 256 file limit; a scan keeps ~2000 sockets open at once.
    private static let raisedFileLimit: Void = {
        var limit = rlimit()
        getrlimit(RLIMIT_NOFILE, &limit)
        limit.rlim_cur = min(limit.rlim_max, 10240)
        setrlimit(RLIMIT_NOFILE, &limit)
    }()
}
