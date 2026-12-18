import Foundation
import SystemConfiguration

/// Custom ARP scan over BPF: the app sends the ARP requests and captures the replies on the interface itself.
/// It doesn't depend on the kernel ARP table, which macOS 27 hides from apps without the entitlement.
/// Needs read/write on /dev/bpf*, granted once by `installBPFAccess()`; without access it returns nil.
nonisolated extension Net {
    // values from <net/bpf.h> (Swift doesn't import the _IOW/_IOR macros)
    private static let biocGetBufferLength: UInt = 0x4004_4266
    private static let biocSetBufferLength: UInt = 0xC004_4266
    private static let biocSetInterface: UInt = 0x8020_426C
    private static let biocImmediate: UInt = 0x8004_4270
    private static let biocReadTimeout: UInt = 0x8010_426D
    private static let biocHeaderComplete: UInt = 0x8004_4275
    private static let biocSetFilter: UInt = 0x8010_4267

    private static let daemonLabel = "com.luizp.ipscanner.bpf"

    /// The app can open /dev/bpf (MAC and vendor will show up).
    static var hasBPFAccess: Bool { access("/dev/bpf0", R_OK | W_OK) == 0 }

    private static let daemonPath = "/Library/LaunchDaemons/\(daemonLabel).plist"
    private static let daemonScript = "dscl . -read /Groups/access_bpf &gt;/dev/null 2&gt;&amp;1 &amp;&amp; exit 0; "
        + "i=0; while [ $i -lt 256 ]; do : &lt; /dev/bpf$i; i=$((i+1)); done 2&gt;/dev/null; chgrp admin /dev/bpf*; chmod g+rw /dev/bpf*"
    private static let daemonPlist = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0"><dict>
        <key>Label</key><string>\(daemonLabel)</string>
        <key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string><string>\(daemonScript)</string></array>
        <key>RunAtLoad</key><true/>
        </dict></plist>
        """

    /// An older version of this app installed a daemon with a different script: reinstalling brings the fixes.
    static var isBPFDaemonOutdated: Bool {
        guard let installed = try? String(contentsOfFile: daemonPath, encoding: .utf8) else { return false }
        return installed != daemonPlist
    }

    /// Installs a LaunchDaemon (like Wireshark's ChmodBPF) that, on every boot, creates /dev/bpf0–255
    /// and grants read/write to the admin group. Asks for the administrator password once.
    /// Steps aside when Wireshark's ChmodBPF (group access_bpf) is installed, so the two don't fight over the group.
    /// To undo: sudo launchctl bootout system/com.luizp.ipscanner.bpf
    ///          sudo rm /Library/LaunchDaemons/com.luizp.ipscanner.bpf.plist
    @MainActor
    static func installBPFAccess() -> Bool {
        let temp = FileManager.default.temporaryDirectory.appendingPathComponent("\(daemonLabel).plist")
        guard (try? daemonPlist.write(to: temp, atomically: true, encoding: .utf8)) != nil else { return false }

        let target = daemonPath
        let command = "cp '\(temp.path)' \(target) && chown root:wheel \(target) && chmod 644 \(target)"
            + " && (launchctl bootout system/\(daemonLabel) 2>/dev/null; launchctl bootstrap system \(target)) && sleep 1"
        var error: NSDictionary?
        NSAppleScript(source: "do shell script \"\(command)\" with administrator privileges")?.executeAndReturnError(&error)
        return error == nil && hasBPFAccess
    }

    static func arpScan(_ targets: [UInt32], on network: LocalNetwork) -> [UInt32: String]? {
        guard let mac = interfaceMAC(network.interface), let fd = openBPF(network.interface) else { return nil }
        defer { close(fd) }

        var length: UInt32 = 0
        guard ioctl(fd, biocGetBufferLength, &length) == 0, length > 0 else { return nil }
        var buffer = [UInt8](repeating: 0, count: Int(length))
        let wanted = Set(targets)
        var table: [UInt32: String] = [:]
        if wanted.contains(network.ip) { table[network.ip] = macString(mac) }

        let source = bytes(network.ip)
        // second round only for devices that didn't answer (power-saving phones)
        for wait in [0.5, 1.5] {
            for ip in targets where table[ip] == nil {
                var frame = [UInt8](repeating: 0xFF, count: 6) + mac + [0x08, 0x06]
                frame += [0, 1, 0x08, 0, 6, 4, 0, 1] + mac + source + [UInt8](repeating: 0, count: 6) + bytes(ip)
                frame += [UInt8](repeating: 0, count: 60 - frame.count)
                _ = write(fd, frame, frame.count)
                usleep(300)
            }
            collectReplies(fd, &buffer, into: &table, wanted: wanted, until: Date().addingTimeInterval(wait))
        }
        return table
    }

    private static func collectReplies(_ fd: Int32, _ buffer: inout [UInt8], into table: inout [UInt32: String],
                                       wanted: Set<UInt32>, until deadline: Date) {
        while Date() < deadline {
            let received = read(fd, &buffer, buffer.count)
            guard received > 0 else { continue }
            buffer.withUnsafeBytes { raw in
                var offset = 0
                while offset + MemoryLayout<bpf_hdr>.size <= received {
                    let header = raw.loadUnaligned(fromByteOffset: offset, as: bpf_hdr.self)
                    let packet = offset + Int(header.bh_hdrlen)
                    let captured = Int(header.bh_caplen)
                    // Ethernet (14) + ARP (28); ethertype 0x0806
                    if captured >= 42, packet + 42 <= received, raw[packet + 12] == 0x08, raw[packet + 13] == 0x06 {
                        let sender = raw[packet + 28..<packet + 32].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
                        if wanted.contains(sender) { table[sender] = macString(raw[packet + 22..<packet + 28]) }
                    }
                    offset += (Int(header.bh_hdrlen) + captured + 3) & ~3
                }
            }
        }
    }

    private static func openBPF(_ interface: String) -> Int32? {
        for index in 0..<256 {
            let fd = open("/dev/bpf\(index)", O_RDWR)
            guard fd >= 0 else {
                if errno == EBUSY { continue }
                return nil
            }
            var size: UInt32 = 512 * 1024
            var on: UInt32 = 1
            var timeout = timeval(tv_sec: 0, tv_usec: 100_000)
            var request = ifreq()
            withUnsafeMutableBytes(of: &request.ifr_name) { $0.copyBytes(from: interface.utf8.prefix(15)) }
            // kernel filter: only ARP (ethertype 0x0806) reaches the app, so busy traffic can't crowd replies out
            var filter = [bpf_insn(code: 0x28, jt: 0, jf: 0, k: 12),          // ldh [12]
                          bpf_insn(code: 0x15, jt: 0, jf: 1, k: 0x0806),      // jeq #0x806
                          bpf_insn(code: 0x06, jt: 0, jf: 0, k: 0xFFFF_FFFF), // ret all
                          bpf_insn(code: 0x06, jt: 0, jf: 0, k: 0)]           // ret 0
            guard ioctl(fd, biocSetBufferLength, &size) == 0, ioctl(fd, biocSetInterface, &request) == 0,
                  ioctl(fd, biocImmediate, &on) == 0, ioctl(fd, biocHeaderComplete, &on) == 0,
                  ioctl(fd, biocReadTimeout, &timeout) == 0,
                  filter.withUnsafeMutableBufferPointer({ insns in
                      var program = bpf_program(bf_len: UInt32(insns.count), bf_insns: insns.baseAddress)
                      return ioctl(fd, biocSetFilter, &program) == 0
                  }) else {
                close(fd)
                return nil
            }
            return fd
        }
        return nil
    }

    /// The interface's real MAC. On macOS 27 getifaddrs/ifconfig return 02:00:00:00:00:00; SystemConfiguration doesn't.
    private static func interfaceMAC(_ name: String) -> [UInt8]? {
        for case let interface as SCNetworkInterface in SCNetworkInterfaceCopyAll() as NSArray
        where SCNetworkInterfaceGetBSDName(interface) as String? == name {
            let text = SCNetworkInterfaceGetHardwareAddressString(interface) as String? ?? ""
            let bytes = text.split(separator: ":").compactMap { UInt8($0, radix: 16) }
            return bytes.count == 6 ? bytes : nil
        }
        return nil
    }

    private static func bytes(_ ip: UInt32) -> [UInt8] {
        [UInt8(ip >> 24), UInt8(ip >> 16 & 255), UInt8(ip >> 8 & 255), UInt8(ip & 255)]
    }
}
