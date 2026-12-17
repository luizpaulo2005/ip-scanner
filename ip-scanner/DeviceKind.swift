import Foundation
import Playgrounds

/// A best guess of what a device is, from its name, vendor and open ports.
nonisolated enum DeviceKind: Sendable {
    case router, network, computer, phone, tablet, tv, camera, printer, storage, smartHome, console

    var title: String {
        switch self {
        case .router: String(localized: "Router")
        case .network: String(localized: "Network Device")
        case .computer: String(localized: "Computer")
        case .phone: String(localized: "Smartphone")
        case .tablet: String(localized: "Tablet")
        case .tv: String(localized: "TV / Media")
        case .camera: String(localized: "Camera")
        case .printer: String(localized: "Printer")
        case .storage: String(localized: "NAS")
        case .smartHome: String(localized: "Smart Home")
        case .console: String(localized: "Game Console")
        }
    }

    var symbol: String {
        switch self {
        case .router: "wifi.router"
        case .network: "network"
        case .computer: "desktopcomputer"
        case .phone: "iphone"
        case .tablet: "ipad"
        case .tv: "tv"
        case .camera: "web.camera"
        case .printer: "printer"
        case .storage: "externaldrive.connected.to.line.below"
        case .smartHome: "lightbulb"
        case .console: "gamecontroller"
        }
    }

    // ponytail: hand-written rules checked in order, first match wins; new device families need a line here
    static func guess(name: String, vendor: String, gateway: Bool = false, ports: Set<UInt16>) -> DeviceKind? {
        let words = name.lowercased().split { !$0.isLetter && !$0.isNumber }
        let vendor = vendor.lowercased()
        func named(_ prefixes: String...) -> Bool { words.contains { word in prefixes.contains { word.hasPrefix($0) } } }
        func made(_ names: String...) -> Bool { names.contains { vendor.contains($0) } }
        func open(_ list: UInt16...) -> Bool { list.contains { ports.contains($0) } }

        if gateway { return .router }
        if named("ipad") { return .tablet }
        if named("iphone", "android", "galaxy", "redmi", "pixel") || open(62078) { return .phone }
        if named("macbook", "imac", "macmini", "desktop", "laptop", "notebook", "pc")
            || name == String(localized: "This Mac") { return .computer }
        // printers often name themselves after the brand plus the MAC: EPSON175659, HP489EBD0AEC65, BRN30055C…
        if open(9100, 515, 631) || made("seiko epson", "brother", "canon", "lexmark", "kyocera", "xerox", "ricoh")
            || name.lowercased().wholeMatch(of: #/(hp|epson|brn|brw)[0-9a-f]{6,}/#) != nil { return .printer }
        if open(554, 37777, 34567)
            || made("hikvision", "dahua", "ezviz", "axis comm", "reolink", "uniview", "hualai", "imilab", "sigmastar",
                    "foscam", "amcrest", "hanwha")
            || named("camera", "ipcam", "dvr", "nvr") { return .camera }
        if made("synology", "qnap") || named("nas", "diskstation") { return .storage }
        if made("nintendo", "sony interactive") || named("xbox", "playstation") { return .console }
        if open(8009) || made("roku", "vizio", "hisense") || named("tv", "chromecast", "roku", "bravia") { return .tv }
        // routers answer DNS over TCP for the network
        if open(53) || made("routerboard") || named("router", "gateway") { return .router }
        if made("ubiquiti", "ruckus", "tp-link", "netgear", "cisco") { return .network }
        if made("espressif", "tuya", "high-flying", "shelly", "signify", "philips lighting", "amazon", "google") {
            return .smartHome
        }
        if open(3389, 445, 22, 5900) { return .computer }
        // before the PC makers: Motorola's vendor name is "Motorola Mobility LLC, a Lenovo Company"
        if made("motorola", "xiaomi communications", "oneplus", "huawei device", "oppo", "vivo mobile") {
            return .phone
        }
        if made("asustek", "dell", "lenovo", "intel corp", "micro-star", "positivo") { return .computer }
        return nil
    }
}

#Playground {
    func guess(_ name: String = "", _ vendor: String = "", _ ports: Set<UInt16> = []) -> DeviceKind? {
        DeviceKind.guess(name: name, vendor: vendor, ports: ports)
    }
    assert(guess("iPhone-de-Ana", "Private MAC") == .phone)
    assert(guess("", "Apple, Inc.", [62078]) == .phone)
    assert(guess("iPad-Sala") == .tablet)
    // a private MAC alone says nothing about the device
    assert(guess("", "Private MAC") == nil)
    assert(guess("DESKTOP-5D01AI4", "ASUSTek COMPUTER INC.", [3389]) == .computer)
    assert(guess("MacBook-Pro-de-Ana", "Dell Inc.", [22, 5900]) == .computer)
    assert(guess("EPSON175659", "Seiko Epson Corporation", [80, 443]) == .printer)
    assert(guess("HP489EBD0AEC65", "HP Inc.", [80, 443, 8080]) == .printer)
    assert(guess("", "HP Inc.", [9100]) == .printer)
    assert(guess("", "Hangzhou Hikvision Digital Technology Co.,Ltd.", [80]) == .camera)
    assert(guess("", "Tianjin Hualai Technology Co., Ltd") == .camera)
    assert(guess("", "Intelbras", [554]) == .camera)
    assert(guess("NAS01", "Synology Incorporated", [80, 443, 445]) == .storage)
    assert(guess("Nascimento-PC") == .computer)
    assert(guess("", "TP-Link Systems Inc.", [22, 53, 80, 443]) == .router)
    assert(DeviceKind.guess(name: "", vendor: "TP-Link Systems Inc.", gateway: true, ports: [80]) == .router)
    assert(guess("", "Motorola Mobility LLC, a Lenovo Company") == .phone)
    assert(guess("", "TP-Link Systems Inc", [80]) == .network)
    assert(guess("", "Shanghai High-Flying Electronics Technology Co., Ltd") == .smartHome)
    assert(guess("", "Google, Inc.", [8009]) == .tv)
    assert(guess("", "Nintendo Co.,Ltd") == .console)
    assert(guess("", "Hui Zhou Gaoshengda Technology Co.,LTD") == nil)
}
