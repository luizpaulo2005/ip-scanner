# IP Scanner

A native macOS local network scanner in SwiftUI, in the spirit of Advanced IP Scanner — minimal, with the standard Apple interface (Liquid Glass).

![IP Scanner listing the devices on a network](docs/screenshot.png)

![Right-click menu with a device's services, Wake on LAN and Scan All Ports](docs/menu.png)

## Features

- Finds the devices on the local network (ICMP ping + a custom ARP scan)
- Shows each device's name, IP, vendor and MAC address
- Suggests what each device is — router, computer, phone, camera, printer, TV, NAS, smart home… — from its vendor, name and open ports
- Keeps a history per network: devices that leave stay in the list as offline, with the time they were last seen; when the Mac joins another network, the list shows that network's own history
- Finds each device's services — HTTP, HTTPS, SMB, SSH, VNC and RDP — even on non-standard ports
- Right-click a device to open a service in the browser, File Sharing, Terminal (asks for the SSH user), Screen Sharing or Remote Desktop (through Windows App), wake it with Wake-on-LAN, or copy its IP/MAC
- Search and sorting by any column
- CSV export
- Updates itself from GitHub Releases (checks once a day, or **IP Scanner → Check for Updates…**)
- English and Brazilian Portuguese

## Requirements

- macOS 26 (Tahoe) or later — Apple Silicon or Intel
- To build: Xcode 27

## Build and install

Open `ip-scanner.xcodeproj` in Xcode and run with ⌘R.

To create a universal (Apple Silicon + Intel) `.dmg` installer with the drag-to-Applications shortcut:

```sh
./scripts/make-dmg.sh
```

The file is written to `build/IP Scanner.dmg`.

The app is signed locally (no Apple Developer ID). On another Mac, macOS blocks the first launch: allow it in **System Settings → Privacy & Security → Open Anyway**.

From version 1.3 on, the app updates itself: it downloads the new release's DMG, checks the bundle identifier and code signature, swaps itself in place and offers to relaunch (or keeps running until the next launch). The app must be in a folder you can write to, such as `/Applications`.

## Permissions

**Local Network** — macOS asks on the first scan. It is required for ping and name lookup.

**Network interface access (MAC and vendor)** — on macOS 26 the system ARP table is readable and no extra permission is needed. Since macOS 27, the system ARP table and the interfaces' MAC addresses are hidden from apps without a restricted Apple entitlement. That's why IP Scanner runs its own ARP scan over BPF (`/dev/bpf*`), the same mechanism Wireshark uses.

On first run, the **Show MAC** button asks for the administrator password once and installs a LaunchDaemon (`/Library/LaunchDaemons/com.luizp.ipscanner.bpf.plist`) that grants `/dev/bpf*` access to the `admin` group on every boot — what Wireshark's ChmodBPF does. If Wireshark's ChmodBPF is already installed (group `access_bpf`), the daemon does nothing at boot and leaves the permissions to it.

This means any program running as an administrator user can capture network traffic. To undo it:

```sh
sudo launchctl bootout system/com.luizp.ipscanner.bpf
sudo rm /Library/LaunchDaemons/com.luizp.ipscanner.bpf.plist
```

Without this permission the app still works, but without MAC and vendor, and it only finds devices that answer ping.

## How it works

| Data | Source |
|---|---|
| Active devices | ICMP ping (no root) + ARP requests sent over BPF |
| MAC | ARP replies captured over BPF |
| This Mac's MAC | SystemConfiguration |
| Name | Bonjour/mDNS (Apple, printers, Linux) → NetBIOS (Windows, NAS) → reverse DNS |
| Vendor | The MAC's OUI prefix (`ip-scanner/oui.tsv`) |
| Services | TCP connect to common ports (or all 65535 with **Scan All Ports**), then identified by banner or probe: SSH/VNC greeting, RDP X.224, TLS ClientHello, HTTP HEAD |
| Wake-on-LAN | Magic packet (UDP port 9) broadcast to the subnet and to 255.255.255.255; works for devices whose MAC is known, including offline ones in the history |
| Type | Ordered rules in `DeviceKind.swift`: default gateway, telltale ports (printing, RTSP, iPhone sync, Chromecast), name, then vendor. Left blank when there's no real hint (e.g. a private MAC alone) |

The history is stored in the app's preferences (UserDefaults).

## Project layout

```
ip-scanner/
├── IPScannerApp.swift       # app, menus
├── Updater.swift            # self-update from GitHub Releases
├── ContentView.swift        # table, toolbar, right-click actions
├── NetworkScanner.swift     # scan state, history, CSV export
├── Net.swift                # ping, names (mDNS/NetBIOS/DNS), vendor, IP range, Wake-on-LAN
├── ARPScan.swift            # ARP scan over BPF and /dev/bpf access setup
├── PortScan.swift           # service and port discovery
├── DeviceKind.swift         # device type suggestion
├── Localizable.xcstrings    # UI translations (pt-BR)
├── InfoPlist.xcstrings      # permission text translations (pt-BR)
├── oui.tsv                  # vendor table by MAC prefix
└── AppIcon.icon             # icon (Icon Composer)
scripts/make-dmg.sh          # universal build + .dmg
```

## License

[GNU General Public License v3.0](LICENSE). You may use, modify and redistribute this project, but any distributed version — modified or not — must remain open source under the same license.

## Credits

The vendor table (`oui.tsv`) was generated from the [`manuf`](https://www.wireshark.org/download/automated/data/manuf) file published by the Wireshark project, which is derived from the IEEE public OUI registry.

Thanks to the r/MacOS commenters in [this thread](https://www.reddit.com/r/MacOS/comments/1ynl9fg/comment/19ub8fnhg09k3/) for reviewing the BPF code: [u/linzjalinzj](https://www.reddit.com/user/linzjalinzj/) suggested the kernel ARP filter, the wider `/dev/bpf*` range and the Wireshark ChmodBPF coexistence, and [u/Any-Pop-7691](https://www.reddit.com/user/Any-Pop-7691/) pointed out that `/dev/bpf*` permissions need a boot daemon to survive reboots.
