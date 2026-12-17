import AppKit
import Foundation
import Playgrounds

/// Checks GitHub Releases for a newer version and installs it in place:
/// downloads the release DMG, swaps the app bundle and relaunches.
final class Updater {
    private static let latestRelease = URL(string: "https://api.github.com/repos/luizpaulo2005/ip-scanner/releases/latest")!
    private static let lastCheckKey = "lastUpdateCheck"
    private var isBusy = false

    private struct Release: Decodable {
        let tagName: String
        let body: String?
        let assets: [Asset]
        struct Asset: Decodable {
            let name: String
            let browserDownloadUrl: URL
        }
    }

    private struct UpdateError: LocalizedError {
        let errorDescription: String?
    }

    /// Automatic check on launch: at most once a day, and silent unless there's an update.
    func checkInBackground() {
        let last = UserDefaults.standard.object(forKey: Self.lastCheckKey) as? Date ?? .distantPast
        guard Date().timeIntervalSince(last) > 86_400 else { return }
        Task { await check(manual: false) }
    }

    func check(manual: Bool) async {
        guard !isBusy else { return }
        isBusy = true
        defer { isBusy = false }

        let release: Release
        do {
            var request = URLRequest(url: Self.latestRelease)
            request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
            let (data, _) = try await URLSession.shared.data(for: request)
            let decoder = JSONDecoder()
            decoder.keyDecodingStrategy = .convertFromSnakeCase
            release = try decoder.decode(Release.self, from: data)
            UserDefaults.standard.set(Date(), forKey: Self.lastCheckKey)
        } catch {
            if manual { NSAlert(error: error).runModal() }
            return
        }

        let current = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0"
        let latest = String(release.tagName.trimmingPrefix("v"))
        guard Self.isNewer(latest, than: current), let dmg = release.assets.first(where: { $0.name.hasSuffix(".dmg") }) else {
            if manual {
                let alert = NSAlert()
                alert.messageText = String(localized: "IP Scanner is up to date")
                alert.informativeText = String(localized: "Version \(current) is the latest.")
                alert.runModal()
            }
            return
        }
        guard ask(version: latest, notes: release.body ?? "") else { return }

        do {
            try await install(from: dmg.browserDownloadUrl, version: latest)
        } catch {
            NSAlert(error: error).runModal()
        }
    }

    /// Compares dotted versions number by number, so "1.10" > "1.9" and "1.2.0" == "1.2".
    static func isNewer(_ version: String, than current: String) -> Bool {
        let new = version.split(separator: ".").map { Int($0) ?? 0 }
        let old = current.split(separator: ".").map { Int($0) ?? 0 }
        for i in 0..<max(new.count, old.count) {
            let a = i < new.count ? new[i] : 0
            let b = i < old.count ? old[i] : 0
            if a != b { return a > b }
        }
        return false
    }

    private func ask(version: String, notes: String) -> Bool {
        // the release notes are Markdown with an install section meant for the web page
        let whatsNew = (notes.components(separatedBy: "## Install").first ?? notes)
            .replacingOccurrences(of: "## What's new", with: "")
            .replacingOccurrences(of: "**", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let alert = NSAlert()
        alert.messageText = String(localized: "IP Scanner \(version) is available")
        alert.informativeText = whatsNew
        alert.addButton(withTitle: String(localized: "Update"))
        alert.addButton(withTitle: String(localized: "Later"))
        return alert.runModal() == .alertFirstButtonReturn
    }

    // ponytail: no progress UI; the DMG is ~3 MB, so the download takes a few seconds
    private func install(from url: URL, version: String) async throws {
        let app = Bundle.main.bundleURL
        guard FileManager.default.isWritableFile(atPath: app.deletingLastPathComponent().path) else {
            throw UpdateError(errorDescription: String(localized: "Move IP Scanner to the Applications folder to update it."))
        }
        let (download, _) = try await URLSession.shared.download(from: url)
        let dmg = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID().uuidString).dmg")
        try FileManager.default.moveItem(at: download, to: dmg)
        defer { try? FileManager.default.removeItem(at: dmg) }

        let bundleID = Bundle.main.bundleIdentifier ?? ""
        guard await Net.offMain({ Self.replace(app, with: dmg, bundleID: bundleID) }) else {
            throw UpdateError(errorDescription: String(localized: "The update couldn't be installed."))
        }

        // the new version is already on disk: "Later" keeps this one running until the next launch
        let alert = NSAlert()
        alert.messageText = String(localized: "IP Scanner \(version) is installed")
        alert.informativeText = String(localized: "Restart IP Scanner to use the new version.")
        alert.addButton(withTitle: String(localized: "Restart Now"))
        alert.addButton(withTitle: String(localized: "Later"))
        guard alert.runModal() == .alertFirstButtonReturn else { return }

        let configuration = NSWorkspace.OpenConfiguration()
        configuration.createsNewApplicationInstance = true
        _ = try await NSWorkspace.shared.openApplication(at: app, configuration: configuration)
        NSApp.terminate(nil)
    }

    /// Mounts the DMG, checks the app inside is a valid IP Scanner build and swaps it in for the running one.
    /// No quarantine flag is involved: files downloaded by URLSession aren't quarantined, so Gatekeeper won't ask again.
    nonisolated static func replace(_ app: URL, with dmg: URL, bundleID: String) -> Bool {
        let files = FileManager.default
        let mount = files.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        guard run("/usr/bin/hdiutil", "attach", dmg.path, "-nobrowse", "-readonly", "-noautoopen", "-mountpoint", mount.path) else {
            return false
        }
        defer { _ = run("/usr/bin/hdiutil", "detach", mount.path, "-force") }

        guard let new = try? files.contentsOfDirectory(at: mount, includingPropertiesForKeys: nil)
                .first(where: { $0.pathExtension == "app" }),
              Bundle(url: new)?.bundleIdentifier == bundleID,
              run("/usr/bin/codesign", "--verify", "--deep", "--strict", new.path) else { return false }

        // copy next to the app first, so the swap itself is a rename on the same volume
        let staged = app.deletingLastPathComponent().appendingPathComponent(".\(UUID().uuidString).app")
        guard run("/usr/bin/ditto", new.path, staged.path) else { return false }
        guard (try? files.replaceItemAt(app, withItemAt: staged)) != nil else {
            try? files.removeItem(at: staged)
            return false
        }
        return true
    }

    nonisolated private static func run(_ tool: String, _ arguments: String...) -> Bool {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: tool)
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        guard (try? process.run()) != nil else { return false }
        process.waitUntilExit()
        return process.terminationStatus == 0
    }
}

#Playground {
    assert(Updater.isNewer("1.3.0", than: "1.2"))
    assert(Updater.isNewer("1.10", than: "1.9"))
    assert(Updater.isNewer("2.0", than: "1.9.9"))
    assert(!Updater.isNewer("1.2.0", than: "1.2"))
    assert(!Updater.isNewer("1.1.0", than: "1.2"))
}
