import AppKit
import UserNotifications

/// One shared state/service instance serves windows, the menu bar, and Finder.
@MainActor
final class ClamAVApplicationDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    let state = AppState()
    private var observationTask: Task<Void, Never>?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.servicesProvider = self
        if let logo = ClamAssets.officialLogo { NSApp.applicationIconImage = logo }
        observationTask = Task { [state] in await state.observe() }
        if ProcessInfo.processInfo.arguments.contains("--background-notifications") { NSApp.hide(nil) }
        if Bundle.main.bundleIdentifier != nil { UNUserNotificationCenter.current().delegate = self }
    }

    func applicationWillTerminate(_ notification: Notification) { observationTask?.cancel() }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .list, .sound]
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        await MainActor.run {
            state.selectedPage = .detections
            NSApp.activate(ignoringOtherApps: true)
            NSApp.windows.first(where: \.canBecomeMain)?.makeKeyAndOrderFront(nil)
        }
    }

    @objc(scanFiles:userData:error:)
    func scanFiles(_ pasteboard: NSPasteboard, userData: String?, error: AutoreleasingUnsafeMutablePointer<NSString?>) {
        let objects = pasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true])
        var paths = (objects as? [URL] ?? []).filter(\.isFileURL).map(\.path)
        if paths.isEmpty,
           let legacyPaths = pasteboard.propertyList(forType: NSPasteboard.PasteboardType("NSFilenamesPboardType")) as? [String] {
            paths = legacyPaths.filter { $0.hasPrefix("/") }
        }
        paths = Array(Set(paths)).sorted()
        guard !paths.isEmpty else {
            error.pointee = "ClamAV did not receive any local files or folders to scan." as NSString
            return
        }
        guard !state.isScanning else {
            error.pointee = "A scan is already running in ClamAV for Mac. Cancel it before starting another scan." as NSString
            return
        }
        state.startScan(paths: paths, kind: .custom)
        NSApp.activate(ignoringOtherApps: true)
        NSApp.windows.first(where: \.canBecomeMain)?.makeKeyAndOrderFront(nil)
    }
}
