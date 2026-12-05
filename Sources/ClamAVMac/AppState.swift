import AppKit
import ClamAVCore
import ClamAVIPC
import Foundation
import Observation

@MainActor @Observable
final class AppState {
    let service = AntivirusConnection()
    var engine = EngineStatus(available: false, version: "Checking engine…", signatureStatus: "Checking definitions…", realTimeStatus: "Not available — Endpoint Security setup required")
    var scans: [ScanRecord] = []
    var quarantine: [QuarantineItem] = []
    var settings = AVSettings()
    var selectedPage: Page? = .overview
    var isScanning = false
    var isUpdating = false
    var isMutating = false
    var errorMessage: String?
    var updateMessage: String?
    var operationMessage: String?
    var definitionUpdateStatus = "Checking automatic definition updates…"
    var malwareResponseStatus = "Checking Downloads monitoring…"
    var schedulerStatus = "Checking background scheduler…"
    var notificationStatus = "Use the button below to review or grant notification permission."
    private let notifications = DetectionNotifications()
    private var scanTask: Task<Void, Never>?

    var engineIsPreparing: Bool {
        guard !engine.available else { return false }
        return [engine.version, engine.signatureStatus].contains { value in
            ["Checking", "Preparing", "Loading", "Starting"].contains { value.lowercased().hasPrefix($0.lowercased()) }
        }
    }
    var engineStatusTitle: String { engineIsPreparing ? "Starting" : (engine.available ? "Available" : "Unavailable") }

    var findings: [ScanFinding] { scans.flatMap(\.findings).sorted { $0.detectedAt > $1.detectedAt } }
    var activeScan: ScanRecord? { scans.first { $0.state == .running || $0.state == .queued } }

    func observe() async {
        await refresh()
        while !Task.isCancelled {
            do { try await Task.sleep(for: .seconds(2)) } catch { return }
            await refresh()
        }
    }

    func refresh() async {
        let snapshot = await service.snapshot()
        // Separate equality checks keep static history and quarantine tables untouched
        // while the active scan changes. Only the actor performs engine and file work.
        if engine != snapshot.engine { engine = snapshot.engine }
        if scans != snapshot.scans {
            scans = snapshot.scans
            if let warning = await notifications.post(snapshot.scans.flatMap(\.findings)) { notificationStatus = warning }
        }
        isScanning = scanTask != nil || snapshot.scans.contains { $0.state == .running || $0.state == .queued }
        if quarantine != snapshot.quarantine { quarantine = snapshot.quarantine }
        if settings != snapshot.settings { settings = snapshot.settings }
        malwareResponseStatus = snapshot.malwareResponseStatus ?? "Downloads monitoring unavailable."
        schedulerStatus = snapshot.schedulerStatus ?? "Scheduler status is unavailable from the background service."
        definitionUpdateStatus = snapshot.definitionUpdateStatus ?? "Automatic update status is unavailable from the background service."
    }

    func startScan(paths: [String], kind: ScanKind) {
        guard !isScanning else { errorMessage = "A scan is already running. Cancel it before starting another scan."; return }
        guard !paths.isEmpty else { errorMessage = "Choose at least one file or folder to scan."; return }
        isScanning = true
        errorMessage = nil
        operationMessage = nil
        selectedPage = .scan
        scanTask = Task {
            do {
                let result = try await service.scan(paths: paths, kind: kind)
                operationMessage = "Scan \(result.state.rawValue) · \(result.scannedFiles) files · \(result.findings.count) findings · \(result.errors.count) errors"
            } catch { errorMessage = error.localizedDescription }
            isScanning = false
            scanTask = nil
            await refresh()
        }
    }

    func requestNotifications() {
        Task { notificationStatus = await notifications.requestPermission() }
    }

    func quickScan() {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let paths = ["Downloads", "Desktop", "Documents"].map { home.appendingPathComponent($0).path }
        startScan(paths: paths, kind: .quick)
    }

    func chooseScan() {
        let panel = NSOpenPanel()
        panel.title = "Choose files or folders to scan"
        panel.prompt = "Scan"
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = true
        let completion: (NSApplication.ModalResponse) -> Void = { [weak self, panel] response in
            guard response == .OK else { return }
            self?.startScan(paths: panel.urls.map(\.path), kind: .custom)
        }
        let window = activateForPicker()
        Task { @MainActor in
            // Activation is asynchronous. Present on the next main-actor turn so
            // a menu-bar or background launch does not attach to an inactive window.
            await Task.yield()
            if let window { panel.beginSheetModal(for: window, completionHandler: completion) }
            else { panel.begin(completionHandler: completion) }
        }
    }

    func activateForPicker() -> NSWindow? {
        NSApp.unhide(nil)
        NSApp.activate(ignoringOtherApps: true)
        let preferred = [NSApp.keyWindow, NSApp.mainWindow].compactMap { $0 }.first { !($0 is NSPanel) && $0.canBecomeMain }
        let window = preferred ?? NSApp.windows.first { !($0 is NSPanel) && $0.canBecomeMain }
        window?.makeKeyAndOrderFront(nil)
        return window
    }

    func cancelScan() {
        Task { await service.cancelScan(); await refresh() }
    }

    func updateDefinitions() {
        guard !isUpdating else { return }
        isUpdating = true
        updateMessage = "Updating definitions…"
        Task {
            do { updateMessage = try await service.updateDefinitions() }
            catch { errorMessage = "Definition update failed: \(error.localizedDescription)"; updateMessage = "Definition update failed" }
            isUpdating = false
            await refresh()
        }
    }

    func saveSettings(_ draft: AVSettings) {
        guard !isMutating else { return }
        isMutating = true
        Task {
            do { try await service.saveSettings(draft); operationMessage = "Settings saved." }
            catch { errorMessage = "Could not save settings: \(error.localizedDescription)" }
            isMutating = false
            await refresh()
        }
    }

    func quarantineFinding(_ finding: ScanFinding) {
        mutate {
            _ = try await self.service.quarantine(finding)
        }
    }

    func restoreItem(_ item: QuarantineItem) {
        mutate { try await self.service.restore(item) }
    }

    func deleteItem(_ item: QuarantineItem) {
        mutate { try await self.service.deleteQuarantine(item) }
    }

    private func mutate(_ operation: @escaping @MainActor () async throws -> Void) {
        guard !isMutating else { return }
        isMutating = true
        errorMessage = nil
        Task {
            do { try await operation() }
            catch { errorMessage = error.localizedDescription }
            isMutating = false
            await refresh()
        }
    }
}

enum Page: String, CaseIterable, Identifiable {
    case overview = "Overview", scan = "Scan", detections = "Detections", quarantine = "Quarantine", history = "History", settings = "Settings"
    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .overview: "square.grid.2x2"
        case .scan: "magnifyingglass"
        case .detections: "exclamationmark.shield"
        case .quarantine: "archivebox"
        case .history: "clock"
        case .settings: "gearshape"
        }
    }
}

extension FindingKind {
    var displayName: String {
        switch self {
        case .malware: "Malware"
        case .potentiallyUnwanted: "Potentially unwanted"
        case .heuristic: "Heuristic"
        case .testSignature: "Test signature"
        }
    }
}
