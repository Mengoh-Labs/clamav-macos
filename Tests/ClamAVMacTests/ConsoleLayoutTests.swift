import AppKit
import ClamAVCore
import SwiftUI
import Testing
@testable import ClamAVMac

struct LayoutCase: Sendable, CustomStringConvertible {
    let page: String
    let width: Int
    let height: Int
    let sidebar: Bool
    var description: String { "\(page), \(width)x\(height), sidebar \(sidebar ? "visible" : "collapsed")" }
    var size: CGSize { CGSize(width: width, height: height) }
}
private let consoleLayoutCases: [LayoutCase] = ["Overview", "Scan", "Detections", "Quarantine", "History", "Settings"].flatMap { page in
    [(640, 480), (760, 600), (1120, 760)].flatMap { width, height in
        [true, false].map { LayoutCase(page: page, width: width, height: height, sidebar: $0) }
    }
}

/// These tests instantiate only this process's view tree and offscreen window.
/// AppState.observe/refresh and every action that talks to the service are deliberately unused.
@Suite(.serialized)
@MainActor
struct ConsoleLayoutTests {
    @Test(arguments: consoleLayoutCases)
    func populatedConsoleFitsViewport(_ item: LayoutCase) async throws {
        _ = NSApplication.shared
        let state = populatedState(page: try #require(Page(rawValue: item.page)))
        let name = "com.mengohlabs.clamav.layout-tests." + UUID().uuidString
        let defaults = try #require(UserDefaults(suiteName: name))
        // Volatile domains are memory-only; never mutate the user's appearance/sidebar preferences.
        let previousRegistration = defaults.volatileDomain(forName: UserDefaults.registrationDomain)
        var registration = previousRegistration
        registration["clamav.interface.sidebarVisible"] = item.sidebar
        registration[ClamAppearance.key] = "light"
        defaults.setVolatileDomain(registration, forName: UserDefaults.registrationDomain)
        #expect(defaults.object(forKey: "clamav.interface.sidebarVisible") as? Bool == item.sidebar)
        defer { defaults.setVolatileDomain(previousRegistration, forName: UserDefaults.registrationDomain) }
        let console = ConsoleView(state: state).defaultAppStorage(defaults).transaction { $0.disablesAnimations = true }
        let controller = NSHostingController(rootView: AnyView(console))
        controller.sizingOptions = [.minSize]
        let window = offscreenWindow(size: item.size, controller: controller)
        defer { window.contentViewController = nil; window.close() }
        await settle(controller)
        await assertFits(controller, size: item.size, context: "\(item), actual console")

        // Also exercise the real App scene's minimum-size modifier. Checking the
        // unwrapped console above prevents this frame from masking child constraints.
        controller.rootView = AnyView(console.frame(minWidth: 640, minHeight: 480))
        window.setContentSize(item.size)
        await settle(controller)
        await assertFits(controller, size: item.size, context: "\(item), app minimum frame")
        let minimum = controller.sizeThatFits(in: .zero)
        #expect(minimum.width <= item.size.width + 1, "\(item): app minimum width \(minimum.width)")
        #expect(minimum.height <= item.size.height + 1, "\(item): app minimum height \(minimum.height)")
        window.setContentSize(item.size)
        await settle(controller)

        // Drive only the native table in this private window, never the user's app.
        // NSTableView's actual SwiftUI coordinator receives the selection notification.
        if let page = state.selectedPage, [Page.detections, .quarantine, .history].contains(page) {
            let table = try #require(firstTable(in: controller.view), "\(item): populated native table must be materialized")
            #expect(table.numberOfRows > 0)
            table.selectRowIndexes(IndexSet(integer: 0), byExtendingSelection: false)
            table.delegate?.tableViewSelectionDidChange?(Notification(name: NSTableView.selectionDidChangeNotification, object: table))
            await settle(controller)
            #expect(table.selectedRow == 0)
            await assertFits(controller, size: item.size, context: "\(item), selected record")
        }
        #expect(!window.isVisible)
        #expect(state.engine.available) // An accidental refresh must not replace fixture data.
        #expect(!state.isScanning && !state.isUpdating && !state.isMutating)
    }

    @Test func collapsingSidebarChangesActualConsoleMinimumWidth() async throws {
        _ = NSApplication.shared
        var widths: [CGFloat] = []
        for sidebar in [true, false] {
            let name = "com.mengohlabs.clamav.layout-sidebar." + UUID().uuidString
            let defaults = try #require(UserDefaults(suiteName: name))
            let previous = defaults.volatileDomain(forName: UserDefaults.registrationDomain)
            defaults.setVolatileDomain(previous.merging(["clamav.interface.sidebarVisible": sidebar, ClamAppearance.key: "light"]) { _, new in new }, forName: UserDefaults.registrationDomain)
            let controller = NSHostingController(rootView: AnyView(ConsoleView(state: populatedState(page: .overview)).defaultAppStorage(defaults).transaction { $0.disablesAnimations = true }))
            let window = offscreenWindow(size: CGSize(width: 640, height: 480), controller: controller)
            await settle(controller)
            widths.append(controller.sizeThatFits(in: .zero).width)
            window.contentViewController = nil
            window.close()
            defaults.setVolatileDomain(previous, forName: UserDefaults.registrationDomain)
        }
        #expect(widths[0] > widths[1], "The actual sidebar must be present/absent, rather than both cases using a default preference.")
    }

    private func populatedState(page: Page) -> AppState {
        let state = AppState()
        state.selectedPage = page
        state.engine = EngineStatus(available: true, version: "ClamAV 1.5.5 / fixture database 12345", signatureStatus: "Owned definitions loaded; automatic checks retry when the service is busy.", realTimeStatus: "Unavailable — the Endpoint Security component is not installed.", policyManaged: true)
        let path = "/Users/Layout Fixture/Downloads/A folder with a long descriptive name/Untrusted Application.app/Contents/MacOS/eicar-control-file.txt"
        let finding = ScanFinding(path: path, signature: "Win.Test.Signature.WithALongFamilyAndVariant-9876543210", kind: .malware, detectedAt: Date(timeIntervalSince1970: 1_700_000_000))
        let testFinding = ScanFinding(path: "/Users/Layout Fixture/Documents/Another long directory/eicar-test.txt", signature: "Eicar-Signature", kind: .testSignature, detectedAt: Date(timeIntervalSince1970: 1_699_999_000))
        state.scans = [
            ScanRecord(kind: .full, paths: ["/", path, "/Applications/Example Application.app"], state: .failed, startedAt: Date(timeIntervalSince1970: 1_700_000_000), finishedAt: Date(timeIntervalSince1970: 1_700_000_090), scannedFiles: 12_345, findings: [finding, testFinding], errors: [path + ": INSTREAM size limit exceeded; coverage is incomplete.", "/private/protected-folder: Permission denied; this file was not inspected."], trigger: .manual, skippedEntries: 551),
            ScanRecord(kind: .quick, paths: ["/Users/Layout Fixture/Downloads", "/Users/Layout Fixture/Documents"], state: .completed, finishedAt: Date(), scannedFiles: 987, trigger: .scheduled, skippedEntries: 3)
        ]
        state.quarantine = [QuarantineItem(originalPath: path, signature: finding.signature, sha256: String(repeating: "0123456789abcdef", count: 4))]
        state.settings = AVSettings(exclusions: [PathExclusion(path: "/Users/Layout Fixture/Documents/An intentionally excluded directory with a long name", isDirectory: true)], detectPUA: true, scheduleEnabled: true, scheduleHour: 3, automaticUpdatesEnabled: true)
        state.definitionUpdateStatus = "Last definition check failed because the remote server was unavailable. Existing verified definitions remain loaded; the next retry is scheduled."
        state.schedulerStatus = "Daily quick scan is enabled for 03:00 local time; missed checks run after the Mac wakes."
        state.notificationStatus = "Detection notifications require the permission requested by the app's explicit button."
        return state
    }

    private func offscreenWindow(size: CGSize, controller: NSViewController) -> NSWindow {
        let window = NSWindow(contentRect: NSRect(origin: CGPoint(x: -10_000, y: -10_000), size: size), styleMask: [.borderless, .resizable], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentViewController = controller
        window.setContentSize(size)
        return window
    }
    private func settle(_ controller: NSViewController) async {
        for _ in 0..<4 { controller.view.layoutSubtreeIfNeeded(); await Task.yield() }
    }
    private func assertFits(_ controller: NSHostingController<AnyView>, size: CGSize, context: String) async {
        let proposed = controller.sizeThatFits(in: size)
        // Minimum width and minimum height are measured at the other available
        // dimension, avoiding artificial tall wrapping caused by a zero-width proposal.
        let minimumWidth = controller.sizeThatFits(in: CGSize(width: 0, height: size.height))
        let minimumHeight = controller.sizeThatFits(in: CGSize(width: size.width, height: 0))
        for result in [proposed, minimumWidth, minimumHeight] {
            #expect(result.width.isFinite && result.height.isFinite, "\(context): non-finite fitting size \(result)")
            #expect(result.width >= 0 && result.height >= 0, "\(context): negative fitting size \(result)")
        }
        #expect(proposed.width <= size.width + 1, "\(context): proposed width \(proposed.width) exceeds \(size.width)")
        #expect(proposed.height <= size.height + 1, "\(context): proposed height \(proposed.height) exceeds \(size.height)")
        #expect(minimumWidth.width <= size.width + 1, "\(context): minimum width \(minimumWidth.width) exceeds \(size.width)")
        #expect(minimumHeight.height <= size.height + 1, "\(context): minimum height \(minimumHeight.height) exceeds \(size.height)")
        // Fitting probes can affect AppKit's preferred content size. Resize the
        // private window again, then check the actual laid-out viewport as well.
        controller.view.window?.setContentSize(size)
        await settle(controller)
        #expect(controller.view.bounds.width <= size.width + 1 && controller.view.bounds.height <= size.height + 1, "\(context): hosting view forced an oversized viewport \(controller.view.bounds.size)")
        #expect(abs(controller.view.bounds.width - size.width) <= 1 && abs(controller.view.bounds.height - size.height) <= 1, "\(context): layout must actually use the requested viewport, got \(controller.view.bounds.size)")
    }
    private func firstTable(in view: NSView) -> NSTableView? {
        if let table = view as? NSTableView { return table }
        for child in view.subviews { if let table = firstTable(in: child) { return table } }
        return nil
    }
}
