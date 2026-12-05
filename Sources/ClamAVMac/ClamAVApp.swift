import AppKit
import SwiftUI

@main
struct ClamAVApp: App {
    @NSApplicationDelegateAdaptor(ClamAVApplicationDelegate.self) private var appDelegate
    @Environment(\.openWindow) private var openWindow
    private var state: AppState { appDelegate.state }

    var body: some Scene {
        WindowGroup("ClamAV for Mac", id: "main") {
            ConsoleView(state: state)
                .frame(minWidth: 640, minHeight: 480)
                .onOpenURL { url in
                    guard url.isFileURL else { state.errorMessage = "Only local file URLs can be scanned."; return }
                    state.startScan(paths: [url.path], kind: .custom)
                }
        }
        .defaultSize(width: 1120, height: 760)
        .windowToolbarStyle(.unified(showsTitle: false))
        .commands {
            CommandGroup(after: .newItem) {
                Button("Scan Files or Folders…") { state.chooseScan() }
                    .keyboardShortcut("o", modifiers: [.command])
                Button("Quick Scan") { state.quickScan() }
                    .keyboardShortcut("r", modifiers: [.command])
                    .disabled(state.isScanning || state.engineIsPreparing)
                Button("Cancel Scan") { state.cancelScan() }
                    .keyboardShortcut(".", modifiers: [.command])
                    .disabled(!state.isScanning)
                Divider()
                Button("Update Definitions") { state.updateDefinitions() }
                    .keyboardShortcut("u", modifiers: [.command, .shift])
                    .disabled(state.isUpdating)
            }
            CommandGroup(after: .sidebar) {
                ForEach(Array(Page.allCases.filter { $0 != .settings }.enumerated()), id: \.element) { index, page in
                    Button(page.rawValue) { navigate(to: page) }
                        .keyboardShortcut(KeyEquivalent(Character(String(index + 1))), modifiers: .command)
                }
            }
            CommandGroup(replacing: .appSettings) {
                Button("Settings…") { navigate(to: .settings) }
                    .keyboardShortcut(",", modifiers: [.command])
            }
        }
        MenuBarExtra("ClamAV for Mac", systemImage: state.isScanning ? "magnifyingglass" : "shield.lefthalf.filled") {
            MenuBarView(state: state)
        }
    }
    private func navigate(to page: Page) {
        state.selectedPage = page
        if !NSApp.windows.contains(where: { $0.isVisible && $0.canBecomeMain }) { openWindow(id: "main") }
        NSApp.activate(ignoringOtherApps: true)
    }
}

private struct MenuBarView: View {
    @Bindable var state: AppState
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        Text("ClamAV for Mac")
        Text(state.isScanning ? "Scan in progress" : (state.engineIsPreparing ? "Engine starting" : (state.engine.available ? "On-demand engine available" : "Engine unavailable")))
        Text("Real-time protection unavailable")
        Divider()
        Button("Open Console") { openWindow(id: "main"); NSApp.activate(ignoringOtherApps: true) }
        Button("Quick Scan") { state.quickScan(); openWindow(id: "main") }.disabled(state.isScanning || state.engineIsPreparing)
        Button("Scan Files or Folders…") { state.chooseScan(); openWindow(id: "main") }.disabled(state.isScanning || state.engineIsPreparing)
        if state.isScanning { Button("Cancel Scan") { state.cancelScan() } }
        Button("Update Definitions") { state.updateDefinitions() }.disabled(state.isUpdating)
        Divider()
        Button("Quit ClamAV for Mac") { NSApp.terminate(nil) }.keyboardShortcut("q")
    }
}
