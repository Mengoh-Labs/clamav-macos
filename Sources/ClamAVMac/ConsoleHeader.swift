import AppKit
import ClamAVCore
import SwiftUI

struct ConsoleView: View {
    @Bindable var state: AppState
    @AppStorage("clamav.interface.sidebarVisible") private var sidebarVisible = true
    @AppStorage(ClamAppearance.key) private var appearance = "system"
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @FocusState private var focusedPage: Page?
    @State private var hostHistory: HostHistory?
    @State private var historySelection: UUID?
    @State private var sidebarHeight: CGFloat = 800
    private var compactSidebar: Bool { sidebarHeight < 560 }
    private var page: Page { state.selectedPage ?? .overview }

    var body: some View {
        HStack(spacing: 10) {
            if sidebarVisible {
                sidebar.frame(width: 216).modifier(ClamNavigationMaterial())
                    .padding(.leading, 10).padding(.vertical, 9)
                    .transition(.move(edge: .leading).combined(with: .opacity))
            }
            VStack(alignment: .leading, spacing: 0) {
                pageHeader
                if let error = state.errorMessage { MessageBanner(message: error, isError: true) { state.errorMessage = nil } }
                if let message = state.operationMessage { MessageBanner(message: message, isError: false) { state.operationMessage = nil } }
                pageContent
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(ClamTheme.surface)
            .clipShape(RoundedRectangle(cornerRadius: 24))
            .padding(.top, 4).padding(.bottom, 9).padding(.trailing, 9)
            .padding(.leading, sidebarVisible ? 0 : 9)
        }
        .background(ClamWindowBackdrop().ignoresSafeArea())
        .background(ClamWindowChrome(appearance: appearance).frame(width: 0, height: 0))
        .foregroundStyle(ClamTheme.ink).font(.system(size: 13)).tint(ClamTheme.red)
        .toolbarBackground(.hidden, for: .windowToolbar)
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button { sidebarVisible.toggle() } label: { Image(systemName: "sidebar.left") }
                    .help("Show or hide sidebar").accessibilityLabel("Toggle sidebar")
                    .keyboardShortcut("s", modifiers: [.command, .control])
            }
            ToolbarItem(placement: .primaryAction) {
                if state.isScanning {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small).accessibilityLabel("Scan running")
                        Button("Cancel Scan") { state.cancelScan() }
                    }
                }
            }
        }
        .animation(reduceMotion ? nil : .smooth(duration: 0.24), value: sidebarVisible)
        .task {
            guard !ProcessInfo.processInfo.processName.contains("xctest"), Bundle.main.bundleIdentifier == "com.mengohlabs.clamav" else { return }
            hostHistory = await Task.detached(priority: .utility) { HostHistory.load() }.value
        }
        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { sidebarHeight = $0 }
        .onChange(of: state.selectedPage) { _, newPage in if focusedPage != newPage { focusedPage = nil } }
    }

    private func reloadHostHistory() {
        Task { hostHistory = await Task.detached(priority: .utility) { HostHistory.load() }.value }
    }

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 7) {
                if let logo = ClamAssets.officialLogo {
                    Image(nsImage: logo).renderingMode(.original).resizable().scaledToFit().frame(width: 34, height: 34).accessibilityLabel("Official ClamAV logo")
                }
                Text("ClamAV").font(.system(size: 22, weight: .semibold, design: .rounded)).tracking(-1)
            }.padding(.horizontal, 9).padding(.top, compactSidebar ? 12 : 22).padding(.bottom, compactSidebar ? 14 : 24)
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Page.allCases.filter { $0 != .settings }) { item in navigation(item) }
                }
            }.scrollIndicators(.hidden)
            Spacer(minLength: 10)
            VStack(alignment: .leading, spacing: 9) {
                Label(state.engineIsPreparing ? "Engine starting" : (state.engine.available ? "Engine available" : "Engine unavailable"), systemImage: state.engineIsPreparing ? "hourglass" : "cpu")
                    .font(.system(size: 12, weight: .semibold))
                if !compactSidebar {
                    Text(state.isScanning ? "A scan is running." : "Manual and scheduled scans.").font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
                    Text("Real-time protection unavailable").font(.system(size: 10)).foregroundStyle(ClamTheme.muted)
                }
            }.padding(compactSidebar ? 10 : 14).frame(maxWidth: .infinity, alignment: .leading)
                .background(ClamTheme.surface.opacity(0.7), in: RoundedRectangle(cornerRadius: 12)).padding(.bottom, compactSidebar ? 10 : 18)
            HStack(spacing: 8) {
                quickAction("gearshape", title: "Settings", selected: page == .settings) { state.selectedPage = .settings }
                quickAction("house", title: "Overview", selected: page == .overview) { state.selectedPage = .overview }
                quickAction(colorScheme == .dark ? "sun.max" : "moon", title: colorScheme == .dark ? "Switch to light mode" : "Switch to dark mode", selected: false) {
                    appearance = colorScheme == .dark ? "light" : "dark"
                }
            }.padding(.bottom, 12)
            Divider().opacity(0.4).padding(.bottom, 10)
            Button {
                NSWorkspace.shared.open(AntivirusService.defaultStateDirectory)
            } label: {
                Label("Open history folder", systemImage: "folder").font(.system(size: 12)).foregroundStyle(ClamTheme.muted)
                    .padding(.horizontal, 12).padding(.vertical, 11)
            }.buttonStyle(ClamPressStyle())
            Text(buildLabel).font(.system(size: 10, weight: .medium)).tracking(0.6)
                .foregroundStyle(ClamTheme.muted).padding(.horizontal, 12).padding(.top, compactSidebar ? 8 : 14).padding(.bottom, compactSidebar ? 10 : 20)
        }.padding(.horizontal, 12)
    }
    private func navigation(_ item: Page) -> some View {
        Button { state.selectedPage = item } label: {
            HStack(spacing: 11) {
                Image(systemName: item.symbol).font(.system(size: 16)).frame(width: 20)
                Text(item.rawValue).font(.system(size: 13, weight: .medium)).lineLimit(1)
                Spacer(minLength: 0)
            }.padding(.horizontal, 12).padding(.vertical, 10)
                .frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
                .background(page == item ? ClamTheme.ink.opacity(0.055) : .clear, in: RoundedRectangle(cornerRadius: 7))
        }.buttonStyle(ClamPressStyle()).focused($focusedPage, equals: item)
            .accessibilityAddTraits(page == item ? .isSelected : []).padding(.bottom, 4)
    }
    private func quickAction(_ symbol: String, title: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: symbol).font(.system(size: 15, weight: .medium)).frame(maxWidth: .infinity).frame(height: 36)
                .background(selected ? ClamTheme.red.opacity(0.16) : ClamTheme.ink.opacity(0.05), in: RoundedRectangle(cornerRadius: 10))
                .foregroundStyle(selected ? ClamTheme.accent : ClamTheme.ink)
        }.buttonStyle(ClamPressStyle()).help(title).accessibilityLabel(title).accessibilityAddTraits(selected ? .isSelected : [])
    }
    private var buildLabel: String {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "Development"
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        let fingerprint = Bundle.main.object(forInfoDictionaryKey: "MLBuildFingerprint") as? String
        return "CLAMAV / " + version + (build.map { " (\($0))" } ?? "") + (fingerprint.map { "\n" + $0.uppercased() } ?? "")
    }
    private var pageHeader: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(page.rawValue).font(ClamTheme.heading()).tracking(-1)
            Text(subtitle).font(.system(size: 13)).foregroundStyle(ClamTheme.muted)
        }.padding(.horizontal, 28).padding(.vertical, 22).frame(maxWidth: .infinity, alignment: .leading)
    }
    private var subtitle: String {
        switch page {
        case .overview: "Scans, definitions, and the files that need your attention."
        case .scan: "Choose what to inspect. Review the coverage when it finishes."
        case .detections: "Recorded findings, with the context you need before acting."
        case .quarantine: "Isolated files, ready for review or safe restoration."
        case .history: "Your retained scan records, including incomplete coverage."
        case .settings: "Detection, exclusions, and the way this Mac is scanned."
        }
    }
    @ViewBuilder private var pageContent: some View {
        switch page {
        case .overview: OverviewView(state: state, onOpenScan: { scan in historySelection = scan.id; state.selectedPage = .history })
        case .scan: ScanView(state: state)
        case .detections: HostHistorySection(moved: false, history: hostHistory, state: state, onRefresh: reloadHostHistory) { DetectionsView(state: state) }
        case .quarantine: HostHistorySection(moved: true, history: hostHistory, state: state, onRefresh: reloadHostHistory) { QuarantineView(state: state) }
        case .history: HistoryView(state: state, initialSelection: historySelection)
        case .settings: SettingsView(state: state)
        }
    }
}

struct MessageBanner: View {
    let message: String
    let isError: Bool
    let dismiss: () -> Void
    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: isError ? "exclamationmark.triangle" : "info.circle").foregroundStyle(isError ? .orange : ClamTheme.blue)
            Text(message).font(.system(size: 12)).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
            Button(action: dismiss) { Image(systemName: "xmark") }.buttonStyle(ClamPressStyle()).accessibilityLabel("Dismiss message")
        }.padding(14).background(isError ? Color.orange.opacity(0.08) : ClamTheme.blue.opacity(0.07))
    }
}

struct OverviewView: View {
    @Bindable var state: AppState
    var onOpenScan: ((ScanRecord) -> Void)? = nil
    private var loading: Bool { state.engine.version.hasPrefix("Checking engine") }
    var body: some View {
        GeometryReader { geometry in
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 14), count: geometry.size.width >= 560 ? 3 : 1), spacing: 14) {
                        metric("App scans", value: loading ? nil : state.scans.count.formatted(), symbol: "clock.arrow.circlepath")
                        metric("App findings", value: loading ? nil : state.findings.count.formatted(), symbol: "doc.text.magnifyingglass")
                        metric("Managed vault", value: loading ? nil : state.quarantine.count.formatted(), symbol: "archivebox")
                    }
                    ClamPanel(padding: 24, radius: 15) {
                        VStack(alignment: .leading, spacing: 20) {
                            HStack {
                                ClamSectionHeading(title: "Recent app scans", detail: "Host logs are shown separately in Host History")
                                Spacer()
                                Button("View all") { state.selectedPage = .history }.buttonStyle(ClamPressStyle()).font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
                            }
                            if loading {
                                EngineLoadingPlaceholder(title: "Loading scan history…", accessibilityText: "Loading retained scan history").frame(minHeight: 130)
                            } else if state.scans.isEmpty {
                                ClamEmptyState(title: "Your first scan starts here.", detail: "Choose files or run a quick scan. Results will record the files inspected, findings, and any coverage errors.", symbol: "doc.text.magnifyingglass").frame(minHeight: 130)
                            } else {
                                RecentScansTable(records: Array(state.scans.prefix(5)), onSelect: { scan in if let onOpenScan { onOpenScan(scan) } else { state.selectedPage = .history } }).frame(height: 215)
                            }
                            ViewThatFits(in: .horizontal) {
                                HStack(spacing: 8) { scanActions }
                                VStack(alignment: .leading, spacing: 8) { scanActions }
                            }.disabled(state.isScanning || state.engineIsPreparing)
                        }
                    }
                    if geometry.size.width >= 720 {
                        HStack(alignment: .top, spacing: 14) { engine; definitions }
                    } else { engine; definitions }
                    ClamPanel {
                        VStack(alignment: .leading, spacing: 12) {
                            HStack {
                                ClamSectionHeading(title: "Scheduled scanning", detail: state.settings.scheduleEnabled ? String(format: "Daily at %02d:00 local time", state.settings.scheduleHour) : "Daily quick scan is disabled")
                                Spacer()
                                Button("Settings") { state.selectedPage = .settings }.buttonStyle(ClamPressStyle()).font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
                            }
                            Text(state.schedulerStatus).font(.system(size: 12)).foregroundStyle(ClamTheme.muted)
                        }
                    }
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: "shield.slash").foregroundStyle(ClamTheme.muted)
                        Text("Real-time protection is unavailable in this development build. Files are inspected by manual and scheduled scans.").font(.system(size: 12)).foregroundStyle(ClamTheme.muted)
                    }
                    Text("App counts exclude host logs. Repeated app scans may record the same finding. This build runs with your account’s permissions. Full-disk scans may need Full Disk Access in System Settings.")
                        .font(.system(size: 11)).lineSpacing(4).foregroundStyle(ClamTheme.muted)
                }.padding(.horizontal, 32).padding(.bottom, 32)
            }
        }
    }
    private func metric(_ title: String, value: String?, symbol: String) -> some View {
        ClamPanel {
            VStack(alignment: .leading, spacing: 12) {
                Image(systemName: symbol).foregroundStyle(ClamTheme.accent)
                if let value { Text(value).font(.system(size: 27, weight: .medium, design: .rounded)).monospacedDigit() }
                else { RoundedRectangle(cornerRadius: 5).fill(ClamTheme.ink.opacity(0.07)).frame(width: 65, height: 27).accessibilityLabel("Loading") }
                Text(title).font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
            }
        }
    }
    @ViewBuilder private var scanActions: some View {
        Button("Quick Scan", systemImage: "bolt") { state.quickScan() }.buttonStyle(ClamActionStyle())
        Button("Choose Files…", systemImage: "folder") { state.chooseScan() }.buttonStyle(ClamActionStyle(primary: false))
    }
    private var engine: some View {
        ClamPanel {
            VStack(alignment: .leading, spacing: 14) {
                ClamSectionHeading(title: "Scan engine", detail: state.engineStatusTitle)
                if state.engineIsPreparing { EngineLoadingPlaceholder(lines: 2) }
                Text(state.engine.version).font(.system(size: 12)).foregroundStyle(ClamTheme.muted).textSelection(.enabled)
                Text("On-demand and scheduled inspection").font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
            }
        }
    }
    private var definitions: some View {
        ClamPanel {
            VStack(alignment: .leading, spacing: 14) {
                ClamSectionHeading(title: "Definitions")
                Text(state.engine.signatureStatus).font(.system(size: 12)).foregroundStyle(ClamTheme.muted).textSelection(.enabled)
                Text(state.definitionUpdateStatus).font(.system(size: 11)).foregroundStyle(ClamTheme.muted).textSelection(.enabled)
                if let message = state.updateMessage { Text(message).font(.system(size: 11)).foregroundStyle(ClamTheme.muted).textSelection(.enabled) }
                Button(state.isUpdating ? "Updating…" : "Check for updates") { state.updateDefinitions() }.buttonStyle(ClamActionStyle(primary: false)).disabled(state.isUpdating)
            }
        }
    }
}
