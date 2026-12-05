import AppKit
import ClamAVCore
import SwiftUI

struct ScanView: View {
    @Bindable var state: AppState
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                ClamPanel(padding: 0) {
                    VStack(spacing: 0) {
                        scope("Quick Scan", detail: "Downloads, Desktop, and Documents", symbol: "bolt", action: state.quickScan)
                        Divider().opacity(0.3).padding(.leading, 70)
                        scope("Full Scan", detail: "This Mac, including accessible user files", symbol: "internaldrive") { state.startScan(paths: ["/"], kind: .full) }
                        Divider().opacity(0.3).padding(.leading, 70)
                        scope("Choose Files or Folders…", detail: "Inspect a specific file or location", symbol: "folder", action: state.chooseScan)
                    }.disabled(state.isScanning || state.engineIsPreparing)
                }
                SavedScanLocations(state: state)
                if state.engineIsPreparing && !state.isScanning {
                    ClamPanel { EngineLoadingPlaceholder() }
                }
                if state.isScanning {
                    ClamPanel {
                        VStack(alignment: .leading, spacing: 18) {
                            HStack {
                                ClamSectionHeading(title: "Scan in progress", detail: "Files are inspected with your account’s permissions.")
                                Spacer()
                                Button("Cancel Scan", role: .destructive) { state.cancelScan() }.buttonStyle(ClamActionStyle(primary: false))
                            }
                            ProgressView().progressViewStyle(.linear).accessibilityLabel("Scanning; total progress is not known")
                            if let scan = state.activeScan {
                                Text("\(scan.scannedFiles.formatted()) files inspected, \(scan.findings.count.formatted()) findings recorded.").font(.system(size: 12)).monospacedDigit()
                                ForEach(scan.paths, id: \.self) { Text($0).font(.system(size: 11, design: .monospaced)).foregroundStyle(ClamTheme.muted).textSelection(.enabled) }
                            } else { Text("Preparing the scan…").font(.system(size: 12)).foregroundStyle(ClamTheme.muted) }
                        }
                    }
                }
                if let scan = state.scans.first {
                    ScanDetail(scan: scan, state: state).id(scan.id)
                } else if !state.engineIsPreparing {
                    ClamPanel(padding: 0) { ClamEmptyState(title: "Choose a place to start.", detail: "Scan results will include inspected files, findings, skipped entries, and coverage errors.", symbol: "doc.text.magnifyingglass") }
                }
                Text("Protected folders may require Full Disk Access. Review skipped entries and coverage errors in the scan record.")
                    .font(.system(size: 11)).lineSpacing(4).foregroundStyle(ClamTheme.muted)
            }.padding(.horizontal, 32).padding(.bottom, 32)
        }
    }
    private func scope(_ title: String, detail: String, symbol: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 16) {
                Image(systemName: symbol).font(.system(size: 19, weight: .light)).foregroundStyle(ClamTheme.accent)
                    .frame(width: 34, height: 34)
                VStack(alignment: .leading, spacing: 5) {
                    Text(title).font(.system(size: 14, weight: .medium))
                    Text(detail).font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
                }
                Spacer(minLength: 8)
                Image(systemName: "chevron.right").font(.system(size: 10, weight: .semibold)).foregroundStyle(ClamTheme.muted)
            }.padding(20).frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
        }
        .buttonStyle(ClamPressStyle())
        .accessibilityLabel(title)
        .accessibilityHint(detail)
    }
}

private struct SavedScanLocations: View {
    @Bindable var state: AppState
    @AppStorage("clamav.scan.savedLocations") private var encodedLocations = Data()
    private var locations: [String] {
        (try? JSONDecoder().decode([String].self, from: encodedLocations)) ?? []
    }
    private func save(_ paths: [String]) {
        do { encodedLocations = try JSONEncoder().encode(paths) }
        catch { state.errorMessage = error.localizedDescription }
    }
    private func chooseLocations() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = true
        panel.prompt = "Save locations"
        panel.begin { response in
            guard response == .OK else { return }
            var paths = locations
            for url in panel.urls {
                let path = url.standardizedFileURL.path
                if !paths.contains(path) { paths.append(path) }
            }
            save(paths)
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Saved scan locations").font(.headline)
                Spacer()
                Button("Add…", action: chooseLocations)
            }
            ForEach(locations, id: \.self) { path in
                HStack {
                    Text(path).lineLimit(2).truncationMode(.middle).help(path)
                    Spacer()
                    Button("Scan") { state.startScan(paths: [path], kind: .custom) }
                        .disabled(state.isScanning || state.engineIsPreparing)
                        .accessibilityLabel("Scan " + path)
                    Button { save(locations.filter { $0 != path }) } label: { Image(systemName: "minus.circle") }
                        .buttonStyle(.borderless).accessibilityLabel("Remove saved location " + path)
                }
            }
        }.padding(.horizontal, 20)
    }
}

struct ScanDetail: View {
    let scan: ScanRecord
    @Bindable var state: AppState
    @State private var findingToInspect: ScanFinding?
    @State private var pendingQuarantine: ScanFinding?
    @State private var showAllFindings = false
    @State private var showAllErrors = false
    @State private var showAllPaths = false
    var body: some View {
        ClamPanel {
            VStack(alignment: .leading, spacing: 20) {
                HStack(alignment: .firstTextBaseline) {
                    ClamSectionHeading(title: "Scan record", detail: "\(scan.kind.rawValue.capitalized) scan · \(scan.trigger?.rawValue.capitalized ?? "Manual (legacy)")")
                    Spacer()
                    Text(scan.state.rawValue.capitalized).font(.system(size: 12, weight: .medium))
                        .foregroundStyle(scan.state == .failed ? .orange : ClamTheme.ink)
                }
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 105), alignment: .leading)], alignment: .leading, spacing: 16) {
                    measurement("Files inspected", value: scan.scannedFiles.formatted())
                    measurement("Findings", value: scan.findings.count.formatted())
                    measurement("Skipped", value: scan.skippedEntries.map { $0.formatted() } ?? "Unknown")
                    measurement("Coverage errors", value: scan.errors.count.formatted())
                }
                Divider().opacity(0.3)
                VStack(spacing: 9) {
                    LabeledContent("Started", value: scan.startedAt.formatted(date: .abbreviated, time: .shortened))
                    if let finished = scan.finishedAt { LabeledContent("Finished", value: finished.formatted(date: .abbreviated, time: .shortened)) }
                }.font(.system(size: 12)).foregroundStyle(ClamTheme.muted)
                VStack(alignment: .leading, spacing: 8) {
                    Text("Requested paths").font(.system(size: 12, weight: .semibold))
                    ForEach(showAllPaths ? scan.paths : Array(scan.paths.prefix(3)), id: \.self) { path in Text(path).font(.system(size: 11, design: .monospaced)).foregroundStyle(ClamTheme.muted).textSelection(.enabled) }
                    if scan.paths.count > 3 { Button(showAllPaths ? "Show fewer paths" : "Show all \(scan.paths.count) paths") { showAllPaths.toggle() }.buttonStyle(ClamPressStyle()).font(.system(size: 11)) }
                }
                if let outcome = scan.responseOutcome {
                    LabeledContent("Malware response", value: outcome.replacingOccurrences(of: "_", with: " ").capitalized)
                    if let error = scan.responseError { Text(error).font(.caption).textSelection(.enabled) }
                }
                if !scan.findings.isEmpty {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("Affected files").font(.headline)
                        ForEach(showAllFindings ? scan.findings : Array(scan.findings.prefix(5))) { finding in
                            VStack(alignment: .leading, spacing: 6) {
                                Text(finding.signature).font(.subheadline.bold())
                                Text(finding.path).font(.caption).textSelection(.enabled)
                                HStack {
                                    Button("Inspect") { findingToInspect = finding }
                                    if finding.kind != .heuristic {
                                        Button("Quarantine…") { pendingQuarantine = finding }
                                            .disabled(state.isMutating)
                                    }
                                }
                            }
                            Divider()
                        }
                        if scan.findings.count > 5 {
                            Button(showAllFindings ? "Show fewer files" : "Show all affected files") { showAllFindings.toggle() }
                        }
                    }
                }
                if !scan.errors.isEmpty {
                    VStack(alignment: .leading, spacing: 10) {
                        Label("\(scan.errors.count) coverage errors", systemImage: "exclamationmark.triangle").font(.system(size: 12, weight: .semibold)).foregroundStyle(.orange)
                        ForEach(Array((showAllErrors ? scan.errors : Array(scan.errors.prefix(3))).enumerated()), id: \.offset) { _, error in Text(error).font(.system(size: 11)).foregroundStyle(ClamTheme.muted).textSelection(.enabled) }
                        if scan.errors.count > 3 { Button(showAllErrors ? "Show fewer errors" : "Show all \(scan.errors.count) errors") { showAllErrors.toggle() }.buttonStyle(ClamPressStyle()).font(.system(size: 11)) }
                    }
                }
                Text("Skipped counts describe encountered entries or subtree roots, not the number of descendants excluded from inspection.").font(.system(size: 11)).lineSpacing(4).foregroundStyle(ClamTheme.muted)
            }
        }
        .sheet(item: $findingToInspect) { finding in
            FileDetailsView(evidence: .finding(finding), onClose: { findingToInspect = nil },
                            onAddException: { addExactFileException(finding.path, state: state) },
                            actionsEnabled: !state.isMutating)
                .frame(minWidth: 320, idealWidth: 440, minHeight: 340, idealHeight: 540)
        }
        .alert("Quarantine this file?", isPresented: Binding(get: { pendingQuarantine != nil }, set: { if !$0 { pendingQuarantine = nil } }), presenting: pendingQuarantine) { finding in
            Button("Cancel", role: .cancel) { pendingQuarantine = nil }
            Button("Quarantine", role: .destructive) { state.quarantineFinding(finding); pendingQuarantine = nil }
        } message: { finding in Text(finding.path + "\n" + finding.signature) }

    }
    private func measurement(_ label: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(value).font(.system(size: 22, weight: .medium, design: .rounded)).monospacedDigit()
            Text(label).font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}
