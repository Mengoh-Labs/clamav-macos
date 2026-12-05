import ClamAVCore
import SwiftUI


extension View {
    func recordDetails<Details: View>(isPresented: Bool, @ViewBuilder details: () -> Details) -> some View {
        modifier(RecordDetailsLayout(isPresented: isPresented, details: details()))
    }
}

private struct RecordDetailsLayout<Details: View>: ViewModifier {
    let isPresented: Bool
    let details: Details
    func body(content: Content) -> some View {
        GeometryReader { bounds in
            let compact = bounds.size.width < 720
            HStack(spacing: 0) {
                content
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .accessibilityHidden(compact && isPresented)
                if isPresented && !compact {
                    Divider()
                    details.frame(width: min(400, bounds.size.width * 0.41))
                }
            }
            .overlay {
                if compact && isPresented {
                    details.frame(maxWidth: .infinity, maxHeight: .infinity).background(ClamTheme.surface)
                }
            }
        }
    }
}

struct RecordSkeleton: View {
    let label: String
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(label).font(.caption).foregroundStyle(.secondary).padding(.vertical, 8)
            ForEach(0..<5) { row in
                HStack(spacing: 16) {
                    ForEach(0..<3) { column in
                        GeometryReader { bounds in
                            Capsule().fill(.secondary.opacity(0.15))
                                .frame(width: bounds.size.width * ((row + column).isMultiple(of: 2) ? 0.82 : 0.61), height: 8)
                        }.frame(height: 8)
                    }
                }.padding(.vertical, 9)
                Divider()
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(label)
    }
}

struct WideTable<Content: View>: View {
    let minimumWidth: CGFloat
    @ViewBuilder var content: Content
    var body: some View {
        GeometryReader { geometry in
            ScrollView(.horizontal) {
                content.font(.system(size: 12)).scrollContentBackground(.hidden)
                    .frame(width: max(minimumWidth, geometry.size.width), height: geometry.size.height)
            }
        }
    }
}

struct RecordToolbar<Actions: View>: View {
    let title: String
    let count: Int?
    @Binding var search: String
    let prompt: String
    @ViewBuilder var actions: Actions
    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack { Text(title).font(.system(size: 17, weight: .semibold)); Spacer(); if let count { Text(count.formatted()).font(.system(size: 11)).foregroundStyle(ClamTheme.muted) } else { RoundedRectangle(cornerRadius: 3).fill(ClamTheme.ink.opacity(0.07)).frame(width: 24, height: 9).accessibilityLabel("Loading records") } }
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 12) { ClamSearchField(text: $search, prompt: prompt).frame(minWidth: 170, maxWidth: 360); Spacer(minLength: 8); actions }
                VStack(alignment: .leading, spacing: 12) { ClamSearchField(text: $search, prompt: prompt); HStack(spacing: 8) { actions } }
            }
        }.padding(.horizontal, 20).padding(.top, 20).padding(.bottom, 16)
    }
}

struct RecentScansTable: View {
    let records: [ScanRecord]
    var onSelect: ((ScanRecord) -> Void)? = nil
    @State private var selection: UUID?
    var body: some View {
        WideTable(minimumWidth: 780) {
            Table(records, selection: $selection) {
                TableColumn("Started") { Text($0.startedAt, format: .dateTime.month().day().hour().minute()).padding(.vertical, 7) }.width(145)
                TableColumn("Scan") { Text($0.kind.rawValue.capitalized) }.width(80)
                TableColumn("Status") { Text($0.state.rawValue.capitalized) }.width(100)
                TableColumn("Files") { Text($0.scannedFiles.formatted()).monospacedDigit() }.width(75)
                TableColumn("Findings") { Text($0.findings.count.formatted()).monospacedDigit() }.width(75)
                TableColumn("Errors") { Text($0.errors.count.formatted()).monospacedDigit().foregroundStyle($0.errors.isEmpty ? ClamTheme.muted : .orange) }.width(70)
                TableColumn("Requested paths") { Text($0.paths.joined(separator: ", ")).help($0.paths.joined(separator: "\n")) }.width(min: 220, ideal: 300)
            }.tableStyle(.inset(alternatesRowBackgrounds: true)).accessibilityLabel("Recent scan records")
        }.clipShape(RoundedRectangle(cornerRadius: 8))
        .onChange(of: selection) { _, id in if let record = records.first(where: { $0.id == id }) { onSelect?(record) } }
        .accessibilityHint("Select a scan to view its history details")
    }
}

struct DetectionsView: View {
    @Bindable var state: AppState
    @State private var search = ""
    @State private var selection: UUID?
    @State private var pending: ScanFinding?
    private var loading: Bool { state.engine.version.hasPrefix("Checking engine") }
    private var filtered: [ScanFinding] { state.findings.filter { search.isEmpty || "\($0.path) \($0.signature) \($0.kind.displayName)".localizedCaseInsensitiveContains(search) } }
    private var selected: ScanFinding? { filtered.first { $0.id == selection } }
    var body: some View {
        VStack(spacing: 14) {
            VStack(spacing: 0) {
                RecordToolbar(title: "Recorded findings", count: loading ? nil : filtered.count, search: $search, prompt: "Search signature, kind, or path") {
                    Button("Quarantine…", systemImage: "archivebox") { pending = selected }.buttonStyle(ClamActionStyle(primary: false)).disabled(selected == nil || state.isMutating)
                }
                if loading {
                    RecordSkeleton(label: "Loading retained records").padding(.horizontal, 20).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                } else if filtered.isEmpty {
                    ClamEmptyState(title: search.isEmpty ? "No findings recorded." : "No matching findings.", detail: search.isEmpty ? "Findings appear here after a scan. An empty list does not describe the safety of this Mac." : "Try another signature, finding type, or file path.", symbol: "doc.text.magnifyingglass")
                } else {
                    WideTable(minimumWidth: 1100) {
                        Table(filtered, selection: $selection) {
                            TableColumn("Signature") { Text($0.signature).padding(.vertical, 7) }.width(min: 190, ideal: 230)
                            TableColumn("Kind") { Text($0.kind.displayName) }.width(min: 145, ideal: 155)
                            TableColumn("Path") { Text($0.path).help($0.path) }.width(min: 250, ideal: 330)
                            TableColumn("Detected") { Text($0.detectedAt, format: .dateTime.month().day().hour().minute()) }.width(150)
                            TableColumn("Status") { finding in Text(state.quarantine.contains { $0.originalPath == finding.path && $0.signature == finding.signature } ? "Quarantined" : "Recorded") }.width(110)
                        }.tableStyle(.inset(alternatesRowBackgrounds: true)).accessibilityLabel("Recorded scan findings")
                    }
                }
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
        }.padding(.horizontal, 32).padding(.bottom, 32)
        .onChange(of: search) { _, _ in selection = nil }
        .recordDetails(isPresented: selected != nil) {
            if let finding = selected {
                FileDetailsView(evidence: .finding(finding), onClose: { selection = nil },
                                onAddException: { addExactFileException(finding.path, state: state) }, actionsEnabled: !state.isMutating)
                    .id(finding.id)
            }
        }
        .alert("Quarantine this file?", isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } }), presenting: pending) { finding in
            Button("Cancel", role: .cancel) { pending = nil }
            Button("Quarantine", role: .destructive) { state.quarantineFinding(finding); pending = nil }
        } message: { finding in Text("Move \(finding.path) into the private quarantine vault. The file is verified before it is moved.") }
    }
}

struct QuarantineView: View {
    @Bindable var state: AppState
    @State private var search = ""
    @State private var selection: UUID?
    @State private var pending: QuarantineItem?
    @State private var deleting = false
    private var loading: Bool { state.engine.version.hasPrefix("Checking engine") }
    private var filtered: [QuarantineItem] { state.quarantine.filter { search.isEmpty || "\($0.originalPath) \($0.signature) \($0.sha256)".localizedCaseInsensitiveContains(search) } }
    private var selected: QuarantineItem? { filtered.first { $0.id == selection } }
    var body: some View {
        VStack(spacing: 14) {
            VStack(spacing: 0) {
                RecordToolbar(title: "Isolated files", count: loading ? nil : filtered.count, search: $search, prompt: "Search signature, path, or hash") {
                    Button("Release…", systemImage: "arrow.uturn.backward") { deleting = false; pending = selected }.buttonStyle(ClamActionStyle(primary: false)).disabled(selected == nil || state.isMutating)
                    Button("Delete…", systemImage: "trash", role: .destructive) { deleting = true; pending = selected }.buttonStyle(ClamActionStyle(primary: false)).disabled(selected == nil || state.isMutating)
                }
                if loading {
                    RecordSkeleton(label: "Loading retained records").padding(.horizontal, 20).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                } else if filtered.isEmpty {
                    ClamEmptyState(title: search.isEmpty ? "Quarantine is empty." : "No matching files.", detail: search.isEmpty ? "Quarantine a recorded finding to isolate its file. You can review its original path and signature here before restoring or deleting it." : "Try another signature, original path, or SHA-256 hash.", symbol: "archivebox")
                } else {
                    WideTable(minimumWidth: 1080) {
                        Table(filtered, selection: $selection) {
                            TableColumn("Signature") { Text($0.signature).padding(.vertical, 7) }.width(min: 180, ideal: 220)
                            TableColumn("Original path") { Text($0.originalPath).help($0.originalPath) }.width(min: 280, ideal: 350)
                            TableColumn("Quarantined") { Text($0.quarantinedAt, format: .dateTime.month().day().hour().minute()) }.width(150)
                            TableColumn("SHA-256") { Text($0.sha256).font(.system(size: 11, design: .monospaced)) }.width(min: 280, ideal: 340)
                        }.tableStyle(.inset(alternatesRowBackgrounds: true)).accessibilityLabel("Quarantined files")
                    }
                }
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
        }.padding(.horizontal, 32).padding(.bottom, 32)
        .onChange(of: search) { _, _ in selection = nil }
        .recordDetails(isPresented: selected != nil) {
            if let item = selected {
                FileDetailsView(evidence: .quarantine(item), onClose: { selection = nil },
                                onRelease: { deleting = false; pending = item },
                                onAddException: { addExactFileException(item.originalPath, state: state) }, actionsEnabled: !state.isMutating)
                    .id(item.id)
            }
        }
        .alert(deleting ? "Permanently delete this file?" : "Release this file?", isPresented: Binding(get: { pending != nil }, set: { if !$0 { pending = nil } }), presenting: pending) { item in
            Button("Cancel", role: .cancel) { pending = nil }
            Button(deleting ? "Delete Permanently" : "Release", role: .destructive) { if deleting { state.deleteItem(item) } else { state.restoreItem(item) }; pending = nil }
        } message: { item in Text(deleting ? "This permanently removes the quarantined copy of \(item.originalPath). This cannot be undone." : FileEvidence.quarantine(item).releaseSummary) }
    }
}

struct HistoryView: View {
    @Bindable var state: AppState
    var initialSelection: UUID? = nil
    @State private var search = ""
    @State private var selection: UUID?
    private var loading: Bool { state.engine.version.hasPrefix("Checking engine") }
    private var filtered: [ScanRecord] { state.scans.filter { search.isEmpty || "\($0.kind.rawValue) \($0.trigger?.rawValue ?? "manual") \($0.state.rawValue) \($0.paths.joined(separator: " ")) \($0.errors.joined(separator: " "))".localizedCaseInsensitiveContains(search) } }
    var body: some View {
        VStack(spacing: 14) {
            VStack(spacing: 0) {
                RecordToolbar(title: "Retained scan records", count: loading ? nil : filtered.count, search: $search, prompt: "Search path, kind, status, or error") { EmptyView() }
                if loading {
                    RecordSkeleton(label: "Loading retained records").padding(.horizontal, 20).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                } else if filtered.isEmpty {
                    ClamEmptyState(title: search.isEmpty ? "No scan history yet." : "No matching scans.", detail: search.isEmpty ? "Run a scan to record inspected paths, findings, skipped entries, and coverage errors." : "Try another path, scan kind, status, or error.", symbol: "clock.arrow.circlepath")
                } else {
                    WideTable(minimumWidth: 1320) {
                        Table(filtered, selection: $selection) {
                            TableColumn("Started") { Text($0.startedAt, format: .dateTime.month().day().hour().minute()).padding(.vertical, 7) }.width(150)
                            TableColumn("Kind") { Text($0.kind.rawValue.capitalized) }.width(90)
                            TableColumn("Trigger") { Text($0.trigger?.rawValue.capitalized ?? "Manual (legacy)") }.width(130)
                            TableColumn("Status") { Text($0.state.rawValue.capitalized) }.width(110)
                            TableColumn("Requested paths") { Text($0.paths.joined(separator: ", ")).help($0.paths.joined(separator: "\n")) }.width(min: 260, ideal: 400)
                            TableColumn("Files") { Text($0.scannedFiles.formatted()).monospacedDigit() }.width(80)
                            TableColumn("Skipped") { Text($0.skippedEntries.map { $0.formatted() } ?? "Unknown") }.width(90)
                            TableColumn("Findings") { Text($0.findings.count.formatted()).monospacedDigit() }.width(80)
                            TableColumn("Errors") { Text($0.errors.count.formatted()).monospacedDigit().foregroundStyle($0.errors.isEmpty ? ClamTheme.muted : .orange) }.width(80)
                        }.tableStyle(.inset(alternatesRowBackgrounds: true)).accessibilityLabel("Scan history and coverage")
                    }.frame(minHeight: 120)
                }
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
        }.padding(.horizontal, 32).padding(.bottom, 32)
        .onChange(of: search) { _, _ in selection = nil }
        .onAppear { if let initialSelection { selection = initialSelection } }
        .recordDetails(isPresented: filtered.contains { $0.id == selection }) {
            if let scan = filtered.first(where: { $0.id == selection }) {
                VStack(spacing: 0) {
                    HStack { Text("Scan details").font(.headline); Spacer(); Button { selection = nil } label: { Image(systemName: "xmark") }.buttonStyle(.borderless).frame(width: 28, height: 28).accessibilityLabel("Close scan details") }.padding(16)
                    Divider()
                    ScrollView { ScanDetail(scan: scan, state: state).id(scan.id).padding(16) }
                }.inspectorColumnWidth(min: 280, ideal: 370, max: 620).onExitCommand { selection = nil }
            }
        }
    }
}
