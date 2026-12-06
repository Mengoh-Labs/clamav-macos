import AppKit
import ClamAVCore
import SwiftUI

struct SettingsView: View {
    @Bindable var state: AppState
    @AppStorage(ClamAppearance.key) private var appearance = "system"
    @State private var section = "General"
    @State private var draft = AVSettings()
    @State private var exclusionPath = ""
    @State private var exclusionIsDirectory = true
    @State private var signatureName = ""
    @State private var signatureError: String?
    private var policyManaged: Bool { state.engine.policyManaged == true }
    private var hasChanges: Bool { draft != state.settings }

    var body: some View {
        VStack(spacing: 12) {
            ViewThatFits(in: .horizontal) {
                sectionPicker.pickerStyle(.segmented).fixedSize(horizontal: true, vertical: false)
                sectionPicker.pickerStyle(.menu).frame(maxWidth: .infinity, alignment: .leading)
            }.labelsHidden().controlSize(.large).padding(6)
                .frame(maxWidth: 720)
            Form {
                switch section {
                case "Detection": detection.listRowBackground(Color.clear)
                case "Exclusions": exclusions.listRowBackground(Color.clear)
                case "Schedule": schedule.listRowBackground(Color.clear)
                default: general.listRowBackground(Color.clear)
                }
            }.formStyle(.grouped).toggleStyle(.switch).scrollContentBackground(.hidden).frame(maxWidth: 800, maxHeight: .infinity)
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 10) {
                    saveActions
                    if hasChanges { Text("Unsaved changes").font(.system(size: 11)).foregroundStyle(ClamTheme.muted) }
                }.fixedSize(horizontal: true, vertical: false)
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 10) { saveActions; Spacer(minLength: 0) }
                    if hasChanges { Text("Unsaved changes").font(.system(size: 11)).foregroundStyle(ClamTheme.muted) }
                }
            }.frame(maxWidth: .infinity, alignment: .leading).padding(16)
                .frame(maxWidth: 800)
        }.padding(.horizontal, 20).padding(.bottom, 12).frame(maxWidth: .infinity, maxHeight: .infinity)
        .onAppear { draft = state.settings }
        .onChange(of: state.settings) { oldValue, newValue in if draft == oldValue { draft = newValue } }
    }

    private var sectionPicker: some View {
        Picker("Settings section", selection: $section) {
            Text("General").tag("General")
            Text("Detection").tag("Detection")
            Text("Exclusions").tag("Exclusions")
            Text("Schedule").tag("Schedule")
        }
    }
    @ViewBuilder private var saveActions: some View {
        Button(state.isMutating ? "Saving…" : "Save Settings") { state.saveSettings(draft) }
            .buttonStyle(ClamActionStyle()).disabled(!hasChanges || state.isMutating)
        Button("Discard Changes") { draft = state.settings; signatureError = nil }
            .buttonStyle(ClamActionStyle(primary: false)).disabled(!hasChanges || state.isMutating)
    }

    @ViewBuilder private var general: some View {
        Section("Appearance") {
            Picker("Theme", selection: $appearance) { Text("System").tag("system"); Text("Light").tag("light"); Text("Dark").tag("dark") }
            Text("Choose an appearance for ClamAV, or follow this Mac’s settings.").font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
        }
        Section("Definition updates") {
            Toggle("Check automatically for definition updates", isOn: Binding(get: { draft.automaticUpdatesEnabled != false }, set: { draft.automaticUpdatesEnabled = $0 })).disabled(!policyManaged)
            Text(policyManaged ? "Checks every six hours. Busy or failed checks are retried, and existing definitions remain available if an update fails." : "Automatic updates are controlled by your existing scan engine.").font(.system(size: 11)).lineSpacing(3).foregroundStyle(ClamTheme.muted)
            Text(state.definitionUpdateStatus).font(.system(size: 12)).foregroundStyle(ClamTheme.muted).textSelection(.enabled)
            Button(state.isUpdating ? "Checking…" : "Check for updates now") { state.updateDefinitions() }.disabled(state.isUpdating)
        }
        Section("Notifications") {
            Text("Detection notifications include the signature, finding type, and file path. Repeated findings for the same file and signature are suppressed.").font(.system(size: 12)).foregroundStyle(ClamTheme.muted)
            Text(state.notificationStatus).font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
            Button("Enable Detection Notifications…") { state.requestNotifications() }
            Text("Permission is requested only when you choose this action. Scheduled findings can open the installed app in the background to notify you.").font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
        }
        Section("System access") {
            LabeledContent("Real-time protection", value: "Unavailable")
            Text("Files are inspected by manual and scheduled scans. Full-disk scans may need Full Disk Access; inaccessible locations are reported in scan coverage.").font(.system(size: 11)).lineSpacing(3).foregroundStyle(ClamTheme.muted)
            Button("Open Privacy & Security") { if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") { NSWorkspace.shared.open(url) } }
        }
    }
    @ViewBuilder private var detection: some View {
        Section("Malware response") {
            Toggle("Monitor Downloads and quarantine confirmed malware", isOn: Binding(get: { draft.watchDownloads == true }, set: { draft.watchDownloads = $0 }))
            Text(state.malwareResponseStatus).font(.caption).foregroundStyle(.secondary)
        }
        Section("Finding types") {
            Toggle("Detect potentially unwanted applications", isOn: $draft.detectPUA).disabled(!policyManaged)
            Text("Potentially unwanted applications are classified separately from malware. Review the signature and path before quarantining.").font(.system(size: 11)).lineSpacing(3).foregroundStyle(ClamTheme.muted)
        }
        Section("Additional alerts") {
            Toggle("Report encrypted archives", isOn: $draft.alertEncryptedArchives).disabled(!policyManaged)
            Toggle("Report broken executables", isOn: $draft.alertBrokenExecutables).disabled(!policyManaged)
            Text("Heuristic alerts describe suspicious characteristics; they do not prove malware.").font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
        }
        Section("Scan policy") {
            LabeledContent("Detection settings", value: policyManaged ? "Managed by ClamAV" : "Controlled by existing engine")
            Text(policyManaged ? "Changes apply to new scans after you save." : "These saved preferences cannot change an external engine’s policy. Path exclusions are still applied by Bivalva.").font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
        }
    }
    @ViewBuilder private var exclusions: some View {
        Section("Excluded paths") {
            Text("Exclude an exact file, or a directory and its descendants. Similarly named neighboring paths remain in scope.").font(.system(size: 12)).lineSpacing(3).foregroundStyle(ClamTheme.muted)
            if draft.exclusions.isEmpty { Text("No exclusions").font(.system(size: 12)).foregroundStyle(ClamTheme.muted) }
            ForEach(draft.exclusions) { exclusion in
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: exclusion.isDirectory ? "folder" : "doc").foregroundStyle(ClamTheme.muted)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(exclusion.path).font(.system(size: 11, design: .monospaced)).textSelection(.enabled)
                        Text(exclusion.isDirectory ? "Directory and descendants" : "Exact file").font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
                    }
                    Spacer()
                    Button(role: .destructive) { draft.exclusions.removeAll { $0.id == exclusion.id } } label: { Image(systemName: "minus.circle") }.buttonStyle(.borderless).accessibilityLabel("Remove exclusion for \(exclusion.path)")
                }.padding(.vertical, 4)
            }
        }
        Section("Add an exclusion") {
            TextField("Absolute path", text: $exclusionPath, prompt: Text("/Users/name/path")).accessibilityLabel("New exclusion absolute path")
            ViewThatFits(in: .horizontal) { HStack { exclusionControls }; VStack(alignment: .leading) { exclusionControls } }
            Text("Exclusions reduce scan coverage. Use the narrowest path needed, then save your changes.").font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
        }
        Section("Signature exceptions") {
            Text("An exception disables that exact database signature for every scanned file. Runtime heuristic alerts are controlled under Detection.")
                .font(.system(size: 12)).lineSpacing(3).foregroundStyle(ClamTheme.muted)
                .fixedSize(horizontal: false, vertical: true)
            if draft.effectiveSignatureExceptions.isEmpty {
                Text("No signature exceptions").font(.system(size: 12)).foregroundStyle(ClamTheme.muted)
            }
            ForEach(draft.effectiveSignatureExceptions) { exception in
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "checkmark.shield").foregroundStyle(ClamTheme.muted)
                    Text(exception.signature).font(.system(size: 11, design: .monospaced))
                        .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Button(role: .destructive) {
                        draft.signatureExceptions = draft.effectiveSignatureExceptions.filter { $0.id != exception.id }
                    } label: { Image(systemName: "minus.circle") }
                    .buttonStyle(.borderless).disabled(!policyManaged || state.isMutating)
                    .accessibilityLabel("Remove signature exception for \(exception.signature)")
                }.padding(.vertical, 4)
            }
            ViewThatFits(in: .horizontal) {
                HStack { signatureField; signatureAddButton }
                VStack(alignment: .leading, spacing: 8) { signatureField; signatureAddButton }
            }.disabled(!policyManaged || state.isMutating)
            if let signatureError { Text(signatureError).font(.system(size: 11)).foregroundStyle(.red) }
            Text(policyManaged ? "Use the complete signature name, then save to reload the owned engine. The displayed .UNOFFICIAL suffix is removed automatically." : "Signature exceptions require the owned ClamAV engine.")
                .font(.system(size: 11)).foregroundStyle(ClamTheme.muted)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
    @ViewBuilder private var schedule: some View {
        Section("Daily quick scan") {
            Toggle("Enable daily quick scan", isOn: $draft.scheduleEnabled)
            Picker("Local start time", selection: $draft.scheduleHour) { ForEach(0..<24, id: \.self) { hour in Text(String(format: "%02d:00", hour)).tag(hour) } }.disabled(!draft.scheduleEnabled)
            Text("Scans Downloads, Desktop, and Documents once per local day at or after the selected hour. Busy scans or updates are retried.").font(.system(size: 11)).lineSpacing(3).foregroundStyle(ClamTheme.muted)
        }
        Section("Schedule status") {
            Text(state.schedulerStatus).font(.system(size: 12)).foregroundStyle(ClamTheme.muted).textSelection(.enabled)
            Text("Runs while you are logged in, even when the console is closed. This Mac must be awake; missed start times are checked when the service resumes. Inaccessible paths remain visible in coverage errors.").font(.system(size: 11)).lineSpacing(3).foregroundStyle(ClamTheme.muted)
        }
    }
    private var signatureField: some View {
        TextField("Exact signature", text: $signatureName, prompt: Text("PUA.Win.Trojan.Xored-1"))
            .accessibilityLabel("New exact signature exception")
            .onSubmit { addSignatureException() }
    }
    private var signatureAddButton: some View {
        Button("Add Signature") { addSignatureException() }.disabled(signatureName.isEmpty)
    }
    private func addSignatureException() {
        guard policyManaged, !state.isMutating else { return }
        do {
            let canonical = try SignatureException.canonicalName(signatureName)
            guard !draft.effectiveSignatureExceptions.contains(where: { $0.signature == canonical }) else {
                signatureError = "This exact signature exception is already present."
                return
            }
            draft.signatureExceptions = draft.effectiveSignatureExceptions + [SignatureException(signature: canonical)]
            signatureName = ""
            signatureError = nil
        } catch { signatureError = error.localizedDescription }
    }

    @ViewBuilder private var exclusionControls: some View {
        Toggle("Directory", isOn: $exclusionIsDirectory).toggleStyle(.checkbox)
        Button("Add Path") { addExclusion() }.disabled(!exclusionPath.hasPrefix("/"))
        Button("Choose…", systemImage: "folder") { chooseExclusion() }
    }

    private func addExclusion() {
        let path = URL(fileURLWithPath: exclusionPath).standardizedFileURL.path
        guard path.hasPrefix("/"), !exclusionPath.isEmpty else { return }
        guard !draft.exclusions.contains(where: { $0.path == path && $0.isDirectory == exclusionIsDirectory }) else { return }
        draft.exclusions.append(PathExclusion(path: path, isDirectory: exclusionIsDirectory))
        exclusionPath = ""
    }

    private func chooseExclusion() {
        let panel = NSOpenPanel()
        panel.title = "Choose a path to exclude"
        panel.prompt = "Add Exclusion"
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        let completion: (NSApplication.ModalResponse) -> Void = { [panel] response in
            guard response == .OK, let url = panel.url else { return }
            exclusionPath = url.path
            exclusionIsDirectory = (try? url.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) ?? false
            addExclusion()
        }
        let window = state.activateForPicker()
        Task { @MainActor in
            await Task.yield()
            if let window { panel.beginSheetModal(for: window, completionHandler: completion) }
            else { panel.begin(completionHandler: completion) }
        }
    }
}
