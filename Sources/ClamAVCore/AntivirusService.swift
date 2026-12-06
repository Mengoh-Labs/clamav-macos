import Foundation
import CryptoKit
import Darwin

private struct Evidence: Codable, Sendable { var sha256: String }
private struct VaultMetadata: Codable, Sendable, Equatable {
    // Optional fields decode older inventories without silently inventing lost metadata.
    var schemaVersion: Int?
    var permissions: UInt16
    var modifiedAt: Date?
    var uid: UInt32?
    var gid: UInt32?
    var xattrs: [String: Data]?
    var aclText: String?
    var integrity: String?
}
private struct DurableState: Codable, Sendable {
    var settings = AVSettings()
    var scans: [ScanRecord] = []
    var quarantine: [QuarantineItem] = []
    var evidence: [String: Evidence] = [:]
    var metadata: [String: VaultMetadata] = [:]
}

/// A single owner per state directory. IPC/privileged service installation is a separate component.
private final class StateOwnership: @unchecked Sendable {
    let fd: Int32
    init(directory: URL) throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try PathPolicy.noSymlinks(directory.path)
        var info = stat()
        guard lstat(directory.path, &info) == 0, info.st_uid == geteuid(), info.st_mode & S_IFMT == S_IFDIR,
              info.st_mode & 0o077 == 0 else { throw AntivirusError.unsafePath("State directory must be owned by this user with private permissions (0700).") }
        try PathPolicy.requireEmptyACL(directory.path)
        let path = directory.appendingPathComponent("owner.lock").path
        let lockFD = open(path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard lockFD >= 0 else { throw AntivirusError.invalidState("Cannot open state ownership lock.") }
        guard flock(lockFD, LOCK_EX | LOCK_NB) == 0 else {
            Darwin.close(lockFD)
            throw AntivirusError.invalidState("Another app or CLI owns this state directory. Close it before starting another instance; shared service IPC is not installed.")
        }
        fd = lockFD
    }
    deinit { flock(fd, LOCK_UN); Darwin.close(fd) }
}

public actor AntivirusService {
    public static var defaultStateDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/Mengoh/ClamAVMac", isDirectory: true)
    }
    private let directory: URL
    private let vault: URL
    private let scannerURL: URL?
    private let updaterURL: URL?
    private let clamdSocketPath: String
    private let managedEngine: ManagedEngine?
    private var startingManagedEngine = false
    private var ownership: StateOwnership?
    private var storageIssue: String?
    private var state = DurableState()
    private var activeScan: ScanRecord?
    private var cancellation: CancellationHandle?
    private var updating = false
    private var shuttingDown = false
    private var definitionCancellation: CancellationHandle?
    private var signatureStatus = "External development daemon: definitions, freshness, and engine policy are not managed by this application."
    private var daemonVersion = "ClamAV daemon has not responded."
    private var daemonAvailable = false
    private var lastProbeAt = Date.distantPast
    private let historyLimit = 100
    private let findingLimit = 2_000
    private let errorLimit = 500

    public init() {
        self.init(stateDirectory: Self.defaultStateDirectory)
    }
    /// Explicit scannerURL selects a supervised single-file process backend for tests or small development scans.
    /// Normal scans stream files to persistent clamd; this avoids reloading signatures for each file.
    public init(stateDirectory: URL, scannerURL: URL? = nil, updaterURL: URL? = nil, clamdSocketPath: String? = nil, managedDaemon: Bool = false) {
        directory = URL(fileURLWithPath: PathPolicy.normalized(stateDirectory.path), isDirectory: true)
        vault = directory.appendingPathComponent("Quarantine", isDirectory: true)
        let resources = Bundle.main.resourceURL
        let bundledScanner = resources?.appendingPathComponent("Engine/bin/clamscan")
        let managing = managedDaemon && scannerURL == nil && clamdSocketPath == nil
        self.scannerURL = scannerURL ?? (managing ? nil : bundledScanner).flatMap { FileManager.default.isExecutableFile(atPath: $0.path) ? $0 : nil }
        let bundledUpdater = resources?.appendingPathComponent("Engine/bin/freshclam")
        self.updaterURL = updaterURL ?? bundledUpdater.flatMap { FileManager.default.isExecutableFile(atPath: $0.path) ? $0 : nil }
            ?? ["/opt/homebrew/bin/freshclam", "/usr/local/bin/freshclam"].first(where: { FileManager.default.isExecutableFile(atPath: $0) }).map { URL(fileURLWithPath: $0) }
        let engineDirectory = directory.appendingPathComponent("Engine", isDirectory: true)
        self.clamdSocketPath = managing ? engineDirectory.appendingPathComponent("clamd.socket").path : (clamdSocketPath ?? "/tmp/clamd.socket")
        self.managedEngine = managing ? ManagedEngine(configuration: .init(directory: engineDirectory, updaterURL: updaterURL)) : nil
        do {
            guard !managedDaemon || managing else { throw AntivirusError.invalidState("Managed daemon mode cannot be combined with an external scanner or socket override.") }
            ownership = try StateOwnership(directory: directory)
            if !FileManager.default.fileExists(atPath: vault.path) {
                try FileManager.default.createDirectory(at: vault, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
            }
            try PathPolicy.noSymlinks(vault.path)
            var vaultInfo = stat()
            guard lstat(vault.path, &vaultInfo) == 0, vaultInfo.st_uid == geteuid(), vaultInfo.st_mode & S_IFMT == S_IFDIR,
                  vaultInfo.st_mode & 0o077 == 0 else { throw AntivirusError.unsafePath("Quarantine vault must be private and owned by this user.") }
            try PathPolicy.requireEmptyACL(vault.path)
            let file = directory.appendingPathComponent("state.json")
            if FileManager.default.fileExists(atPath: file.path) {
                let fd = try PathPolicy.regularFile(file.path)
                defer { Darwin.close(fd) }
                var info = stat()
                guard fstat(fd, &info) == 0, info.st_size <= 16 * 1024 * 1024 else { throw AntivirusError.invalidState("Saved state exceeds the safety limit.") }
                let data = try Data(contentsOf: file)
                state = try JSONDecoder().decode(DurableState.self, from: data)
                state.scans = Array(state.scans.prefix(historyLimit))
                for index in state.scans.indices {
                    let limits = state.scans[index].findings.filter { ClamOutputParser.isCoverageLimit($0.signature) }
                    if !limits.isEmpty {
                        state.scans[index].findings.removeAll { ClamOutputParser.isCoverageLimit($0.signature) }
                        state.scans[index].errors.append("\(limits.count) historical engine limit alerts indicate incomplete coverage; they are not detections.")
                        if state.scans[index].state == .completed { state.scans[index].state = .failed }
                    }
                }
                // A previous process cannot leave a scan looking active forever.
                for index in state.scans.indices where [.queued, .running].contains(state.scans[index].state) {
                    state.scans[index].state = .failed
                    state.scans[index].finishedAt = Date()
                    state.scans[index].errors.append("The previous owner stopped before the scan completed.")
                }
            }
        } catch {
            // Initializers remain convenient for SwiftUI; every write/scan fails explicitly.
            ownership = nil
            storageIssue = error.localizedDescription
        }
    }

    public func snapshot() async -> AVSnapshot {
        let executableAvailable = scannerURL.map { FileManager.default.isExecutableFile(atPath: $0.path) } ?? false
        let managedStatus = await managedEngine?.status()
        if managedEngine == nil, scannerURL == nil, storageIssue == nil, Date().timeIntervalSince(lastProbeAt) > 5 {
            lastProbeAt = Date()
            do {
                daemonVersion = try await ClamdClient.version(socketPath: clamdSocketPath)
                daemonAvailable = true
            } catch {
                daemonVersion = error.localizedDescription
                daemonAvailable = false
            }
        }
        var scans = state.scans
        if let activeScan { scans.removeAll { $0.id == activeScan.id }; scans.insert(activeScan, at: 0) }
        let engine = EngineStatus(
            available: storageIssue == nil && (managedStatus?.available ?? (scannerURL != nil ? executableAvailable : daemonAvailable)),
            version: managedStatus?.version ?? (scannerURL != nil ? "ClamAV supervised process (development)" : "External development daemon — " + daemonVersion),
            signatureStatus: storageIssue ?? managedStatus?.detail ?? signatureStatus,
            realTimeStatus: "Unavailable — the signed Endpoint Security component is not implemented or installed.",
            policyManaged: managedEngine != nil
        )
        return AVSnapshot(engine: engine, settings: state.settings, scans: scans, quarantine: state.quarantine)
    }

    private func requireStorage() throws {
        if let storageIssue { throw AntivirusError.invalidState(storageIssue) }
        guard ownership != nil else { throw AntivirusError.invalidState("State ownership is unavailable.") }
    }
    private func requireOperationalStorage() throws {
        try requireStorage()
        guard !shuttingDown else { throw AntivirusError.invalidState("Service is shutting down.") }
    }
    private func verifyVault() throws {
        try requireOperationalStorage()
        try PathPolicy.noSymlinks(vault.path)
        try PathPolicy.requireEmptyACL(vault.path)
        var info = stat()
        guard lstat(vault.path, &info) == 0, info.st_uid == geteuid(), info.st_mode & S_IFMT == S_IFDIR,
              info.st_mode & 0o077 == 0 else { throw AntivirusError.unsafePath("Quarantine vault permissions or ownership changed.") }
    }
    private func persist() throws {
        try requireStorage()
        try PathPolicy.noSymlinks(directory.path)
        state.scans = Array(state.scans.prefix(historyLimit))
        let retained = Set((state.scans.flatMap(\.findings) + (activeScan?.findings ?? [])).map { $0.id.uuidString })
        state.evidence = state.evidence.filter { retained.contains($0.key) }
        let data = try JSONEncoder().encode(state)
        guard data.count <= 16 * 1024 * 1024 else { throw AntivirusError.invalidState("Saved history reached its safety limit. Export and clear old records before continuing.") }
        let file = directory.appendingPathComponent("state.json")
        if FileManager.default.fileExists(atPath: file.path) { try PathPolicy.noSymlinks(file.path) }
        try data.write(to: file, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }
    public func saveSettings(_ requested: AVSettings) async throws {
        try requireOperationalStorage()
        let settings = try requested.validatedSignaturePolicy()
        guard managedEngine != nil || state.settings.sameSignaturePolicy(as: settings) else {
            throw AntivirusError.unavailable("Signature exceptions require the owned ClamAV engine; an external daemon is not modified.")
        }
        guard (0...23).contains(settings.scheduleHour), settings.exclusions.count <= 1_000 else { throw AntivirusError.invalidState("Invalid schedule hour or too many exclusions.") }
        for exclusion in settings.exclusions {
            guard exclusion.path.hasPrefix("/"), !exclusion.path.utf8.contains(0) else { throw AntivirusError.unsafePath("Exclusions require absolute paths without NUL.") }
        }
        guard !updating, activeScan == nil || ManagedEngine.sameDetectionPolicy(state.settings, settings) else { throw AntivirusError.busy }
        let previous = state.settings
        updating = true
        defer { updating = false }
        if let managedEngine { try await managedEngine.apply(settings: settings) }
        state.settings = settings
        do { try persist() }
        catch {
            state.settings = previous
            if let managedEngine {
                do { try await managedEngine.apply(settings: previous) }
                catch { throw AntivirusError.invalidState("Saving settings failed and the engine policy rollback failed: " + error.localizedDescription) }
            }
            throw error
        }
    }

    /// Starts only the dedicated owned daemon; external daemon mode remains externally managed.
    public func startManagedEngine() async throws {
        try requireOperationalStorage()
        guard let managedEngine else { throw AntivirusError.unavailable("This service uses an external daemon; it does not own its lifecycle.") }
        guard activeScan == nil, !updating else { throw AntivirusError.busy }
        updating = true
        startingManagedEngine = true
        defer { updating = false; startingManagedEngine = false }
        try await managedEngine.start(settings: state.settings)
    }

    public func cancelScan() async { cancellation?.cancel() }

    /// Releases exclusive state ownership before handing control to another app or CLI.
    public func close() async throws {
        guard activeScan == nil, !updating || startingManagedEngine else { throw AntivirusError.busy }
        await managedEngine?.stop()
        ownership = nil
        storageIssue = "Service is closed. Create a new owner to continue."
    }

    /// Unconditional service shutdown: cancels operations, stops owned children and
    /// prevents new writes. Intended for the IPC host's termination path.
    public func shutdown() async {
        shuttingDown = true
        cancellation?.cancel()
        definitionCancellation?.cancel()
        await managedEngine?.stop()
        let deadline = Date().addingTimeInterval(5)
        while (activeScan != nil || updating), Date() < deadline {
            try? await Task.sleep(for: .milliseconds(20))
        }
        storageIssue = "Service is closed."
        ownership = nil
    }

    public func scan(paths: [String], kind: ScanKind, trigger: ScanTrigger = .manual, singleFile: Bool = false) async throws -> ScanRecord {
        try requireOperationalStorage()
        guard activeScan == nil, !updating else { throw AntivirusError.busy }
        guard !paths.isEmpty else { throw AntivirusError.unsafePath("Choose at least one scan path.") }
        guard paths.allSatisfy({ $0.hasPrefix("/") && !$0.utf8.contains(0) }) else {
            throw AntivirusError.unsafePath("Scan paths must be absolute, nonempty, and contain no NUL characters.")
        }
        let handle = CancellationHandle()
        cancellation = handle
        var record = ScanRecord(kind: kind, paths: paths, state: .running, trigger: trigger, skippedEntries: 0)
        activeScan = record
        state.scans.insert(record, at: 0)
        do { try persist() } catch { activeScan = nil; cancellation = nil; throw error }
        defer { activeScan = nil; cancellation = nil }
        let settings = state.settings
        let explicitRoots = Set(paths.map(PathPolicy.normalized))
        let topology = PathPolicy.rootFullScanTopology(kind: kind, roots: explicitRoots)
        var pending = paths.map { raw -> (path: String, rootDevice: dev_t?, fromSystemRoot: Bool) in
            let path = PathPolicy.normalized(raw)
            var info = stat()
            let device: dev_t? = lstat(path, &info) == 0 ? info.st_dev : nil
            return (path, device, path == "/")
        }
        var seen = Set<String>(), seenDirectories = Set<PathPolicy.Identity>(), detectionKeys = Set<String>()
        var visited = 0
        var skipped = 0
        if managedEngine == nil && scannerURL == nil && (settings.detectPUA || settings.alertEncryptedArchives || settings.alertBrokenExecutables) {
            record.errors.append("PUA and heuristic switches cannot override a shared clamd configuration. These requested policies were not applied; use a dedicated configured daemon.")
        }
        if let managedEngine {
            let status = await managedEngine.status()
            if !status.available {
                record.errors.append("Owned engine is unavailable: " + status.detail)
                pending.removeAll()
            }
        }
        while let entry = pending.popLast() {
            let path = entry.path
            defer { record.skippedEntries = skipped; activeScan = record }
            if record.errors.count >= errorLimit { record.errors.append("Coverage stopped at the 500-error safety limit; remaining files were not scanned."); break }
            if handle.isCancelled || Task.isCancelled { handle.cancel(); break }
            if !seen.insert(path).inserted { continue }
            if PathPolicy.isExcluded(path, exclusions: settings.exclusions) { skipped += 1; continue }
            do {
                if try PathPolicy.isWithinProtectedState(path, directory: directory.path) { skipped += 1; continue }
            } catch { record.errors.append(error.localizedDescription); break }
            visited += 1
            if visited > 250_000 { record.errors.append("Scan stopped at the 250,000-entry safety limit; coverage is incomplete."); break }
            do {
                if try PathPolicy.firstSymlink(in: path) != nil { skipped += 1; continue }
                var info = stat()
                guard lstat(path, &info) == 0 else { throw AntivirusError.unsafePath("Cannot inspect \(path)") }
                // Every explicitly selected root owns its device boundary, including
                // a mounted root selected deliberately. Nested mounts are skipped.
                let rootDevice = explicitRoots.contains(path) ? info.st_dev : entry.rootDevice
                let fromSystemRoot = explicitRoots.contains(path) ? path == "/" : entry.fromSystemRoot
                let identity = PathPolicy.Identity(info)
                // Walk the public firmlink trees so exclusions and reported paths stay
                // canonical. Never crawl their raw /System/Volumes/Data duplicates.
                if let rawDataRoot = topology.rawDataRoot, identity == rawDataRoot { skipped += 1; continue }
                if kind == .full, !explicitRoots.contains(path), PathPolicy.isKnownSystemMount(path) { skipped += 1; continue }
                if PathPolicy.shouldSkipMountedFilesystem(kind: kind, rootDevice: rootDevice, candidateDevice: info.st_dev, systemDataDevice: fromSystemRoot ? topology.dataDevice : nil) {
                    skipped += 1
                    record.errors.append("Skipped mounted filesystem at \(path): full scans stay on each explicitly selected root's device. Coverage is incomplete.")
                    continue
                }
                if info.st_mode & S_IFMT == S_IFDIR {
                    guard !singleFile else { throw AntivirusError.unsafePath("Malware response requires a regular file.") }
                    guard seenDirectories.insert(identity).inserted else { skipped += 1; continue }
                    var children = try FileManager.default.contentsOfDirectory(atPath: path).map { URL(fileURLWithPath: path).appendingPathComponent($0).path }
                    if kind == .full {
                        children = PathPolicy.fullScanStackOrder(parent: path, children: children, homeDirectory: FileManager.default.homeDirectoryForCurrentUser.path)
                    }
                    pending.append(contentsOf: children.map { (path: $0, rootDevice: rootDevice, fromSystemRoot: fromSystemRoot) })
                } else if info.st_mode & S_IFMT == S_IFREG {
                    let findings: [ScanFinding], sha256: String
                    var fileComplete = true
                    if let scannerURL {
                        let arguments = ["--stdout", "--no-summary", "--alert-exceeds-max=yes", "--follow-dir-symlinks=0", "--follow-file-symlinks=0", "--detect-pua=\(settings.detectPUA ? "yes" : "no")", "--alert-encrypted=\(settings.alertEncryptedArchives ? "yes" : "no")", "--alert-broken=\(settings.alertBrokenExecutables ? "yes" : "no")", "--", path]
                        let result = try await ScannerProcess.run(executable: scannerURL, arguments: arguments, cancellation: handle)
                        if handle.isCancelled { break }
                        findings = ClamOutputParser.findings(output: result.output, path: path)
                        if let resourceFailure = result.resourceFailure {
                            record.errors.append(path + ": " + resourceFailure)
                            fileComplete = false
                        }
                        if result.status != 0 && result.status != 1 {
                            record.errors.append("\(path): scanner exited \(result.status): \(result.output.prefix(4_096))")
                            fileComplete = false
                        }
                        if result.output.contains(" ERROR") || result.output.contains("WARNING:") || result.output.contains("Skipped") || (result.status == 1 && findings.isEmpty) {
                            if fileComplete { record.errors.append("\(path): incomplete scanner result: \(result.output.prefix(4_096))") }
                            fileComplete = false
                        }
                        let source = try PathPolicy.regularFile(path)
                        defer { Darwin.close(source) }
                        sha256 = try PathPolicy.hash(fd: source)
                    } else {
                        let socket: String, expectedPID: pid_t?
                        if let managedEngine {
                            guard let identity = await managedEngine.connectionIdentity() else { throw AntivirusError.unavailable("The owned daemon is not available for scanning.") }
                            socket = identity.socketPath
                            expectedPID = identity.pid
                        } else { socket = clamdSocketPath; expectedPID = nil }
                        let result = try await ClamdClient.scan(path: path, socketPath: socket, cancellation: handle, expectedPID: expectedPID)
                        findings = result.signature.map { [ScanFinding(path: path, signature: $0, kind: ClamOutputParser.kind($0))] } ?? []
                        sha256 = result.sha256
                    }
                    let limits = findings.filter { ClamOutputParser.isCoverageLimit($0.signature) }
                    if !limits.isEmpty {
                        record.errors.append("\(path): engine limits prevented complete file coverage (\(limits.map(\.signature).joined(separator: ", "))).")
                        fileComplete = false
                    }
                    if fileComplete { record.scannedFiles += 1 }
                    for finding in findings where !ClamOutputParser.isCoverageLimit(finding.signature) && detectionKeys.insert(path + "\0" + finding.signature).inserted {
                        if record.findings.count >= findingLimit { throw AntivirusError.invalidState("Finding limit reached; scan coverage is incomplete.") }
                        record.findings.append(finding)
                        state.evidence[finding.id.uuidString] = Evidence(sha256: sha256)
                    }
                } else { skipped += 1; continue }
            } catch {
                if handle.isCancelled || Task.isCancelled { handle.cancel(); break }
                if record.errors.count < errorLimit { record.errors.append(PathPolicy.contextualScanError(error, path: path)) }
                else { record.errors.append("Coverage stopped at the 500-error safety limit; remaining files were not scanned."); break }
            }
            activeScan = record
            // Checkpoints preserve partial coverage without rewriting state for each clean file.
            if visited % 100 == 0 {
                if let index = state.scans.firstIndex(where: { $0.id == record.id }) { state.scans[index] = record }
                do { try persist() } catch { record.errors.append(error.localizedDescription); break }
            }
            await Task.yield()
        }
        if record.scannedFiles == 0, record.errors.isEmpty, skipped > 0, !handle.isCancelled, !Task.isCancelled {
            record.errors.append("No files were scanned: \(skipped) entries were skipped (excluded/protected paths, symlinks, special files, duplicates, or mount boundaries). Coverage is incomplete.")
        }
        record.skippedEntries = skipped
        record.finishedAt = Date()
        record.state = handle.isCancelled || Task.isCancelled ? .cancelled : (record.errors.isEmpty ? .completed : .failed)
        if let index = state.scans.firstIndex(where: { $0.id == record.id }) { state.scans[index] = record }
        try persist()
        return record
    }

    func recordResponse(_ receipt: MalwareResponse) throws {
        guard let index = state.scans.firstIndex(where: { $0.id == receipt.scanID }) else {
            throw AntivirusError.invalidState("Cannot find response scan in history.")
        }
        state.scans[index].responseOutcome = receipt.outcome
        state.scans[index].responseQuarantineID = receipt.quarantineID
        state.scans[index].responseError = receipt.errors.first
        try persist()
    }

    public func updateDefinitions() async throws -> String {
        try requireOperationalStorage()
        guard activeScan == nil, !updating else { throw AntivirusError.busy }
        if let managedEngine {
            updating = true
            defer { updating = false }
            return try await managedEngine.update(settings: state.settings)
        }
        guard let updaterURL, FileManager.default.isExecutableFile(atPath: updaterURL.path) else { throw AntivirusError.unavailable("freshclam is unavailable. Install the bundled updater or the Homebrew development engine.") }
        updating = true
        defer { updating = false }
        let updaterCancellation = CancellationHandle()
        definitionCancellation = updaterCancellation
        defer { definitionCancellation = nil }
        let result = try await ScannerProcess.run(executable: updaterURL, arguments: ["--stdout"], cancellation: updaterCancellation)
        if let failure = result.resourceFailure { signatureStatus = failure; throw AntivirusError.unavailable(failure) }
        guard result.status == 0 else {
            signatureStatus = "Definition update failed (\(result.status)): \(result.output.suffix(4_096))"
            throw AntivirusError.unavailable(signatureStatus)
        }
        signatureStatus = "freshclam completed at \(Date().formatted()). The daemon must load the updated database."
        return String(result.output.suffix(8_192))
    }

    private func knownItem(_ item: QuarantineItem) throws -> URL {
        try verifyVault()
        guard state.quarantine.contains(item) else { throw AntivirusError.unsafePath("Quarantine item is not in the durable inventory.") }
        return vault.appendingPathComponent(item.id.uuidString + ".quarantine")
    }
    public func quarantine(_ finding: ScanFinding) async throws -> QuarantineItem {
        try verifyVault()
        guard finding.kind != .heuristic,
              state.scans.flatMap(\.findings).contains(finding), let evidence = state.evidence[finding.id.uuidString] else {
            throw AntivirusError.unsafePath("Quarantine requires a recorded non-heuristic detection with integrity evidence.")
        }
        guard try !PathPolicy.isWithinProtectedState(finding.path, directory: directory.path) else { throw AntivirusError.unsafePath("Cannot quarantine protected application state.") }
        guard state.quarantine.count < 2_000 else { throw AntivirusError.invalidState("Quarantine inventory reached its safety limit.") }
        let source = try PathPolicy.regularFile(finding.path)
        defer { Darwin.close(source) }
        var sourceInfo = stat()
        guard fstat(source, &sourceInfo) == 0, sourceInfo.st_nlink == 1 else { throw AntivirusError.unsafePath("Refusing a file with multiple hard links.") }
        let metadata = try captureMetadata(source, info: sourceInfo)
        try verifyMetadataRestorable(metadata)
        let hash = try PathPolicy.hash(fd: source)
        guard hash == evidence.sha256 else { throw AntivirusError.unsafePath("File changed after detection; scan it again before quarantine.") }
        let item = QuarantineItem(originalPath: finding.path, signature: finding.signature, sha256: hash)
        let destination = vault.appendingPathComponent(item.id.uuidString + ".quarantine")
        let output = open(destination.path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard output >= 0 else { throw AntivirusError.unsafePath("Cannot create private quarantine file.") }
        do { try copy(source: source, destination: output); guard try PathPolicy.hash(fd: output) == hash else { throw AntivirusError.unsafePath("File changed while copying into quarantine.") }; guard fsync(output) == 0 else { throw AntivirusError.invalidState("Cannot sync quarantine file.") }; Darwin.close(output) }
        catch { Darwin.close(output); unlink(destination.path); throw error }
        state.quarantine.insert(item, at: 0)
        state.metadata[item.id.uuidString] = metadata
        do { try persist() } catch { state.quarantine.removeAll { $0.id == item.id }; state.metadata.removeValue(forKey: item.id.uuidString); unlink(destination.path); throw error }
        // User-session implementation: identity checks reduce races, but this is not a privileged race-safe helper.
        var current = stat()
        guard lstat(finding.path, &current) == 0, current.st_ino == sourceInfo.st_ino, current.st_dev == sourceInfo.st_dev,
              try PathPolicy.hash(fd: source) == hash, try captureMetadata(source, info: current) == metadata else { throw AntivirusError.unsafePath("Original changed during quarantine; preserved the vault copy and left the original untouched.") }
        guard unlink(finding.path) == 0 else { throw AntivirusError.unsafePath("Vault copy saved; original could not be removed: \(String(cString: strerror(errno)))") }
        return item
    }
    private func captureMetadata(_ source: Int32, info: stat) throws -> VaultMetadata {
        // Logical data is copied; filesystem compression/immutable flags need a dedicated
        // migration path. Refuse before unlinking instead of losing their semantics.
        guard info.st_flags == 0 else { throw AntivirusError.unsafePath("Quarantine does not yet support files with filesystem flags; original preserved.") }
        guard info.st_uid == geteuid() || geteuid() == 0 else { throw AntivirusError.unsafePath("Cannot safely restore another user's ownership; original preserved.") }
        var groups = [gid_t](repeating: 0, count: max(0, Int(getgroups(0, nil))))
        let groupCount = groups.withUnsafeMutableBufferPointer { getgroups(Int32($0.count), $0.baseAddress) }
        guard geteuid() == 0 || info.st_gid == getegid() || (groupCount >= 0 && groups.contains(info.st_gid)) else {
            throw AntivirusError.unsafePath("Cannot safely restore this file's group ownership; original preserved.")
        }
        let namesSize = flistxattr(source, nil, 0, 0)
        guard namesSize >= 0, namesSize <= 64 * 1024 else { throw AntivirusError.unsafePath("Cannot preserve this file's extended attribute inventory.") }
        var names = [UInt8](repeating: 0, count: namesSize)
        if namesSize > 0 {
            let readSize = names.withUnsafeMutableBytes { flistxattr(source, $0.baseAddress?.assumingMemoryBound(to: CChar.self), $0.count, 0) }
            guard readSize == namesSize else { throw AntivirusError.unsafePath("Extended attributes changed during quarantine.") }
        }
        let entries = names.split(separator: 0)
        guard entries.count <= 256 else { throw AntivirusError.unsafePath("Too many extended attributes to preserve safely.") }
        var attributes: [String: Data] = [:], total = 0
        for entry in entries {
            guard let name = String(bytes: entry, encoding: .utf8), name != "com.apple.decmpfs" else {
                throw AntivirusError.unsafePath("Unsupported filesystem compression metadata; original preserved.")
            }
            let size = fgetxattr(source, name, nil, 0, 0, 0)
            guard size >= 0, size <= 4 * 1024 * 1024, total + size <= 4 * 1024 * 1024 else {
                throw AntivirusError.unsafePath("Extended attributes exceed the 4 MiB preservation limit; original preserved.")
            }
            var value = Data(count: size)
            let readSize = value.withUnsafeMutableBytes { fgetxattr(source, name, $0.baseAddress, $0.count, 0, 0) }
            guard readSize == size else { throw AntivirusError.unsafePath("Extended attributes changed during quarantine.") }
            attributes[name] = value
            total += size
        }
        guard let acl = acl_get_fd_np(source, ACL_TYPE_EXTENDED) ?? (errno == ENOENT ? acl_init(0) : nil) else { throw AntivirusError.unsafePath("Cannot read the original access control list; original preserved.") }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        var aclLength = 0
        guard let text = acl_to_text(acl, &aclLength) else { throw AntivirusError.unsafePath("Cannot preserve the original access control list.") }
        defer { acl_free(text) }
        guard aclLength <= 256 * 1024 else { throw AntivirusError.unsafePath("Access control list exceeds the preservation limit.") }
        var metadata = VaultMetadata(schemaVersion: 1, permissions: UInt16(info.st_mode & 0o7777),
            modifiedAt: Date(timeIntervalSince1970: TimeInterval(info.st_mtimespec.tv_sec) + Double(info.st_mtimespec.tv_nsec) / 1e9),
            uid: info.st_uid, gid: info.st_gid, xattrs: attributes, aclText: String(cString: text), integrity: nil)
        metadata.integrity = try metadataDigest(metadata)
        return metadata
    }

    private func metadataDigest(_ metadata: VaultMetadata) throws -> String {
        var unsigned = metadata
        unsigned.integrity = nil
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return SHA256.hash(data: try encoder.encode(unsigned)).map { String(format: "%02x", $0) }.joined()
    }

    private func verifyMetadataRestorable(_ metadata: VaultMetadata) throws {
        // An empty disposable probe catches protected/unsupported attributes before
        // removing the original. Original ACLs are never placed on vault payloads.
        let path = directory.appendingPathComponent(".metadata-probe-" + UUID().uuidString).path
        let fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw AntivirusError.unsafePath("Cannot verify metadata restoration; original preserved.") }
        defer {
            if let empty = acl_init(0) {
                acl_set_fd_np(fd, empty, ACL_TYPE_EXTENDED)
                acl_free(UnsafeMutableRawPointer(empty))
            }
            fchmod(fd, 0o600)
            Darwin.close(fd)
            unlink(path)
        }
        try applyMetadata(metadata, to: fd)
    }

    private func applyMetadata(_ metadata: VaultMetadata, to destination: Int32) throws {
        guard let integrity = metadata.integrity, try metadataDigest(metadata) == integrity else {
            throw AntivirusError.unsafePath("Quarantine metadata integrity check failed; vault copy preserved.")
        }
        guard metadata.schemaVersion == 1, let uid = metadata.uid, let gid = metadata.gid,
              let attributes = metadata.xattrs, let text = metadata.aclText else {
            throw AntivirusError.unsafePath("This item's metadata schema is unsupported; vault copy preserved.")
        }
        guard fchown(destination, uid, gid) == 0 else { throw AntivirusError.unsafePath("Cannot restore original ownership; vault copy preserved.") }
        // Clear inherited attributes before restoring the captured inventory.
        let size = flistxattr(destination, nil, 0, 0)
        guard size >= 0, size <= 64 * 1024 else { throw AntivirusError.unsafePath("Cannot inspect restore destination metadata.") }
        var names = [UInt8](repeating: 0, count: size)
        if size > 0 {
            let count = names.withUnsafeMutableBytes { flistxattr(destination, $0.baseAddress?.assumingMemoryBound(to: CChar.self), $0.count, 0) }
            guard count == size else { throw AntivirusError.unsafePath("Restore destination attributes changed.") }
        }
        for entry in names.split(separator: 0) {
            guard let name = String(bytes: entry, encoding: .utf8), fremovexattr(destination, name, 0) == 0 else { throw AntivirusError.unsafePath("Cannot clear an inherited extended attribute.") }
        }
        for (name, value) in attributes {
            let status = value.withUnsafeBytes { fsetxattr(destination, name, $0.baseAddress, $0.count, 0, 0) }
            guard status == 0 else { throw AntivirusError.unsafePath("Cannot restore extended attribute \(name); vault copy preserved.") }
        }
        guard let acl = acl_from_text(text) else { throw AntivirusError.unsafePath("Saved access control list is invalid.") }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        guard acl_set_fd_np(destination, acl, ACL_TYPE_EXTENDED) == 0 else { throw AntivirusError.unsafePath("Cannot restore original access control list; vault copy preserved.") }
        guard fchmod(destination, mode_t(metadata.permissions)) == 0 else { throw AntivirusError.unsafePath("Cannot restore permissions; vault copy preserved.") }
        if let date = metadata.modifiedAt {
            let seconds = floor(date.timeIntervalSince1970)
            let modified = timespec(tv_sec: Int(seconds), tv_nsec: Int((date.timeIntervalSince1970 - seconds) * 1e9))
            var times = [modified, modified]
            guard futimens(destination, &times) == 0 else { throw AntivirusError.unsafePath("Cannot restore modification time; vault copy preserved.") }
        }
    }

    private func copy(source: Int32, destination: Int32) throws {
        guard lseek(source, 0, SEEK_SET) >= 0 else { throw AntivirusError.unsafePath("Cannot seek source file.") }
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = read(source, &buffer, buffer.count)
            guard count >= 0 else { throw AntivirusError.unsafePath("File read failed.") }
            if count == 0 { return }
            try buffer.withUnsafeBytes { raw in
                var offset = 0
                while offset < count {
                    let written = write(destination, raw.baseAddress!.advanced(by: offset), count - offset)
                    guard written > 0 else { throw AntivirusError.unsafePath("File write failed.") }
                    offset += written
                }
            }
        }
    }
    public func restore(_ item: QuarantineItem) async throws {
        let stored = try knownItem(item)
        let source = try PathPolicy.regularFile(stored.path)
        defer { Darwin.close(source) }
        guard try PathPolicy.hash(fd: source) == item.sha256 else { throw AntivirusError.unsafePath("Quarantine integrity check failed; restore refused.") }
        guard try !PathPolicy.isWithinProtectedState(item.originalPath, directory: directory.path) else { throw AntivirusError.unsafePath("Cannot restore into protected application state.") }
        let parent = URL(fileURLWithPath: item.originalPath).deletingLastPathComponent()
        try PathPolicy.noSymlinks(parent.path)
        let destination = open(item.originalPath, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard destination >= 0 else { throw AntivirusError.unsafePath("Restore destination exists or is not writable; nothing was overwritten.") }
        do {
            try copy(source: source, destination: destination)
            guard try PathPolicy.hash(fd: destination) == item.sha256 else { throw AntivirusError.unsafePath("Quarantine changed during restore; destination removed.") }
            guard let metadata = state.metadata[item.id.uuidString] else { throw AntivirusError.unsafePath("Saved file metadata is missing; vault copy preserved.") }
            try applyMetadata(metadata, to: destination)
            guard fsync(destination) == 0 else { throw AntivirusError.invalidState("Cannot sync restored file.") }
            Darwin.close(destination)
        } catch {
            Darwin.close(destination)
            guard unlink(item.originalPath) == 0 else {
                throw AntivirusError.unsafePath("Restore failed (\(error.localizedDescription)); the new destination could not be removed. Vault copy remains intact.")
            }
            throw error
        }
        // Keep inventory if persistence/removal fails; a duplicate is safer than losing the only copy.
        guard unlink(stored.path) == 0 else { throw AntivirusError.unsafePath("Restored file saved; vault copy could not be removed.") }
        state.quarantine.removeAll { $0.id == item.id }
        state.metadata.removeValue(forKey: item.id.uuidString)
        try persist()
    }
    public func deleteQuarantine(_ item: QuarantineItem) async throws {
        let stored = try knownItem(item)
        let source = try PathPolicy.regularFile(stored.path)
        defer { Darwin.close(source) }
        guard try PathPolicy.hash(fd: source) == item.sha256 else { throw AntivirusError.unsafePath("Quarantine integrity check failed; deletion refused.") }
        guard unlink(stored.path) == 0 else { throw AntivirusError.unsafePath("Cannot remove quarantine item.") }
        state.quarantine.removeAll { $0.id == item.id }
        state.metadata.removeValue(forKey: item.id.uuidString)
        try persist()
    }
}
