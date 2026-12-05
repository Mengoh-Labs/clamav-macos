import Foundation
import Darwin

struct ManagedEngineStatus: Sendable {
    var available: Bool
    var version: String
    var detail: String
}

/// Owns a non-root, foreground daemon. It never edits or signals an external clamd.
actor ManagedEngine {
    struct Configuration: Sendable {
        var directory: URL
        var daemonURL: URL?
        var updaterURL: URL?
        var verifierURL: URL?
        var bootstrapDirectories: [URL] = [URL(fileURLWithPath: "/opt/homebrew/var/lib/clamav"), URL(fileURLWithPath: "/usr/local/var/lib/clamav")]
        var startupTimeout: TimeInterval = 90
    }
    let directory: URL
    private(set) var socketPath: String
    private let configuration: Configuration
    private var child: ManagedChild?
    private var monitor: Task<Void, Never>?
    private var operation = false
    private var operationCancellation: CancellationHandle?
    private var generation = 0
    private var settings = AVSettings()
    private var statusValue = ManagedEngineStatus(available: false, version: "Owned ClamAV engine", detail: "Preparing — the owned engine has not started.")
    private var restartAttempts = 0
    private var binarySource = ""
    private var definitions: URL { directory.appendingPathComponent("Definitions", isDirectory: true) }
    private var daemonConfig: URL { directory.appendingPathComponent("clamd.conf") }
    private var updaterConfig: URL { directory.appendingPathComponent("freshclam.conf") }

    init(configuration: Configuration) {
        self.configuration = configuration
        directory = configuration.directory
        socketPath = configuration.directory.appendingPathComponent("clamd.socket").path
    }
    deinit { monitor?.cancel(); child?.terminate() }

    static func quoted(_ value: String) throws -> String {
        guard !value.contains(where: { $0.isNewline || $0 == "\0" || $0 == "\r" }), !value.contains("\"") , !value.contains("\\") else {
            // ClamAV config parsing does not offer a portable shell-like escape contract.
            throw AntivirusError.unsafePath("Engine paths cannot contain quotes, backslashes, NUL, or line breaks.")
        }
        return "\"" + value + "\""
    }
    static func daemonConfiguration(directory: URL, settings: AVSettings, socketPath: String? = nil) throws -> String {
        let database = try quoted(directory.appendingPathComponent("Definitions").path)
        let socket = try quoted(socketPath ?? directory.appendingPathComponent("clamd.socket").path)
        return """
        Foreground yes
        DatabaseDirectory \(database)
        LocalSocket \(socket)
        LocalSocketMode 600
        FixStaleSocket no
        DetectPUA \(settings.detectPUA ? "yes" : "no")
        AlertEncryptedArchive \(settings.alertEncryptedArchives ? "yes" : "no")
        AlertBrokenExecutables \(settings.alertBrokenExecutables ? "yes" : "no")
        AlertExceedsMax yes
        BytecodeSecurity TrustSigned
        MaxThreads 4
        MaxQueue 8
        StreamMaxLength 256M
        MaxFileSize 256M
        MaxScanSize 256M
        SelfCheck 600
        \n
        """
    }
    static func updaterConfiguration(directory: URL) throws -> String {
        """
        DatabaseDirectory \(try quoted(directory.appendingPathComponent("Definitions").path))
        DatabaseMirror database.clamav.net
        TestDatabases yes
        ScriptedUpdates yes
        CompressLocalDatabase yes
        ConnectTimeout 30
        ReceiveTimeout 60
        \n
        """
    }
    private func prepareDirectories() throws {
        guard geteuid() != 0 else { throw AntivirusError.unavailable("The owned ClamAV engine must run as a non-root user.") }
        guard socketPath.utf8.count < 104 else { throw AntivirusError.unsafePath("Owned engine socket path exceeds the macOS UNIX socket limit; choose a shorter private state directory.") }
        for url in [directory, definitions] {
            if !FileManager.default.fileExists(atPath: url.path) {
                try PathPolicy.noSymlinks(url.deletingLastPathComponent().path)
                guard mkdir(url.path, 0o700) == 0 else { throw AntivirusError.unavailable("Cannot create private engine directory: \(String(cString: strerror(errno)))") }
            }
            try PathPolicy.noSymlinks(url.path)
            try PathPolicy.requireEmptyACL(url.path)
            var info = stat()
            guard lstat(url.path, &info) == 0, info.st_uid == geteuid(), info.st_mode & S_IFMT == S_IFDIR, info.st_mode & 0o077 == 0 else {
                throw AntivirusError.unsafePath("Owned engine directories must be private (0700) and owned by this user.")
            }
        }
    }
    private func writeConfiguration(_ settings: AVSettings) throws {
        try prepareDirectories()
        try SignatureExceptionDatabase.validateDestination(in: definitions)
        try SignatureExceptionDatabase.write(settings: settings, in: definitions)
        for (url, text) in [(daemonConfig, try Self.daemonConfiguration(directory: directory, settings: settings, socketPath: socketPath)), (updaterConfig, try Self.updaterConfiguration(directory: directory))] {
            if FileManager.default.fileExists(atPath: url.path) { try PathPolicy.noSymlinks(url.path) }
            try Data(text.utf8).write(to: url, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        }
    }
    static func validatedBinary(_ candidate: URL) throws -> URL {
        // Homebrew entry points are intentional symlinks: resolve once, then validate
        // every component and the actual executable rather than trusting the link.
        guard let canonical = realpath(candidate.path, nil) else { throw AntivirusError.unavailable("Engine executable is missing: \(candidate.path)") }
        defer { free(canonical) }
        let path = String(cString: canonical)
        try PathPolicy.noSymlinks(path)
        var info = stat()
        guard lstat(path, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_uid == geteuid() || info.st_uid == 0,
              info.st_mode & 0o022 == 0, info.st_mode & 0o111 != 0,
              info.st_mode & (S_ISUID | S_ISGID) == 0 else {
            throw AntivirusError.unsafePath("Engine executable has unsafe ownership, permissions, or type: \(path)")
        }
        return URL(fileURLWithPath: path)
    }
    private func binary(_ name: String, override: URL?) throws -> URL {
        if let override { binarySource = "Explicit development engine"; return try Self.validatedBinary(override) }
        var bundled: [URL] = []
        if let executable = Bundle.main.executableURL {
            bundled.append(executable.deletingLastPathComponent().appendingPathComponent(name))
        }
        bundled.append(Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/" + name))
        for url in bundled where FileManager.default.fileExists(atPath: url.path) {
            binarySource = "Bundled engine"
            return try Self.validatedBinary(url)
        }
        let candidates = name == "clamd" ? ["/opt/homebrew/sbin/clamd", "/usr/local/sbin/clamd"] : ["/opt/homebrew/bin/" + name, "/usr/local/bin/" + name]
        for path in candidates where FileManager.default.fileExists(atPath: path) {
            binarySource = "Homebrew development engine — bundled distribution is not installed"
            return try Self.validatedBinary(URL(fileURLWithPath: path))
        }
        throw AntivirusError.unavailable("Missing bundled \(name). Install the signed engine package; Homebrew is supported only for development bootstrap.")
    }
    private func hasDefinitions() throws -> Bool {
        try PathPolicy.noSymlinks(definitions.path)
        let directoryFD = open(definitions.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directoryFD >= 0 else { throw AntivirusError.unsafePath("Cannot open owned definition directory.") }
        defer { Darwin.close(directoryFD) }
        var directoryInfo = stat()
        guard fstat(directoryFD, &directoryInfo) == 0, directoryInfo.st_mode & S_IFMT == S_IFDIR,
              directoryInfo.st_uid == geteuid(), directoryInfo.st_mode & 0o077 == 0 else {
            throw AntivirusError.unsafePath("Owned definition directory is no longer private.")
        }
        let files = try FileManager.default.contentsOfDirectory(at: definitions, includingPropertiesForKeys: nil)
        let extensions: Set<String> = ["cvd", "cld", "ndb", "hdb", "ldb"]
        var present = false
        for url in files {
            let name = url.lastPathComponent
            var entry = stat()
            guard fstatat(directoryFD, name, &entry, AT_SYMLINK_NOFOLLOW) == 0 else {
                throw AntivirusError.unsafePath("Cannot inspect an owned definition entry.")
            }
            // FreshClam's cli_genfname("tmp") uses ten hexadecimal characters.
            // An interrupted update may leave this private tree behind. Do not
            // traverse it, treat its contents as installed DBs, or delete it.
            let suffix = name.dropFirst(4)
            let updaterTemporaryDirectory = name.hasPrefix("tmp.") && suffix.count == 10 &&
                suffix.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
            if entry.st_mode & S_IFMT == S_IFDIR, updaterTemporaryDirectory,
               entry.st_uid == geteuid(), entry.st_mode & 0o077 == 0 {
                continue
            }
            guard entry.st_mode & S_IFMT == S_IFREG else {
                throw AntivirusError.unsafePath("Unexpected non-regular entry in owned definitions.")
            }
            // Keep the check anchored to the inspected parent and refuse a
            // symlink/type/inode swap between enumeration and opening.
            let fd = openat(directoryFD, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
            guard fd >= 0 else { throw AntivirusError.unsafePath("Cannot open an owned definition file.") }
            defer { Darwin.close(fd) }
            var info = stat()
            guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
                  info.st_dev == entry.st_dev, info.st_ino == entry.st_ino,
                  info.st_uid == geteuid() || info.st_uid == 0, info.st_mode & 0o022 == 0 else {
                throw AntivirusError.unsafePath("Definition file has unsafe ownership, permissions, or changed identity.")
            }
            if info.st_size > 0, extensions.contains(url.pathExtension.lowercased()) { present = true }
        }
        return present
    }
    private func freshSocketPath() throws -> String {
        for _ in 0..<8 {
            let token = UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(16)
            let candidate = directory.appendingPathComponent("s-" + String(token)).path
            guard candidate.utf8.count < 104 else {
                throw AntivirusError.unsafePath("Owned engine socket path exceeds the macOS UNIX socket limit; choose a shorter private state directory.")
            }
            var info = stat()
            if lstat(candidate, &info) != 0 {
                guard errno == ENOENT else { throw AntivirusError.unsafePath("Cannot inspect a new owned socket path.") }
                return candidate
            }
        }
        throw AntivirusError.unavailable("Cannot allocate a fresh private daemon socket.")
    }
    func expectedDaemonPID() -> pid_t? {
        guard let child, child.isRunning else { return nil }
        return child.pid
    }
    func connectionIdentity() -> (socketPath: String, pid: pid_t)? {
        guard statusValue.available, let pid = expectedDaemonPID() else { return nil }
        return (socketPath, pid)
    }
    private func bootstrap() async throws {
        if try hasDefinitions() { return }
        statusValue.detail = "Preparing — verifying development definitions before copying into the owned directory."
        guard let source = configuration.bootstrapDirectories.first(where: { FileManager.default.fileExists(atPath: $0.path) }) else {
            throw AntivirusError.unavailable("Missing definitions. Run Update Definitions to download signed Talos databases into the owned directory.")
        }
        let verifier = try binary("sigtool", override: configuration.verifierURL)
        let candidates = try FileManager.default.contentsOfDirectory(at: source, includingPropertiesForKeys: nil).filter { ["cvd", "cld"].contains($0.pathExtension.lowercased()) }
        guard !candidates.isEmpty else { throw AntivirusError.unavailable("Missing readable signed definitions; run Update Definitions.") }
        for url in candidates {
            let input = try PathPolicy.regularFile(url.path)
            defer { Darwin.close(input) }
            var info = stat()
            guard fstat(input, &info) == 0, info.st_uid == geteuid() || info.st_uid == 0, info.st_mode & 0o022 == 0 else { throw AntivirusError.unsafePath("Development definitions have unsafe ownership or permissions.") }
            let result = try await ScannerProcess.run(executable: verifier, arguments: ["--info", url.path], cancellation: operationCancellation ?? CancellationHandle())
            guard result.status == 0, result.output.contains("Verification OK") else { throw AntivirusError.unavailable("Development definition signature verification failed for \(url.lastPathComponent).") }
            let target = definitions.appendingPathComponent(url.lastPathComponent)
            let staging = definitions.appendingPathComponent(".bootstrap-" + UUID().uuidString + "." + url.pathExtension.lowercased())
            do {
                // copyfile preserves a consistent source descriptor; verify the copied
                // archive again before exposing it to the daemon.
                try await Task.detached(priority: .utility) {
                    let output = open(staging.path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
                    guard output >= 0 else { throw AntivirusError.unavailable("Cannot create owned definition file.") }
                    defer { Darwin.close(output) }
                    let copied = fcopyfile(input, output, nil, copyfile_flags_t(COPYFILE_DATA))
                    let synced = fsync(output)
                    guard copied == 0, synced == 0 else { throw AntivirusError.unavailable("Cannot copy development definitions into the owned directory.") }
                }.value
                let verified = try await ScannerProcess.run(executable: verifier, arguments: ["--info", staging.path], cancellation: operationCancellation ?? CancellationHandle())
                guard verified.status == 0, verified.output.contains("Verification OK") else { throw AntivirusError.unavailable("Copied development definition failed signature verification.") }
                guard rename(staging.path, target.path) == 0 else { throw AntivirusError.unavailable("Cannot install owned definition file.") }
            } catch { unlink(staging.path); throw error }
        }
    }
    func status() -> ManagedEngineStatus {
        if let child, !child.isRunning, statusValue.available {
            statusValue.available = false
            statusValue.detail = "Owned daemon exited unexpectedly: " + child.tail
        }
        return statusValue
    }
    func start(settings: AVSettings) async throws {
        guard !operation else { throw AntivirusError.busy }
        if child?.isRunning == true, statusValue.available { return }
        operation = true
        defer { operation = false }
        self.settings = settings
        restartAttempts = 0
        let epoch = generation
        operationCancellation = CancellationHandle()
        defer { operationCancellation = nil }
        do {
            try writeConfiguration(settings)
            try await bootstrap()
            guard generation == epoch, !Task.isCancelled else { throw AntivirusError.cancelled }
            try await launch(settings: settings)
            beginSupervision()
        } catch {
            await child?.stop()
            statusValue.available = false
            statusValue.detail = error.localizedDescription
            throw error
        }
    }
    private func launch(settings policy: AVSettings) async throws {
        let executable = try binary("clamd", override: configuration.daemonURL)
        let label = binarySource
        let epoch = generation
        statusValue = ManagedEngineStatus(available: false, version: "Owned ClamAV engine", detail: "Preparing — loading owned definitions (\(label)).")
        // Never adopt, unlink, or signal an orphan at a previous socket. A new
        // private path plus kernel peer PID binding identifies this launch.
        socketPath = try freshSocketPath()
        try writeConfiguration(policy)
        let process = try ManagedChild(executable: executable, arguments: ["--foreground", "--config-file=" + daemonConfig.path])
        child = process
        let deadline = Date().addingTimeInterval(configuration.startupTimeout)
        while Date() < deadline {
            if Task.isCancelled || generation != epoch {
                await process.stop()
                throw AntivirusError.cancelled
            }
            guard process.isRunning else { throw AntivirusError.unavailable("Owned daemon failed to start: " + process.tail) }
            if let version = try? await ClamdClient.version(socketPath: socketPath, expectedPID: process.pid) {
                guard generation == epoch, !Task.isCancelled else { await process.stop(); throw AntivirusError.cancelled }
                guard child === process, process.isRunning else { throw AntivirusError.unavailable("Owned daemon exited during its readiness check.") }
                statusValue = ManagedEngineStatus(available: true, version: version, detail: label + ". Owned definitions loaded; freshness is shown in the engine version.")
                return
            }
            try await Task.sleep(for: .milliseconds(100))
        }
        await process.stop()
        throw AntivirusError.unavailable("Owned daemon startup timed out: " + process.tail)
    }
    static func sameDetectionPolicy(_ lhs: AVSettings, _ rhs: AVSettings) -> Bool {
        lhs.detectPUA == rhs.detectPUA && lhs.alertEncryptedArchives == rhs.alertEncryptedArchives && lhs.alertBrokenExecutables == rhs.alertBrokenExecutables && lhs.sameSignaturePolicy(as: rhs)
    }
    func apply(settings requested: AVSettings) async throws {
        let next = try requested.validatedSignaturePolicy()
        guard !operation else { throw AntivirusError.busy }
        operation = true
        defer { operation = false }
        let epoch = generation
        let previous = settings, wasRunning = child?.isRunning == true && statusValue.available
        try prepareDirectories()
        try SignatureExceptionDatabase.validateDestination(in: definitions)
        if !wasRunning { try writeConfiguration(next); settings = next; return }
        if Self.sameDetectionPolicy(previous, next) { settings = next; return }
        statusValue.available = false
        await child?.stop()
        guard generation == epoch, !Task.isCancelled else { throw AntivirusError.cancelled }
        do {
            try writeConfiguration(next)
            try await launch(settings: next)
            settings = next
        } catch {
            let failure = error.localizedDescription
            await child?.stop()
            guard generation == epoch, !Task.isCancelled else { statusValue.available = false; throw AntivirusError.cancelled }
            do {
                try writeConfiguration(previous)
                try await launch(settings: previous)
                settings = previous
            } catch {
                statusValue.available = false
                statusValue.detail = "Settings restart failed (\(failure)); rollback also failed: \(error.localizedDescription)"
                throw AntivirusError.unavailable(statusValue.detail)
            }
            throw AntivirusError.unavailable("Settings were not applied; previous engine policy restored. " + failure)
        }
    }
    func update(settings: AVSettings) async throws -> String {
        guard !operation else { throw AntivirusError.busy }
        operation = true
        let epoch = generation
        operationCancellation = CancellationHandle()
        defer { operation = false; operationCancellation = nil }
        do {
            try writeConfiguration(settings)
            let updater = try binary("freshclam", override: configuration.updaterURL)
            statusValue.detail = "Updating signed Talos definitions in the owned directory."
            let result = try await ScannerProcess.run(executable: updater, arguments: ["--stdout", "--config-file=" + updaterConfig.path], cancellation: operationCancellation ?? CancellationHandle())
            if let failure = result.resourceFailure { throw AntivirusError.unavailable(failure) }
            guard result.status == 0 else { throw AntivirusError.unavailable("Owned definition update failed (\(result.status)): \(result.output.suffix(4_096))") }
            guard generation == epoch, !Task.isCancelled else { throw AntivirusError.cancelled }
            guard try hasDefinitions() else { throw AntivirusError.unavailable("Updater completed without readable definitions.") }
            statusValue.available = false
            await child?.stop()
            guard generation == epoch, !Task.isCancelled else { throw AntivirusError.cancelled }
            self.settings = settings
            try await launch(settings: settings) // A controlled restart guarantees the owned daemon loads the new database.
            beginSupervision()
            return String(result.output.suffix(8_192))
        } catch {
            statusValue.detail = error.localizedDescription
            statusValue.available = child?.isRunning == true && statusValue.available
            throw error
        }
    }
    private func beginSupervision() {
        guard monitor == nil else { return }
        monitor = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(2))
                guard let self else { return }
                await self.supervise()
            }
        }
    }
    private func supervise() async {
        guard !operation, child?.isRunning == false else { return }
        guard restartAttempts < 3 else {
            statusValue.available = false
            statusValue.detail = "Owned daemon unavailable after three restart attempts. " + (child?.tail ?? "")
            return
        }
        operation = true
        defer { operation = false }
        restartAttempts += 1
        statusValue.available = false
        statusValue.detail = "Preparing — restarting the owned daemon after an unexpected exit (\(restartAttempts)/3)."
        do { try await launch(settings: settings) }
        catch { statusValue.detail = "Owned daemon restart failed: " + error.localizedDescription }
    }
    func stop() async {
        generation += 1
        operationCancellation?.cancel()
        monitor?.cancel()
        monitor = nil
        statusValue.available = false
        await child?.stop()
        child = nil
        statusValue.available = false
        statusValue.detail = "Owned engine stopped."
    }
}

private final class ManagedChild: @unchecked Sendable {
    private let process: Process
    private let lock = NSLock()
    private var output = Data()
    var isRunning: Bool { process.isRunning }
    var pid: pid_t { process.processIdentifier }
    var tail: String { lock.withLock { String(decoding: output.suffix(8_192), as: UTF8.self) } }
    init(executable: URL, arguments: [String]) throws {
        process = Process()
        let pipe = Pipe()
        process.executableURL = executable
        process.environment = try RuntimeEnvironment.environment(for: executable)
        process.arguments = arguments
        process.standardOutput = pipe
        process.standardError = pipe
        process.standardInput = FileHandle.nullDevice
        try process.run()
        let process = self.process
        DispatchQueue.global(qos: .utility).async { [weak self] in
            while let chunk = try? pipe.fileHandleForReading.read(upToCount: 16 * 1024), !chunk.isEmpty {
                self?.lock.withLock {
                    self?.output.append(chunk)
                    if let count = self?.output.count, count > 64 * 1024 { self?.output.removeFirst(count - 64 * 1024) }
                }
            }
            process.waitUntilExit()
        }
    }
    func terminate() { if process.isRunning { process.terminate() } }
    func stop() async {
        terminate()
        let deadline = Date().addingTimeInterval(2)
        while process.isRunning && Date() < deadline { try? await Task.sleep(for: .milliseconds(25)) }
        if process.isRunning { kill(process.processIdentifier, SIGKILL) }
        while process.isRunning { try? await Task.sleep(for: .milliseconds(10)) }
    }
}
