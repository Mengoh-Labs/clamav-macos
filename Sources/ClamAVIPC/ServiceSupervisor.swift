import ClamAVCore
import Darwin
import Foundation

actor ServiceSupervisor {
    private var launching: Task<Bool, Error>?

    /// False means a valid older service is deliberately left running until its
    /// active work finishes. Callers can still inspect/cancel that work.
    func ensureRunning(configuration: ServiceConfiguration) async throws -> Bool {
        if let launching { return try await launching.value }
        let task = Task {
            let reconciled = try await SocketIO.perform { try Self.reconcile(configuration: configuration) }
            guard reconciled else { return false }
            for _ in 0..<60 {
                if let fd = try? await SocketIO.perform({ try SocketIO.connect(path: configuration.socketURL.path, uid: configuration.userID, timeout: 1) }) {
                    Darwin.close(fd)
                    return true
                }
                try await Task.sleep(for: .milliseconds(250))
            }
            throw IPCError.unavailable("The per-user ClamAV service did not create its private socket. Inspect its LaunchAgent status.")
        }
        launching = task
        defer { launching = nil }
        return try await task.value
    }

    private static func helperURL(configuration: ServiceConfiguration) throws -> URL {
        let executable = Bundle.main.executableURL ?? URL(fileURLWithPath: CommandLine.arguments[0])
        let candidates = [Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/clamav-service"), executable.deletingLastPathComponent().appendingPathComponent("clamav-service")]
        for candidate in candidates {
            let url = candidate.resolvingSymlinksInPath()
            guard FileManager.default.isExecutableFile(atPath: url.path) else { continue }
            let identity = try CodeIdentityPolicy(pinnedTeamID: configuration.pinnedClientTeamID, allowUnsignedDevelopment: configuration.allowUnsignedDevelopmentClients, identifiers: ["com.mengohlabs.clamav.service"])
            try identity.validateExecutable(url)
            try HelperValidation.validatePath(url, validatedSignature: identity.teamID != nil)
            if identity.teamID != nil || !configuration.allowUnsignedDevelopmentClients { try ServiceInstallation.validateProductionLocation(url) }
            return url
        }
        throw IPCError.unavailable("clamav-service is missing. Install the packaged app or build its sibling service executable.")
    }

    private static func reconcile(configuration: ServiceConfiguration) throws -> Bool {
        guard configuration.userID == geteuid(), geteuid() != 0 else { throw IPCError.invalid("Only the current non-root user's LaunchAgent may be installed.") }
        let helper = try helperURL(configuration: configuration)
        let identity = try CodeIdentityPolicy(pinnedTeamID: configuration.pinnedClientTeamID, allowUnsignedDevelopment: configuration.allowUnsignedDevelopmentClients, identifiers: ["com.mengohlabs.clamav.service"])
        let program = ServiceInstallation.arguments(helper: helper, configuration: configuration)
        let desired = RunningServiceIdentity(helperPath: helper.path, helperSHA256: try ServiceInstallation.digest(helper), arguments: Array(program.dropFirst()))
        let socketDirectory = configuration.socketURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: socketDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try SocketIO.validateDirectory(socketDirectory, uid: configuration.userID)
        let lock = open(socketDirectory.appendingPathComponent("installation.lock").path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard lock >= 0 else { throw SocketIO.systemError("Open service installation lock") }
        defer { flock(lock, LOCK_UN); Darwin.close(lock) }
        var lockInfo = stat()
        guard fstat(lock, &lockInfo) == 0, lockInfo.st_uid == configuration.userID, lockInfo.st_mode & S_IFMT == S_IFREG,
              lockInfo.st_mode & 0o077 == 0, lockInfo.st_nlink == 1 else { throw IPCError.invalid("Unsafe service installation lock.") }
        let lockDeadline = ProcessInfo.processInfo.systemUptime + 20
        while flock(lock, LOCK_EX | LOCK_NB) != 0 {
            guard errno == EWOULDBLOCK, ProcessInfo.processInfo.systemUptime < lockDeadline else { throw IPCError.unavailable("Another app is reconciling the background service. Try again shortly.") }
            Thread.sleep(forTimeInterval: 0.1)
        }

        let directory = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try SocketIO.rejectSymlinks(directory.path)
        var parent = stat()
        guard lstat(directory.path, &parent) == 0, parent.st_uid == geteuid(), parent.st_mode & 0o022 == 0 else { throw IPCError.invalid("LaunchAgents directory has unsafe ownership or permissions.") }
        let label = "ai.mengoh.clamav.service"
        let plist = directory.appendingPathComponent(label + ".plist")
        let definition: [String: Any] = ["Label": label, "ProgramArguments": program,
            "RunAtLoad": true, "KeepAlive": true, "ProcessType": "Background", "ThrottleInterval": 10, "Umask": 0o077]
        let previous = try readDefinition(plist)
        let definitionMatches = previous.map { NSDictionary(dictionary: $0).isEqual(to: definition) } ?? false
        let connected = (try? SocketIO.connect(path: configuration.socketURL.path, uid: configuration.userID, timeout: 2))
        let running: Bool
        if let connected { Darwin.close(connected); running = true } else { running = false }
        if running {
            // No unsigned fallback: an unverifiable old process is never sent a
            // shutdown request. Recovery is explicit instead of silently trusting it.
            let infoResponse = try? rpc(Request(operation: .serviceInfo), configuration: configuration, identity: identity)
            if infoResponse?.serviceInfo == desired, definitionMatches { return true }
            let snapshot: AVSnapshot
            do {
                guard let value = try rpc(Request(operation: .snapshot), configuration: configuration, identity: identity).snapshot else { throw IPCError.invalid("Old service omitted its state.") }
                snapshot = value
            } catch {
                throw IPCError.unavailable("The running service could not be authenticated for a safe upgrade. Finish active scans and stop the old per-user agent before reopening the installed app. \(error.localizedDescription)")
            }
            if snapshot.scans.contains(where: { $0.state == .running || $0.state == .queued }) { return false }
            let preparation = try? rpc(Request(operation: .prepareUpgrade), configuration: configuration, identity: identity)
            if infoResponse?.serviceInfo != nil, preparation == nil { throw IPCError.unavailable("The service could not acknowledge a safe upgrade. Existing work was left running.") }
            if let prepared = preparation {
                // The new protocol gates new requests atomically before Core.close.
                if prepared.error != nil { return false }
                guard prepared.message == "Ready for service replacement." else { throw IPCError.invalid("Service did not acknowledge a safe upgrade.") }
            }
            // Legacy peers lack prepareUpgrade. They are migrated only after an
            // authenticated idle snapshot; SIGTERM still uses graceful shutdown.
        }
        let domain = "gui/\(configuration.userID)"
        let target = domain + "/" + label
        if try runLaunchctl(["print", target]) == 0 {
            guard try runLaunchctl(["bootout", target]) == 0 else { throw IPCError.unavailable("Could not gracefully unload the old ClamAV service. Its LaunchAgent was left unchanged.") }
        }
        let data = try PropertyListSerialization.data(fromPropertyList: definition, format: .xml, options: 0)
        try data.write(to: plist, options: .atomic)
        guard chmod(plist.path, 0o600) == 0 else { throw SocketIO.systemError("Secure LaunchAgent plist") }
        guard try runLaunchctl(["bootstrap", domain, plist.path]) == 0 else { throw IPCError.unavailable("launchd could not load the reconciled per-user ClamAV service. Reopen the installed app to retry.") }
        return true
    }

    private static func readDefinition(_ url: URL) throws -> [String: Any]? {
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 { if errno == ENOENT { return nil }; throw SocketIO.systemError("Read LaunchAgent definition") }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(), info.st_nlink == 1,
              info.st_mode & 0o022 == 0, info.st_size <= 65_536 else { throw IPCError.invalid("Refusing an unsafe LaunchAgent plist.") }
        let data = try handle.read(upToCount: 65_537) ?? Data()
        guard data.count <= 65_536 else { throw IPCError.invalid("LaunchAgent plist is too large.") }
        return try PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any]
    }
    private static func rpc(_ request: Request, configuration: ServiceConfiguration, identity: CodeIdentityPolicy) throws -> Response {
        let fd = try SocketIO.connect(path: configuration.socketURL.path, uid: configuration.userID, timeout: 5)
        defer { Darwin.close(fd) }
        try identity.validatePeer(fd)
        try SocketIO.writeFrame(JSONEncoder().encode(request), fd: fd, limit: SocketIO.requestLimit)
        let response = try JSONDecoder().decode(Response.self, from: SocketIO.readFrame(fd: fd, limit: SocketIO.responseLimit, timeout: 60))
        guard response.version == 1, response.id == request.id else { throw IPCError.invalid("Invalid service reconciliation response.") }
        return response
    }
    private static func runLaunchctl(_ arguments: [String]) throws -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        let deadline = ProcessInfo.processInfo.systemUptime + 20
        while process.isRunning, ProcessInfo.processInfo.systemUptime < deadline { Thread.sleep(forTimeInterval: 0.025) }
        if process.isRunning { process.terminate(); throw IPCError.unavailable("launchctl timed out reconciling the per-user service.") }
        process.waitUntilExit()
        return process.terminationStatus
    }
}
