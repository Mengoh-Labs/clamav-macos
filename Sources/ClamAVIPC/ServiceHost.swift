import ClamAVCore
import Darwin
import Foundation

private final class Listener: @unchecked Sendable {
    private let lock = NSLock()
    private var descriptor: Int32
    init(_ descriptor: Int32) { self.descriptor = descriptor }
    func current() -> Int32 { lock.withLock { descriptor } }
    func close() { lock.withLock { if descriptor >= 0 { shutdown(descriptor, SHUT_RDWR); Darwin.close(descriptor); descriptor = -1 } } }
    deinit { close() }
}

private final class HostOwnership: @unchecked Sendable {
    let fd: Int32
    init(parent: URL, uid: uid_t) throws {
        fd = open(parent.appendingPathComponent("host.lock").path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw SocketIO.systemError("Open service host lock") }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == uid,
              info.st_nlink == 1, info.st_mode & 0o077 == 0, flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            Darwin.close(fd)
            throw IPCError.invalid("Another service host is running or its ownership lock is unsafe.")
        }
    }
    deinit { flock(fd, LOCK_UN); Darwin.close(fd) }
}

private final class HostLifecycle: @unchecked Sendable {
    private let lock = NSLock()
    private var started = false
    private var stopped = false
    private var tasks: [Task<Void, Never>] = []
    private var cleanupTask: Task<Void, Never>?
    private var upgrading = false
    private var upgradeReady = false
    private var activeOperations = 0
    func beginWork() -> Bool { lock.withLock { guard !upgrading, !stopped else { return false }; activeOperations += 1; return true } }
    func endWork() { lock.withLock { activeOperations -= 1 } }
    func beginUpgrade() -> Bool { lock.withLock { guard !upgrading, !stopped, activeOperations == 0 else { return false }; upgrading = true; return true } }
    func endUpgrade() { lock.withLock { upgrading = false } }
    func markUpgradeReady() { lock.withLock { upgradeReady = true } }
    var isUpgradeReady: Bool { lock.withLock { upgradeReady } }
    var isUpgrading: Bool { lock.withLock { upgrading } }
    func begin() -> Bool { lock.withLock { guard !started, !stopped else { return false }; started = true; return true } }
    func add(_ task: Task<Void, Never>) { lock.withLock { if stopped { task.cancel() } else { tasks.append(task) } } }
    func cleanup(_ operation: @escaping @Sendable () async -> Void) -> Task<Void, Never> {
        lock.withLock {
            if let cleanupTask { return cleanupTask }
            let task = Task { await operation() }
            cleanupTask = task
            return task
        }
    }
    func stop() { lock.withLock { stopped = true; for task in tasks { task.cancel() }; tasks.removeAll() } }
}

public final class ServiceHost: @unchecked Sendable {
    private let configuration: ServiceConfiguration
    private let service: AntivirusService
    private let listener: Listener
    private let connections = DispatchSemaphore(value: 16)
    private let socketInode: ino_t
    private let ownership: HostOwnership
    private let monitor = DownloadsResponseMonitor()
    private let scheduler: DailyScheduler
    private let automaticUpdates: AutomaticDefinitionUpdates
    private let lifecycle: HostLifecycle
    private let clientIdentity: CodeIdentityPolicy
    private let runningIdentity: RunningServiceIdentity
    private let notificationRelay: DetectionNotificationRelay

    public init(configuration: ServiceConfiguration = .init()) throws {
        guard configuration.userID == geteuid(), geteuid() != 0 else { throw IPCError.invalid("ClamAV service must run as the requested non-root user.") }
        self.configuration = configuration
        let lifecycle = HostLifecycle()
        self.lifecycle = lifecycle
        let relay = DetectionNotificationRelay(configuration: configuration)
        notificationRelay = relay
        let ownExecutable = (Bundle.main.executableURL ?? URL(fileURLWithPath: CommandLine.arguments[0])).resolvingSymlinksInPath()
        runningIdentity = RunningServiceIdentity(helperPath: ownExecutable.path, helperSHA256: try ServiceInstallation.digest(ownExecutable), arguments: Array(CommandLine.arguments.dropFirst()))
        clientIdentity = try CodeIdentityPolicy(pinnedTeamID: configuration.pinnedClientTeamID, allowUnsignedDevelopment: configuration.allowUnsignedDevelopmentClients, identifiers: ["com.mengohlabs.clamav", "com.mengohlabs.clamav.cli"])
        let parent = configuration.socketURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try SocketIO.validateDirectory(parent, uid: configuration.userID)
        ownership = try HostOwnership(parent: parent, uid: configuration.userID)
        try FileManager.default.createDirectory(at: configuration.stateDirectory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try SocketIO.validateDirectory(configuration.stateDirectory, uid: configuration.userID)
        // A second host must never remove the first host's live socket.
        var existing = stat()
        if lstat(configuration.socketURL.path, &existing) == 0 {
            if let fd = try? SocketIO.connect(path: configuration.socketURL.path, uid: configuration.userID, timeout: 2) {
                Darwin.close(fd)
                throw IPCError.invalid("ClamAV service is already running.")
            }
            guard existing.st_mode & S_IFMT == S_IFSOCK, existing.st_uid == configuration.userID,
                  existing.st_mode & 0o077 == 0 else { throw IPCError.invalid("Refusing to replace an unsafe service socket.") }
            guard unlink(configuration.socketURL.path) == 0 else { throw SocketIO.systemError("Remove stale socket") }
        }
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SocketIO.systemError("Create service listener") }
        do {
            try SocketIO.configure(fd)
            var address = try SocketIO.address(configuration.socketURL.path)
            let result = withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
            }
            guard result == 0 else { throw SocketIO.systemError("Bind service socket") }
            guard chmod(configuration.socketURL.path, 0o600) == 0, Darwin.listen(fd, 16) == 0 else { throw SocketIO.systemError("Secure service socket") }
            var info = stat()
            guard lstat(configuration.socketURL.path, &info) == 0 else { throw SocketIO.systemError("Inspect service socket") }
            socketInode = info.st_ino
            listener = Listener(fd)
            let core = AntivirusService(stateDirectory: configuration.stateDirectory, scannerURL: configuration.scannerURL,
                                       updaterURL: configuration.updaterURL, clamdSocketPath: configuration.clamdSocketPath,
                                       managedDaemon: configuration.scannerURL == nil && configuration.clamdSocketPath == nil)
            service = core
            scheduler = try DailyScheduler(directory: configuration.stateDirectory, options: configuration.schedulerOptions,
                                           snapshot: { await core.snapshot() },
                                           scan: {
                                               guard lifecycle.beginWork() else { throw AntivirusError.busy }
                                               defer { lifecycle.endWork() }
                                               let result = try await core.scan(paths: $0, kind: .quick, trigger: .scheduled)
                                               await relay.wakeForFindings(result.findings)
                                               return result
                                           })
            automaticUpdates = AutomaticDefinitionUpdates(directory: configuration.stateDirectory,
                                            managed: configuration.scannerURL == nil && configuration.clamdSocketPath == nil,
                                            options: configuration.automaticUpdateOptions,
                                            snapshot: { await core.snapshot() }, update: {
                                                guard lifecycle.beginWork() else { throw AntivirusError.busy }
                                                defer { lifecycle.endWork() }
                                                return try await core.updateDefinitions()
                                            })
        } catch { Darwin.close(fd); throw error }
    }

    /// Starts accepting in a bounded Dispatch worker. Scans belong to the host,
    /// so closing a client connection does not cancel work in the core actor.
    public func start() {
        guard lifecycle.begin() else { return }
        lifecycle.add(Task { [service, configuration, lifecycle] in
            if configuration.scannerURL == nil && configuration.clamdSocketPath == nil {
                guard lifecycle.beginWork() else { return }
                defer { lifecycle.endWork() }
                // Core preserves startup failures in its engine snapshot.
                do { try await service.startManagedEngine() } catch { }
            }
        })
        lifecycle.add(Task { [monitor, service, lifecycle, notificationRelay] in
            await monitor.run(service: service) { path in
                guard lifecycle.beginWork() else { throw AntivirusError.busy }
                defer { lifecycle.endWork() }
                let receipt = try await service.respond(path: path, trigger: .realTime)
                await notificationRelay.wakeForFindings(receipt.findings)
                return receipt
            }
        })
        lifecycle.add(Task { [scheduler] in await scheduler.run() })
        lifecycle.add(Task { [automaticUpdates] in await automaticUpdates.run() })
        DispatchQueue.global(qos: .utility).async { [self] in
            while listener.current() >= 0 {
                let fd = Darwin.accept(listener.current(), nil, nil)
                if fd < 0 { if errno == EINTR { continue }; if listener.current() < 0 { return }; continue }
                guard connections.wait(timeout: .now()) == .success else { Darwin.close(fd); continue }
                Task { [self] in
                    defer { Darwin.close(fd); connections.signal() }
                    do {
                        let request: Request = try await SocketIO.perform {
                            try SocketIO.configure(fd)
                            try SocketIO.checkPeer(fd, expectedUID: self.configuration.userID)
                            try self.clientIdentity.validatePeer(fd)
                            return try JSONDecoder().decode(Request.self, from: SocketIO.readFrame(fd: fd, limit: SocketIO.requestLimit, timeout: 10))
                        }
                        let response = await execute(request)
                        try await SocketIO.perform {
                            try SocketIO.configure(fd)
                            try SocketIO.writeFrame(JSONEncoder().encode(response), fd: fd, limit: SocketIO.responseLimit)
                        }
                    } catch {
                        // Invalid/untrusted frames receive no response. Typed operation failures
                        // are returned by execute; failed response delivery never cancels a scan.
                    }
                }
            }
        }
    }
    public func stop() {
        lifecycle.stop()
        listener.close()
        var info = stat()
        if lstat(configuration.socketURL.path, &info) == 0, info.st_ino == socketInode, info.st_uid == configuration.userID { unlink(configuration.socketURL.path) }
        _ = lifecycle.cleanup { [service] in await service.shutdown() }
    }
    public func shutdown() async {
        stop()
        await lifecycle.cleanup { [service] in await service.shutdown() }.value
    }
    private func execute(_ request: Request) async -> Response {
        var response = Response(id: request.id)
        guard request.version == 1 else { response.error = "Unsupported service protocol version."; return response }
        if lifecycle.isUpgrading && ![Operation.snapshot, .serviceInfo, .prepareUpgrade].contains(request.operation) {
            response.error = "The service is preparing an upgrade; try again after it restarts."
            return response
        }
        let requiresWorkGate = ![Operation.snapshot, .serviceInfo, .prepareUpgrade, .cancel].contains(request.operation)
        if requiresWorkGate && !lifecycle.beginWork() {
            response.error = "The service is preparing an upgrade; try again after it restarts."
            return response
        }
        defer { if requiresWorkGate { lifecycle.endWork() } }
        do {
            switch request.operation {
            case .serviceInfo: response.serviceInfo = runningIdentity
            case .prepareUpgrade:
                if lifecycle.isUpgradeReady { response.message = "Ready for service replacement."; break }
                guard lifecycle.beginUpgrade() else { throw IPCError.unavailable("Service upgrade is already in progress.") }
                do { try await service.close(); lifecycle.markUpgradeReady(); lifecycle.stop(); response.message = "Ready for service replacement." }
                catch { lifecycle.endUpgrade(); throw error }
            case .snapshot:
                var snapshot = await service.snapshot()
                snapshot.malwareResponseStatus = await monitor.status
                snapshot.schedulerStatus = await scheduler.status
                snapshot.definitionUpdateStatus = await automaticUpdates.status
                response.snapshot = snapshot
            case .scan:
                guard let paths = request.paths, let kind = request.kind, !paths.isEmpty, paths.count <= 1_000,
                      paths.allSatisfy({ $0.hasPrefix("/") && !$0.utf8.contains(0) }) else { throw IPCError.invalid("A scan requires up to 1000 absolute file paths and a scan kind.") }
                let result = try await service.scan(paths: paths, kind: kind)
                response.scan = result
                await notificationRelay.wakeForFindings(result.findings)
            case .respond:
                guard let paths = request.paths, paths.count == 1 else { throw IPCError.invalid("One file path is required.") }
                let receipt = try await service.respond(path: paths[0], trigger: .manual)
                response.malwareResponse = receipt
                await notificationRelay.wakeForFindings(receipt.findings)
            case .cancel: await service.cancelScan()
            case .update:
                response.message = try await service.updateDefinitions()
                await automaticUpdates.recordSuccess()
            case .settings:
                guard let settings = request.settings else { throw IPCError.invalid("Settings payload is required.") }
                try await service.saveSettings(settings)
            case .quarantine:
                guard let finding = request.finding else { throw IPCError.invalid("Finding payload is required.") }
                response.item = try await service.quarantine(finding)
            case .restore, .delete:
                guard let item = request.item else { throw IPCError.invalid("Quarantine payload is required.") }
                if request.operation == .restore { try await service.restore(item) } else { try await service.deleteQuarantine(item) }
            }
        } catch { response.error = String(error.localizedDescription.prefix(16_384)) }
        return response
    }

    public static func run(arguments: [String] = Array(CommandLine.arguments.dropFirst())) async throws {
        guard arguments.first == "--run" else { throw IPCError.invalid("Usage: clamav-service --run [--socket PATH --state PATH --uid UID]") }
        var configuration = ServiceConfiguration()
        var index = 1
        var seen = Set<String>()
        while index < arguments.count {
            if arguments[index] == "--allow-unsigned-development" {
                guard seen.insert(arguments[index]).inserted else { throw IPCError.invalid("Duplicate development flag.") }
                configuration.allowUnsignedDevelopmentClients = true
                index += 1
                continue
            }
            guard index + 1 < arguments.count, seen.insert(arguments[index]).inserted else { throw IPCError.invalid("Malformed or duplicate service argument.") }
            let value = arguments[index + 1]
            switch arguments[index] {
            case "--socket": guard value.hasPrefix("/") else { throw IPCError.invalid("Socket path must be absolute.") }; configuration.socketURL = URL(fileURLWithPath: value)
            case "--state": guard value.hasPrefix("/") else { throw IPCError.invalid("State path must be absolute.") }; configuration.stateDirectory = URL(fileURLWithPath: value, isDirectory: true)
            case "--team-id": configuration.pinnedClientTeamID = value
            case "--uid": guard let uid = UInt32(value), uid == geteuid() else { throw IPCError.invalid("Service UID does not match current user.") }; configuration.userID = uid
            default: throw IPCError.invalid("Unknown service argument.")
            }
            index += 2
        }
        let signals = ShutdownSignals()
        let host = try ServiceHost(configuration: configuration)
        host.start()
        defer { host.stop() }
        for await _ in signals.stream { break }
        await host.shutdown()
    }
}
