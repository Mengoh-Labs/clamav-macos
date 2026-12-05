import Foundation
import Testing
@testable import ClamAVCore

private struct ManagedFixture {
    let root: URL
    let engineDirectory: URL
    let daemon: URL
    let updater: URL
    init(failPolicy: Bool = false, slowStartup: Bool = false, delegateSocket: Bool = false) throws {
        root = URL(fileURLWithPath: "/private/tmp/av-managed-" + UUID().uuidString)
        engineDirectory = root.appendingPathComponent("Engine")
        daemon = root.appendingPathComponent("fake-clamd")
        updater = root.appendingPathComponent("fake-freshclam")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try FileManager.default.createDirectory(at: engineDirectory.appendingPathComponent("Definitions"), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try Data("Managed.Test:0:*:4d656e676f684d616e61676564456e67696e6546697874757265\n".utf8).write(to: engineDirectory.appendingPathComponent("Definitions/test.ndb"))
        let script = """
        #!/usr/bin/python3
        import os, socket, sys, shlex, time, signal
        config = next(a.split('=',1)[1] for a in sys.argv if a.startswith('--config-file='))
        values = {}
        for line in open(config):
            parts = shlex.split(line)
            if len(parts) >= 2: values[parts[0]] = parts[1]
        with open(config + '.pid', 'w') as file: file.write(str(os.getpid()))
        if \(failPolicy ? "True" : "False") and values['DetectPUA'] == 'yes':
            print('test policy refused', flush=True)
            sys.exit(2)
        if \(slowStartup ? "True" : "False"): time.sleep(30)
        if \(delegateSocket ? "True" : "False"):
            responder = os.fork()
            if responder:
                def stop_responder(signum, frame):
                    try: os.kill(responder, signal.SIGTERM)
                    except ProcessLookupError: pass
                    os.waitpid(responder, 0)
                    sys.exit(0)
                signal.signal(signal.SIGTERM, stop_responder)
                while True: time.sleep(1)
        path = values['LocalSocket']
        try: os.unlink(path)
        except FileNotFoundError: pass
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(path)
        server.listen(8)
        while True:
            c, _ = server.accept()
            try:
                command = b''
                while not command.endswith(b'\\x00'):
                    b = c.recv(1)
                    if not b: break
                    command += b
                if command == b'zVERSION\\x00': c.sendall(b'ClamAV 1.5.5/12345/test\\x00')
            except BrokenPipeError: pass
            finally: c.close()
        """
        try Data(script.utf8).write(to: daemon)
        try Data("#!/usr/bin/python3\nimport sys\nprint('Permission denied: test database not writable')\nsys.exit(1)\n".utf8).write(to: updater)
        for file in [daemon, updater] { try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: file.path) }
    }
    func engine(timeout: TimeInterval = 15) -> ManagedEngine {
        ManagedEngine(configuration: .init(directory: engineDirectory, daemonURL: daemon, updaterURL: updater, bootstrapDirectories: [], startupTimeout: timeout))
    }
    func cleanup() { try? FileManager.default.removeItem(at: root) }
}

@Test func privateConfigurationQuotesSpacesAndRejectsDirectiveInjection() throws {
    let directory = URL(fileURLWithPath: "/private/tmp/Owned Engine")
    let config = try ManagedEngine.daemonConfiguration(directory: directory, settings: AVSettings(detectPUA: true, alertEncryptedArchives: true, alertBrokenExecutables: true))
    #expect(config.contains("DatabaseDirectory \"/private/tmp/Owned Engine/Definitions\""))
    #expect(config.contains("AlertExceedsMax yes"))
    #expect(config.contains("FixStaleSocket no"))
    #expect(config.contains("MaxFileSize 256M"))
    #expect(config.contains("MaxScanSize 256M"))
    #expect(config.contains("DetectPUA yes"))
    #expect(config.contains("AlertEncryptedArchive yes"))
    for path in ["/tmp/x\nTCPAddr 0.0.0.0", "/tmp/x\"", "/tmp/x\\", "/tmp/x\0"] {
        #expect(throws: (any Error).self) { try ManagedEngine.quoted(path) }
    }
    let update = try ManagedEngine.updaterConfiguration(directory: directory)
    #expect(update.contains("DatabaseMirror database.clamav.net"))
    #expect(update.contains("TestDatabases yes"))
    #expect(!update.contains("PrivateMirror"))
}

@Test func managedSupervisorStartsAndRollsBackFailedPolicy() async throws {
    let fixture = try ManagedFixture(failPolicy: true); defer { fixture.cleanup() }
    let engine = fixture.engine()
    try await engine.start(settings: AVSettings())
    #expect(await engine.status().available)
    await #expect(throws: (any Error).self) { try await engine.apply(settings: AVSettings(detectPUA: true)) }
    #expect(await engine.status().available)
    let config = try String(contentsOf: fixture.engineDirectory.appendingPathComponent("clamd.conf"), encoding: .utf8)
    #expect(config.contains("DetectPUA no"))
    await engine.stop()
    #expect(await engine.status().available == false)
}

@Test func ownedUpdaterFailureKeepsCurrentDaemonAndReportsPermissionError() async throws {
    let fixture = try ManagedFixture(); defer { fixture.cleanup() }
    let engine = fixture.engine()
    try await engine.start(settings: AVSettings())
    await #expect(throws: (any Error).self) { try await engine.update(settings: AVSettings()) }
    #expect(await engine.status().available)
    #expect(await engine.status().detail.contains("Permission denied"))
    let config = try String(contentsOf: fixture.engineDirectory.appendingPathComponent("freshclam.conf"), encoding: .utf8)
    #expect(config.contains(fixture.engineDirectory.appendingPathComponent("Definitions").path))
    await engine.stop()
}

@Test func ownedDaemonUnexpectedExitRestartsAndStopCancelsStartup() async throws {
    let fixture = try ManagedFixture(); defer { fixture.cleanup() }
    let engine = fixture.engine()
    try await engine.start(settings: AVSettings())
    let pidFile = fixture.engineDirectory.appendingPathComponent("clamd.conf.pid")
    let firstPID = try #require(Int32(String(contentsOf: pidFile, encoding: .utf8)))
    kill(firstPID, SIGKILL)
    var nextPID = firstPID
    for _ in 0..<100 {
        try await Task.sleep(for: .milliseconds(50))
        nextPID = Int32((try? String(contentsOf: pidFile, encoding: .utf8)) ?? "") ?? firstPID
        if nextPID != firstPID, await engine.status().available { break }
    }
    #expect(nextPID != firstPID)
    #expect(await engine.status().available)
    await engine.stop()
    #expect(kill(nextPID, 0) == -1)

    let slow = try ManagedFixture(slowStartup: true); defer { slow.cleanup() }
    let preparing = slow.engine(timeout: 10)
    let task = Task { try await preparing.start(settings: AVSettings()) }
    for _ in 0..<100 {
        if FileManager.default.fileExists(atPath: slow.engineDirectory.appendingPathComponent("clamd.conf.pid").path) { break }
        try await Task.sleep(for: .milliseconds(20))
    }
    await preparing.stop()
    await #expect(throws: (any Error).self) { try await task.value }
    #expect(await preparing.status().available == false)
}

@Test func missingDefinitionsAndUnsafeExecutableAreUnavailable() async throws {
    let fixture = try ManagedFixture(); defer { fixture.cleanup() }
    try FileManager.default.removeItem(at: fixture.engineDirectory.appendingPathComponent("Definitions/test.ndb"))
    let engine = fixture.engine()
    await #expect(throws: (any Error).self) { try await engine.start(settings: AVSettings()) }
    #expect(await engine.status().available == false)
    #expect(await engine.status().detail.contains("Missing definitions"))
    try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: fixture.daemon.path)
    #expect(throws: (any Error).self) { try ManagedEngine.validatedBinary(fixture.daemon) }
    await engine.stop()
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["CLAMAV_LIVE_TEST"] == "1"))
func liveOwnedEngineUsesSmallDefinitionsAndAppliesPolicy() async throws {
    let fixture = try ManagedFixture(); defer { fixture.cleanup() }
    let engine = ManagedEngine(configuration: .init(directory: fixture.engineDirectory, bootstrapDirectories: [], startupTimeout: 10))
    try await engine.start(settings: AVSettings())
    #expect(await engine.status().available)
    let file = fixture.root.appendingPathComponent("control")
    try Data("MengohManagedEngineFixture".utf8).write(to: file)
    let result = try await ClamdClient.scan(path: file.path, socketPath: await engine.socketPath, cancellation: CancellationHandle())
    #expect(result.signature == "Managed.Test.UNOFFICIAL")
    try await engine.apply(settings: AVSettings(detectPUA: true, alertEncryptedArchives: true))
    #expect(await engine.status().available)
    #expect(try String(contentsOf: fixture.engineDirectory.appendingPathComponent("clamd.conf"), encoding: .utf8).contains("DetectPUA yes"))
    await engine.stop()
}

@Test func exclusionAndScheduleChangesKeepOwnedDaemonPID() async throws {
    let fixture = try ManagedFixture(); defer { fixture.cleanup() }
    let engine = fixture.engine()
    try await engine.start(settings: AVSettings())
    let pidFile = fixture.engineDirectory.appendingPathComponent("clamd.conf.pid")
    let firstPID = try #require(Int32(String(contentsOf: pidFile, encoding: .utf8)))
    let changed = AVSettings(exclusions: [PathExclusion(path: "/private/tmp/ignored", isDirectory: true)], scheduleEnabled: true, scheduleHour: 11)
    try await engine.apply(settings: changed)
    #expect(try Int32(String(contentsOf: pidFile, encoding: .utf8)) == firstPID)
    #expect(kill(firstPID, 0) == 0)
    #expect(await engine.status().available)
    await engine.stop()
}

@Test func signedDefinitionBootstrapPreservesArchiveTypeDuringCopyVerification() async throws {
    for suffix in ["cvd", "cld"] {
        let fixture = try ManagedFixture(); defer { fixture.cleanup() }
        try FileManager.default.removeItem(at: fixture.engineDirectory.appendingPathComponent("Definitions/test.ndb"))
        let source = fixture.root.appendingPathComponent("Bootstrap")
        try FileManager.default.createDirectory(at: source, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        try Data("signed database fixture".utf8).write(to: source.appendingPathComponent("daily." + suffix))
        let verifier = fixture.root.appendingPathComponent("fake-sigtool")
        try Data("#!/usr/bin/python3\nimport os, sys\np = sys.argv[-1]\nif not p.endswith(('.cvd', '.cld')) or not os.path.isfile(p): sys.exit(1)\nprint('Verification OK')\n".utf8).write(to: verifier)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: verifier.path)
        let engine = ManagedEngine(configuration: .init(directory: fixture.engineDirectory, daemonURL: fixture.daemon, updaterURL: fixture.updater, verifierURL: verifier, bootstrapDirectories: [source], startupTimeout: 3))
        try await engine.start(settings: AVSettings())
        #expect(await engine.status().available)
        #expect(try Data(contentsOf: fixture.engineDirectory.appendingPathComponent("Definitions/daily." + suffix)) == Data("signed database fixture".utf8))
        await engine.stop()
    }
}


@Test func interruptedFreshclamTemporaryDirectoryDoesNotBrickStartOrUpdate() async throws {
    let fixture = try ManagedFixture(); defer { fixture.cleanup() }
    let temporary = fixture.engineDirectory.appendingPathComponent("Definitions/tmp.0123456789")
    try FileManager.default.createDirectory(at: temporary, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    // Nothing inside an interrupted update is installed or traversed as a DB.
    let outside = fixture.root.appendingPathComponent("outside-control")
    try Data("outside remains untouched".utf8).write(to: outside)
    try FileManager.default.createSymbolicLink(at: temporary.appendingPathComponent("partial.cvd"), withDestinationURL: outside)
    try Data("#!/usr/bin/python3\nprint('definitions already up to date')\n".utf8).write(to: fixture.updater)
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: fixture.updater.path)
    let engine = fixture.engine()
    try await engine.start(settings: AVSettings())
    #expect(await engine.status().available)
    let firstSocket = await engine.socketPath
    _ = try await engine.update(settings: AVSettings())
    #expect(await engine.status().available)
    #expect(await engine.socketPath != firstSocket)
    #expect(FileManager.default.fileExists(atPath: temporary.path))
    #expect(try Data(contentsOf: outside) == Data("outside remains untouched".utf8))
    await engine.stop()
}

@Test func interruptedUpdateContentsNeverCountAsInstalledDefinitions() async throws {
    let fixture = try ManagedFixture(); defer { fixture.cleanup() }
    try FileManager.default.removeItem(at: fixture.engineDirectory.appendingPathComponent("Definitions/test.ndb"))
    let temporary = fixture.engineDirectory.appendingPathComponent("Definitions/tmp.abcdef0123")
    try FileManager.default.createDirectory(at: temporary, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    try Data("unvalidated partial archive".utf8).write(to: temporary.appendingPathComponent("daily.cvd"))
    let engine = fixture.engine()
    await #expect(throws: (any Error).self) { try await engine.start(settings: AVSettings()) }
    #expect(await engine.status().available == false)
    #expect(await engine.status().detail.contains("Missing definitions"))
    #expect(await engine.expectedDaemonPID() == nil)
    #expect(FileManager.default.fileExists(atPath: temporary.path))
    await engine.stop()
}

@Test func definitionDirectoryRejectsUnexpectedTreesAndTemporarySymlinks() async throws {
    for symbolicLink in [false, true] {
        let fixture = try ManagedFixture(); defer { fixture.cleanup() }
        let entry = fixture.engineDirectory.appendingPathComponent(symbolicLink ? "Definitions/tmp.0123456789" : "Definitions/unexpected-directory")
        if symbolicLink {
            try FileManager.default.createSymbolicLink(at: entry, withDestinationURL: fixture.root)
        } else {
            try FileManager.default.createDirectory(at: entry, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        }
        let engine = fixture.engine()
        await #expect(throws: (any Error).self) { try await engine.start(settings: AVSettings()) }
        #expect(await engine.status().available == false)
        #expect(await engine.expectedDaemonPID() == nil)
        await engine.stop()
    }
}

@Test func staleSocketIsNotAdoptedOrSignalledByNewOwnedDaemon() async throws {
    let fixture = try ManagedFixture(); defer { fixture.cleanup() }
    let staleSocket = fixture.engineDirectory.appendingPathComponent("clamd.socket")
    let staleConfiguration = fixture.root.appendingPathComponent("stale.conf")
    try Data("LocalSocket \"\(staleSocket.path)\"\nDetectPUA no\n".utf8).write(to: staleConfiguration)
    let stale = Process()
    stale.executableURL = fixture.daemon
    stale.arguments = ["--config-file=" + staleConfiguration.path]
    stale.standardOutput = FileHandle.nullDevice
    stale.standardError = FileHandle.nullDevice
    try stale.run()
    defer { if stale.isRunning { stale.terminate() }; stale.waitUntilExit() }
    let launchDeadline = ContinuousClock.now + .seconds(15)
    while stale.isRunning && ContinuousClock.now < launchDeadline {
        if FileManager.default.fileExists(atPath: staleSocket.path) { break }
        try await Task.sleep(for: .milliseconds(20))
    }
    try #require(FileManager.default.fileExists(atPath: staleSocket.path))
    let engine = fixture.engine()
    try await engine.start(settings: AVSettings())
    #expect(await engine.status().available)
    #expect(await engine.socketPath != staleSocket.path)
    let identity = try #require(await engine.connectionIdentity())
    #expect(identity.pid != stale.processIdentifier)
    let expectedPID = await engine.expectedDaemonPID()
    #expect(identity.pid == expectedPID)
    #expect(stale.isRunning)
    await engine.stop()
    #expect((await engine.connectionIdentity())?.pid == nil)
    #expect(stale.isRunning)
}

@Test func foreignResponderCannotMakeOwnedChildAppearReady() async throws {
    let fixture = try ManagedFixture(delegateSocket: true); defer { fixture.cleanup() }
    let engine = fixture.engine(timeout: 1)
    await #expect(throws: (any Error).self) { try await engine.start(settings: AVSettings()) }
    #expect(await engine.status().available == false)
    #expect(await engine.expectedDaemonPID() == nil)
    #expect((await engine.connectionIdentity())?.pid == nil)
    await engine.stop()
}
