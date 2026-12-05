import Darwin
import Foundation
import Testing
@testable import ClamAVCore

@Suite(.serialized)
struct SignatureExceptionPolicyTests {
    @Test func legacySettingsRetainPathsWithoutExceptions() throws {
        let original = AVSettings(exclusions: [PathExclusion(path: "/private/tmp/control", isDirectory: false)])
        let decoded = try JSONDecoder().decode(AVSettings.self, from: JSONEncoder().encode(original))
        #expect(decoded.signatureExceptions == nil)
        #expect(decoded.effectiveSignatureExceptions.isEmpty)
        #expect(decoded.exclusions == original.exclusions)
    }
    @Test func patternsInjectionVersionsAndDuplicatesAreRejected() throws {
        for name in ["*", "PUA.*", "Name\nOther", "Name:abcd", " Name", "Name ", "Name\\Value",
                     "Name#Value", "Name;Other", "Heuristics.Broken.Executable", "Ä.Name", String(repeating: "a", count: 257)] {
            #expect(throws: (any Error).self) { try SignatureException.canonicalName(name) }
        }
        #expect(try SignatureException.canonicalName("Local.Exact-1.UNOFFICIAL") == "Local.Exact-1")
        #expect(throws: (any Error).self) {
            try AVSettings(signatureExceptions: [SignatureException(version: 2, signature: "Local.Exact")]).validatedSignaturePolicy()
        }
        #expect(throws: (any Error).self) {
            try AVSettings(signatureExceptions: [SignatureException(signature: "Local.Exact"),
                SignatureException(signature: "Local.Exact.UNOFFICIAL")]).validatedSignaturePolicy()
        }
        let policy = try AVSettings(signatureExceptions: [SignatureException(signature: "Local.Exact"),
            SignatureException(signature: "local.Exact")]).validatedSignaturePolicy()
        #expect(policy.effectiveSignatureExceptions.count == 2)
    }
    @Test func persistenceFailureRestoresPreviousIgnoreFileAndPathSettings() async throws {
        let fixture = try SignaturePolicyFixture(); defer { fixture.cleanup() }
        let service = AntivirusService(stateDirectory: fixture.root.appendingPathComponent("Service"), managedDaemon: true)
        let path = PathExclusion(path: "/private/tmp/kept", isDirectory: true)
        let previous = AVSettings(exclusions: [path], signatureExceptions: [SignatureException(signature: "Local.Previous")])
        try await service.saveSettings(previous)
        let stateFile = fixture.root.appendingPathComponent("Service/state.json")
        let ignore = fixture.root.appendingPathComponent("Service/Engine/Definitions/" + SignatureExceptionDatabase.filename)
        let saved = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: stateFile)) as? [String: Any])
        #expect((saved["settings"] as? [String: Any])?["signatureExceptions"] != nil)
        try FileManager.default.removeItem(at: stateFile)
        try FileManager.default.createDirectory(at: stateFile, withIntermediateDirectories: false)
        var next = previous
        next.signatureExceptions = [SignatureException(signature: "Local.Next")]
        await #expect(throws: (any Error).self) { try await service.saveSettings(next) }
        let snapshot = await service.snapshot()
        #expect(snapshot.settings == previous)
        #expect(snapshot.settings.exclusions == [path])
        let restored = try String(contentsOf: ignore, encoding: .utf8)
        #expect(restored.contains("Local.Previous\n"))
        #expect(!restored.contains("Local.Next\n"))
    }
    @Test func externalEngineRejectsSignatureChangesAndPreservesPaths() async throws {
        let fixture = try SignaturePolicyFixture(); defer { fixture.cleanup() }
        let service = AntivirusService(stateDirectory: fixture.root.appendingPathComponent("External"), scannerURL: URL(fileURLWithPath: "/usr/bin/true"))
        let path = PathExclusion(path: "/private/tmp/retained", isDirectory: false)
        try await service.saveSettings(AVSettings(exclusions: [path]))
        await #expect(throws: (any Error).self) {
            try await service.saveSettings(AVSettings(exclusions: [path], signatureExceptions: [SignatureException(signature: "Local.Exact")]))
        }
        let snapshot = await service.snapshot()
        #expect(snapshot.settings.exclusions == [path])
        #expect(snapshot.settings.effectiveSignatureExceptions.isEmpty)
    }
    @Test func failedReloadRestoresPriorIgnoreFileAndLiveOwnedChild() async throws {
        let fixture = try SignaturePolicyFixture(rejectReload: true); defer { fixture.cleanup() }
        let engine = fixture.engine()
        let previous = AVSettings(signatureExceptions: [SignatureException(signature: "Local.Previous")])
        do {
            try await engine.start(settings: previous)
            let firstPID = try #require(await engine.expectedDaemonPID())
            await #expect(throws: (any Error).self) {
                try await engine.apply(settings: AVSettings(signatureExceptions: [SignatureException(signature: "Reject.Test")]))
            }
            #expect(await engine.status().available)
            #expect(await engine.expectedDaemonPID() != firstPID)
            let restored = try String(contentsOf: fixture.ignoreFile, encoding: .utf8)
            #expect(restored.contains("Local.Previous\n"))
            #expect(!restored.contains("Reject.Test\n"))
            let restoredPID = await engine.expectedDaemonPID()
            try await engine.apply(settings: AVSettings(signatureExceptions: [SignatureException(signature: "Local.Previous")]))
            #expect(await engine.expectedDaemonPID() == restoredPID)
            await engine.stop()
        } catch { await engine.stop(); throw error }
    }
    @Test func unsafeIgnoreSymlinkIsRejectedBeforeStoppingChild() async throws {
        let fixture = try SignaturePolicyFixture(); defer { fixture.cleanup() }
        let engine = fixture.engine()
        do {
            try await engine.start(settings: AVSettings())
            let firstPID = await engine.expectedDaemonPID()
            let outside = fixture.root.appendingPathComponent("outside")
            try Data("outside data".utf8).write(to: outside)
            try FileManager.default.removeItem(at: fixture.ignoreFile)
            try FileManager.default.createSymbolicLink(at: fixture.ignoreFile, withDestinationURL: outside)
            await #expect(throws: (any Error).self) {
                try await engine.apply(settings: AVSettings(signatureExceptions: [SignatureException(signature: "Local.Exact")]))
            }
            #expect(await engine.status().available)
            #expect(await engine.expectedDaemonPID() == firstPID)
            #expect(try Data(contentsOf: outside) == Data("outside data".utf8))
            await engine.stop()
        } catch { await engine.stop(); throw error }
    }
    @Test func ignoreListAloneDoesNotCountAsInstalledDefinitions() async throws {
        let fixture = try SignaturePolicyFixture(); defer { fixture.cleanup() }
        try FileManager.default.removeItem(at: fixture.definitions.appendingPathComponent("test.ndb"))
        let engine = fixture.engine()
        await #expect(throws: (any Error).self) {
            try await engine.start(settings: AVSettings(signatureExceptions: [SignatureException(signature: "Local.Exact")]))
        }
        #expect(await engine.status().available == false)
        #expect(await engine.expectedDaemonPID() == nil)
        #expect(await engine.status().detail.contains("Missing definitions"))
        await engine.stop()
    }
    @Test(.enabled(if: ProcessInfo.processInfo.environment["CLAMAV_SIGNATURE_ENGINE_DIRECTORY"] != nil))
    func nativeEngineIgnoresExactNameAndReenablesItAfterRemoval() async throws {
        let fixture = try SignaturePolicyFixture(); defer { fixture.cleanup() }
        let prefix = URL(fileURLWithPath: try #require(ProcessInfo.processInfo.environment["CLAMAV_SIGNATURE_ENGINE_DIRECTORY"]))
        let engine = ManagedEngine(configuration: .init(directory: fixture.engineDirectory,
            daemonURL: prefix.appendingPathComponent("sbin/clamd"),
            verifierURL: prefix.appendingPathComponent("bin/sigtool"), bootstrapDirectories: [], startupTimeout: 10))
        try Data("Signature.Test.Exact:0:*:53696749676e6f7265416c706861\nOther.Signature.Test.Exact:0:*:53696749676e6f726542657461\n".utf8)
            .write(to: fixture.definitions.appendingPathComponent("test.ndb"))
        let alpha = fixture.root.appendingPathComponent("alpha"), beta = fixture.root.appendingPathComponent("beta")
        try Data("SigIgnoreAlpha".utf8).write(to: alpha)
        try Data("SigIgnoreBeta".utf8).write(to: beta)
        func scan(_ file: URL) async throws -> String? {
            let identity = try #require(await engine.connectionIdentity())
            return try await ClamdClient.scan(path: file.path, socketPath: identity.socketPath,
                cancellation: CancellationHandle(), expectedPID: identity.pid).signature
        }
        do {
            try await engine.start(settings: AVSettings())
            #expect(try await scan(alpha) == "Signature.Test.Exact.UNOFFICIAL")
            try await engine.apply(settings: AVSettings(signatureExceptions: [SignatureException(signature: "Signature.Test.Exact.UNOFFICIAL")]))
            #expect(try await scan(alpha) == nil)
            #expect(try await scan(beta) == "Other.Signature.Test.Exact.UNOFFICIAL")
            try await engine.apply(settings: AVSettings(signatureExceptions: []))
            #expect(try await scan(alpha) == "Signature.Test.Exact.UNOFFICIAL")
            await engine.stop()
        } catch { await engine.stop(); throw error }
    }
}

private struct SignaturePolicyFixture {
    let root: URL
    let engineDirectory: URL
    let daemon: URL
    var definitions: URL { engineDirectory.appendingPathComponent("Definitions") }
    var ignoreFile: URL { definitions.appendingPathComponent(SignatureExceptionDatabase.filename) }
    init(rejectReload: Bool = false) throws {
        root = URL(fileURLWithPath: "/private/tmp/av-sig-" + UUID().uuidString)
        engineDirectory = root.appendingPathComponent("Engine")
        daemon = root.appendingPathComponent("fake-clamd")
        try FileManager.default.createDirectory(at: engineDirectory.appendingPathComponent("Definitions"),
            withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try Data("Base.Test:0:*:5369676e617475726546697874757265\n".utf8)
            .write(to: engineDirectory.appendingPathComponent("Definitions/test.ndb"))
        let script = """
        #!/usr/bin/python3
        import os, shlex, socket, sys
        config = next(a.split('=',1)[1] for a in sys.argv if a.startswith('--config-file='))
        values = {}
        for line in open(config):
            parts = shlex.split(line)
            if len(parts) >= 2: values[parts[0]] = parts[1]
        ignore = os.path.join(values['DatabaseDirectory'], 'mengoh-signature-exceptions.ign2')
        if \(rejectReload ? "True" : "False") and 'Reject.Test' in open(ignore).read().splitlines():
            print('test signature policy refused', flush=True)
            sys.exit(2)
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
                    part = c.recv(1)
                    if not part: break
                    command += part
                if command == b'zVERSION\\x00': c.sendall(b'ClamAV 1.6.0/12345/test\\x00')
            except BrokenPipeError: pass
            finally: c.close()
        """
        try Data(script.utf8).write(to: daemon)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: daemon.path)
    }
    func engine() -> ManagedEngine {
        ManagedEngine(configuration: .init(directory: engineDirectory, daemonURL: daemon,
            bootstrapDirectories: [], startupTimeout: 3))
    }
    func cleanup() { try? FileManager.default.removeItem(at: root) }
}
