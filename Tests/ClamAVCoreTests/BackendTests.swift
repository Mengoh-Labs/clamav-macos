import Foundation
import Testing
@testable import ClamAVCore

@Test func parsesExactPathWithColonAndNewline() {
    let path = "/tmp/odd: name\nsecond"
    let found = ClamOutputParser.findings(output: "\(path): Eicar-Signature FOUND\n\(path): Eicar-Signature FOUND\n", path: path)
    #expect(found.count == 1)
    #expect(found.first?.path == path)
    #expect(found.first?.kind == .testSignature)
    #expect(ClamOutputParser.findings(output: "/tmp/other: Win.Trojan FOUND\n", path: path).isEmpty)
}

@Test func exclusionsRespectFileAndDirectoryBoundaries() {
    let directory = PathExclusion(path: "/Users/me/cache", isDirectory: true)
    #expect(PathPolicy.isExcluded("/Users/me/cache/a", exclusions: [directory]))
    #expect(PathPolicy.isExcluded("/Users/me/cache", exclusions: [directory]))
    #expect(!PathPolicy.isExcluded("/Users/me/cache-other/a", exclusions: [directory]))
    let file = PathExclusion(path: "/tmp/one", isDirectory: false)
    #expect(PathPolicy.isExcluded("/tmp/one", exclusions: [file]))
    #expect(!PathPolicy.isExcluded("/tmp/one/two", exclusions: [file]))
}

private struct Fixture {
    let root: URL
    let scanner: URL
    var state: URL { root.appendingPathComponent("state") }
    init() throws {
        root = URL(fileURLWithPath: "/private" + FileManager.default.temporaryDirectory.path).appendingPathComponent("clamav-backend-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        scanner = root.appendingPathComponent("scanner")
        let script = """
        #!/usr/bin/python3
        import os, sys, time
        path = sys.argv[-1]
        if 'slow' in os.path.basename(path):
            with open(path + '.pid', 'w') as file: file.write(str(os.getpid()))
            print(path + ': waiting', flush=True)
            time.sleep(30)
        if 'limited' in os.path.basename(path):
            print(path + ': Heuristics.Limits.Exceeded.MaxFileSize FOUND')
            sys.exit(1)
        if 'mixedlimits' in os.path.basename(path):
            print(path + ': Eicar-Signature FOUND')
            print(path + ': Heuristics.Limits.Exceeded.MaxScanSize FOUND')
            sys.exit(1)
        if 'partial' in os.path.basename(path):
            print(path + ': Eicar-Signature FOUND')
            print(path + ': Broken archive ERROR')
            sys.exit(2)
        if 'error' in os.path.basename(path):
            print(path + ': Access denied ERROR')
            sys.exit(2)
        if 'infected' in os.path.basename(path):
            print(path + ': Eicar-Signature FOUND')
            print(path + ': Eicar-Signature FOUND')
            sys.exit(1)
        print(path + ': OK')
        """
        try Data(script.utf8).write(to: scanner)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: scanner.path)
    }
    func service() -> AntivirusService { AntivirusService(stateDirectory: state, scannerURL: scanner, updaterURL: scanner) }
    func file(_ name: String, data: String = "fixture") throws -> URL {
        let file = root.appendingPathComponent(name)
        try Data(data.utf8).write(to: file)
        return file
    }
    func cleanup() { try? FileManager.default.removeItem(at: root) }
}

@Test func scanKeepsFindingsAndErrorsAndDeduplicatesPaths() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let infected = try fixture.file("infected: strange\nname"), error = try fixture.file("error")
    let service = fixture.service()
    let result = try await service.scan(paths: [error.path, infected.path, infected.path], kind: .custom)
    #expect(result.state == .failed)
    #expect(result.scannedFiles == 1)
    #expect(result.findings.count == 1)
    #expect(result.findings.first?.path == infected.path)
    #expect(result.errors.contains { $0.contains("Access denied") })
    #expect(await service.snapshot().scans.first == result)
}

@Test func exclusionsAndSymlinksProduceHonestCoverage() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let excluded = fixture.root.appendingPathComponent("cache")
    try FileManager.default.createDirectory(at: excluded, withIntermediateDirectories: false)
    try Data("fixture".utf8).write(to: excluded.appendingPathComponent("infected"))
    let sibling = try fixture.file("cache-other")
    let link = fixture.root.appendingPathComponent("link")
    try FileManager.default.createSymbolicLink(at: link, withDestinationURL: sibling)
    let service = fixture.service()
    try await service.saveSettings(AVSettings(exclusions: [PathExclusion(path: excluded.path, isDirectory: true)]))
    let result = try await service.scan(paths: [excluded.path, sibling.path, link.path], kind: .custom)
    #expect(result.scannedFiles == 1)
    #expect(result.findings.isEmpty)
    #expect(result.state == .completed)
    #expect(result.skippedEntries == 2)
    #expect(result.errors.isEmpty)
}

@Test func quarantineAndRestorePreserveBytesAndPermissions() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let file = try fixture.file("infected", data: "original bytes")
    try FileManager.default.setAttributes([.posixPermissions: 0o640], ofItemAtPath: file.path)
    let service = fixture.service()
    let result = try await service.scan(paths: [file.path], kind: .custom)
    let finding = try #require(result.findings.first)
    let item = try await service.quarantine(finding)
    #expect(!FileManager.default.fileExists(atPath: file.path))
    let stored = fixture.state.appendingPathComponent("Quarantine/\(item.id.uuidString).quarantine")
    #expect(try Data(contentsOf: stored) == Data("original bytes".utf8))
    let attrs = try FileManager.default.attributesOfItem(atPath: stored.path)
    #expect((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)
    try await service.restore(item)
    #expect(try Data(contentsOf: file) == Data("original bytes".utf8))
    #expect((try FileManager.default.attributesOfItem(atPath: file.path)[.posixPermissions] as? NSNumber)?.intValue == 0o640)
    #expect(await service.snapshot().quarantine.isEmpty)
}

@Test func restoreRefusesCollisionAndTampering() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let file = try fixture.file("infected")
    let service = fixture.service()
    let result = try await service.scan(paths: [file.path], kind: .custom)
    let item = try await service.quarantine(#require(result.findings.first))
    try Data("replacement".utf8).write(to: file)
    await #expect(throws: (any Error).self) { try await service.restore(item) }
    #expect(try Data(contentsOf: file) == Data("replacement".utf8))
    try FileManager.default.removeItem(at: file)
    let stored = fixture.state.appendingPathComponent("Quarantine/\(item.id.uuidString).quarantine")
    try Data("tampered".utf8).write(to: stored)
    await #expect(throws: (any Error).self) { try await service.restore(item) }
    await #expect(throws: (any Error).self) { try await service.deleteQuarantine(item) }
    #expect(!FileManager.default.fileExists(atPath: file.path))
    #expect(await service.snapshot().quarantine.count == 1)
}

@Test func quarantineRejectsChangedFileAndForgedFinding() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let file = try fixture.file("infected")
    let service = fixture.service()
    await #expect(throws: (any Error).self) {
        try await service.quarantine(ScanFinding(path: file.path, signature: "invented", kind: .malware))
    }
    let result = try await service.scan(paths: [file.path], kind: .custom)
    let finding = try #require(result.findings.first)
    try Data("changed since scan".utf8).write(to: file)
    await #expect(throws: (any Error).self) { try await service.quarantine(finding) }
    #expect(try Data(contentsOf: file) == Data("changed since scan".utf8))
}

@Test func quarantineRefusesSourceAndVaultSymlinks() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let file = try fixture.file("infected"), target = try fixture.file("innocent")
    let service = fixture.service()
    let result = try await service.scan(paths: [file.path], kind: .custom)
    let finding = try #require(result.findings.first)
    try FileManager.default.removeItem(at: file)
    try FileManager.default.createSymbolicLink(at: file, withDestinationURL: target)
    await #expect(throws: (any Error).self) { try await service.quarantine(finding) }
    let vault = fixture.state.appendingPathComponent("Quarantine")
    try FileManager.default.removeItem(at: vault)
    try FileManager.default.createSymbolicLink(at: vault, withDestinationURL: fixture.root)
    await #expect(throws: (any Error).self) { try await service.quarantine(finding) }
    #expect(try Data(contentsOf: target) == Data("fixture".utf8))
}

@Test func cancelTerminatesScannerAndRecordsPartialRun() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let file = try fixture.file("slow")
    let service = fixture.service()
    let task = Task { try await service.scan(paths: [file.path], kind: .custom) }
    let marker = URL(fileURLWithPath: file.path + ".pid")
    for _ in 0..<200 {
        if FileManager.default.fileExists(atPath: marker.path) { break }
        try await Task.sleep(for: .milliseconds(20))
    }
    let pid = try #require(Int32(String(contentsOf: marker, encoding: .utf8)))
    #expect(await service.snapshot().scans.first?.state == .running)
    await service.cancelScan()
    let result = try await task.value
    #expect(result.state == .cancelled)
    #expect(result.scannedFiles == 0)
    #expect(kill(pid, 0) == -1)
}

@Test func settingsAndHistoryPersistAndSecondOwnerIsRefused() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let file = try fixture.file("clean")
    let settings = AVSettings(exclusions: [PathExclusion(path: "/tmp/excluded", isDirectory: false)], scheduleHour: 7)
    do {
        let service = fixture.service()
        try await service.saveSettings(settings)
        _ = try await service.scan(paths: [file.path], kind: .quick)
        let second = fixture.service()
        #expect(await second.snapshot().engine.available == false)
        await #expect(throws: (any Error).self) { try await second.saveSettings(AVSettings()) }
        try await service.close()
    }
    let reopened = fixture.service()
    let snapshot = await reopened.snapshot()
    #expect(snapshot.settings == settings)
    #expect(snapshot.scans.first?.state == .completed)
    #expect(snapshot.scans.first?.scannedFiles == 1)
}

@Test func definitionFailureSurfacesPermissions() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let script = "#!/usr/bin/python3\nimport sys\nprint('Permission denied: database directory is not writable')\nsys.exit(1)\n"
    try Data(script.utf8).write(to: fixture.scanner)
    let service = fixture.service()
    await #expect(throws: (any Error).self) { try await service.updateDefinitions() }
    #expect(await service.snapshot().engine.signatureStatus.contains("Permission denied"))
}

@Test func staleDaemonSocketDoesNotReportAvailable() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let bogus = try fixture.file("not-a-socket")
    let service = AntivirusService(stateDirectory: fixture.state, clamdSocketPath: bogus.path)
    #expect(await service.snapshot().engine.available == false)
}

@Test func closeReleasesOwnershipAndRejectsFurtherWrites() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let service = fixture.service()
    try await service.close()
    let next = fixture.service()
    try await next.saveSettings(AVSettings(scheduleHour: 9))
    await #expect(throws: (any Error).self) { try await service.saveSettings(AVSettings()) }
}

private struct DaemonFixture {
    let process: Process
    let socketPath: String
    init(root: URL, reply: String) async throws {
        socketPath = "/private/tmp/clamav-test-\(UUID().uuidString).sock"
        let script = root.appendingPathComponent("daemon.py")
        let body = """
        import socket, struct, sys, os
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(sys.argv[1])
        server.listen(8)
        def exact(c, n):
            data = b''
            while len(data) < n:
                piece = c.recv(n - len(data))
                if not piece: raise EOFError()
                data += piece
            return data
        while True:
            c, _ = server.accept()
            try:
                command = b''
                while not command.endswith(b'\\x00'): command += exact(c, 1)
                if command == b'zVERSION\\x00':
                    c.sendall(b'ClamAV 1.5.2/12345/test-date\\x00')
                elif command == b'zINSTREAM\\x00':
                    total = 0
                    while True:
                        length = struct.unpack('!I', exact(c, 4))[0]
                        if not length: break
                        total += len(exact(c, length))
                    with open(sys.argv[3], 'w') as file: file.write(str(total))
                    c.sendall(sys.argv[2].encode() + b'\\x00')
            except (EOFError, BrokenPipeError): pass
            finally: c.close()
        """
        try Data(body.utf8).write(to: script)
        process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = [script.path, socketPath, reply, root.appendingPathComponent("stream-count").path]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        for _ in 0..<500 {
            if FileManager.default.fileExists(atPath: socketPath) { return }
            try await Task.sleep(for: .milliseconds(20))
        }
        process.terminate(); process.waitUntilExit()
        throw AntivirusError.unavailable("Test daemon did not start")
    }
    func cleanup() {
        if process.isRunning { process.terminate(); process.waitUntilExit() }
        try? FileManager.default.removeItem(atPath: socketPath)
    }
}

@Test func daemonStreamsContentAndRetainsHostilePathClientSide() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let daemon = try await DaemonFixture(root: fixture.root, reply: "stream: Eicar-Signature FOUND")
    defer { daemon.cleanup() }
    let file = try fixture.file("odd: injected\nother: Different FOUND", data: String(repeating: "x", count: 150_000))
    let service = AntivirusService(stateDirectory: fixture.state, clamdSocketPath: daemon.socketPath)
    #expect(await service.snapshot().engine.available)
    let result = try await service.scan(paths: [file.path], kind: .custom)
    #expect(result.state == .completed)
    #expect(result.findings.count == 1)
    #expect(result.findings.first?.path == file.path)
    #expect(result.findings.first?.signature == "Eicar-Signature")
    #expect(try String(contentsOf: fixture.root.appendingPathComponent("stream-count"), encoding: .utf8) == "150000")
}

@Test func daemonErrorsAndUnsupportedPoliciesRemainIncomplete() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let daemon = try await DaemonFixture(root: fixture.root, reply: "INSTREAM size limit exceeded. ERROR")
    defer { daemon.cleanup() }
    let file = try fixture.file("clean")
    let service = AntivirusService(stateDirectory: fixture.state, clamdSocketPath: daemon.socketPath)
    try await service.saveSettings(AVSettings(detectPUA: true))
    let result = try await service.scan(paths: [file.path], kind: .custom)
    #expect(result.state == .failed)
    #expect(result.scannedFiles == 0)
    #expect(result.errors.contains { $0.contains("size limit") })
    #expect(result.errors.contains { $0.contains("not applied") })
}

@Test func corruptStateDoesNotResetSilently() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let first = fixture.service()
    try await first.saveSettings(AVSettings(scheduleHour: 8))
    try await first.close()
    try Data("invalid json".utf8).write(to: fixture.state.appendingPathComponent("state.json"))
    let next = fixture.service()
    #expect(await next.snapshot().engine.available == false)
    await #expect(throws: (any Error).self) { try await next.saveSettings(AVSettings()) }
    #expect(try String(contentsOf: fixture.state.appendingPathComponent("state.json"), encoding: .utf8) == "invalid json")
}

@Test func deleteQuarantineOnlyRemovesVerifiedVaultItem() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let file = try fixture.file("infected")
    let service = fixture.service()
    let result = try await service.scan(paths: [file.path], kind: .custom)
    let item = try await service.quarantine(#require(result.findings.first))
    var forged = item
    forged.originalPath = fixture.scanner.path
    await #expect(throws: (any Error).self) { try await service.deleteQuarantine(forged) }
    #expect(FileManager.default.fileExists(atPath: fixture.scanner.path))
    try await service.deleteQuarantine(item)
    #expect(await service.snapshot().quarantine.isEmpty)
    #expect(!FileManager.default.fileExists(atPath: fixture.state.appendingPathComponent("Quarantine/\(item.id.uuidString).quarantine").path))
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["CLAMAV_LIVE_TEST"] == "1"))
func liveDaemonCleanEicarQuarantineRestore() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let clean = try fixture.file("clean", data: "Clean control for the native antivirus backend.")
    let eicar = try fixture.file("eicar", data: "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    let service = AntivirusService(stateDirectory: fixture.state)
    let snapshot = await service.snapshot()
    #expect(snapshot.engine.available)
    let cleanResult = try await service.scan(paths: [clean.path], kind: .custom)
    #expect(cleanResult.state == .completed)
    #expect(cleanResult.scannedFiles == 1)
    #expect(cleanResult.findings.isEmpty)
    let infectedResult = try await service.scan(paths: [eicar.path], kind: .custom)
    #expect(infectedResult.state == .completed)
    #expect(infectedResult.findings.first?.kind == .testSignature)
    let item = try await service.quarantine(#require(infectedResult.findings.first))
    #expect(!FileManager.default.fileExists(atPath: eicar.path))
    try await service.restore(item)
    #expect(try Data(contentsOf: eicar).count == 68)
}

@Test func processRetainsDetectionEvenWhenCoverageFails() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let file = try fixture.file("partial")
    let result = try await fixture.service().scan(paths: [file.path], kind: .custom)
    #expect(result.state == .failed)
    #expect(result.scannedFiles == 0)
    #expect(result.findings.first?.signature == "Eicar-Signature")
    #expect(result.errors.contains { $0.contains("Broken archive") })
}

@Test func historyIsBoundedAndMissingFilesAreRecorded() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let file = try fixture.file("clean")
    let service = fixture.service()
    try await service.saveSettings(AVSettings(exclusions: [PathExclusion(path: file.path, isDirectory: false)]))
    for _ in 0..<105 { _ = try await service.scan(paths: [file.path], kind: .custom) }
    #expect(await service.snapshot().scans.count == 100)
    let result = try await service.scan(paths: [fixture.root.appendingPathComponent("missing").path], kind: .custom)
    #expect(result.state == .failed)
    #expect(result.scannedFiles == 0)
    #expect(!result.errors.isEmpty)
}

private func putXattr(_ name: String, value: Data, file: URL) throws {
    let status = value.withUnsafeBytes { setxattr(file.path, name, $0.baseAddress, $0.count, 0, 0) }
    guard status == 0 else { throw AntivirusError.unsafePath("Cannot set fixture xattr: \(String(cString: strerror(errno)))") }
}
private func getXattr(_ name: String, file: URL) throws -> Data {
    let size = getxattr(file.path, name, nil, 0, 0, 0)
    guard size >= 0 else { throw AntivirusError.unsafePath("Missing fixture xattr") }
    var value = Data(count: size)
    let count = value.withUnsafeMutableBytes { getxattr(file.path, name, $0.baseAddress, $0.count, 0, 0) }
    guard count == size else { throw AntivirusError.unsafePath("Cannot read fixture xattr") }
    return value
}
private func aclText(file: URL) throws -> String {
    guard let acl = acl_get_file(file.path, ACL_TYPE_EXTENDED) ?? (errno == ENOENT ? acl_init(0) : nil) else { throw AntivirusError.unsafePath("Cannot read fixture ACL") }
    defer { acl_free(UnsafeMutableRawPointer(acl)) }
    var size = 0
    guard let text = acl_to_text(acl, &size) else { throw AntivirusError.unsafePath("Cannot convert fixture ACL") }
    defer { acl_free(text) }
    return String(cString: text)
}

@Test func quarantineRestoresExtendedAttributesResourceForkAndACL() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let file = try fixture.file("infected", data: "data fork")
    let custom = Data([0, 1, 2, 0xff]), quarantineAttribute = Data("0081;00000000;ClamAVMacTest;".utf8)
    let resourceFork = Data("resource fork fixture".utf8)
    try putXattr("com.mengoh.test", value: custom, file: file)
    try putXattr("com.apple.quarantine", value: quarantineAttribute, file: file)
    try putXattr("com.apple.ResourceFork", value: resourceFork, file: file)
    // POSIX ACL text accepts a stable well-known group UUID and a harmless read grant.
    let acl = try #require(acl_from_text("!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:allow:read\n"))
    defer { acl_free(UnsafeMutableRawPointer(acl)) }
    #expect(acl_set_file(file.path, ACL_TYPE_EXTENDED, acl) == 0)
    let beforeACL = try aclText(file: file)
    let before = try FileManager.default.attributesOfItem(atPath: file.path)
    let service = fixture.service()
    let result = try await service.scan(paths: [file.path], kind: .custom)
    let item = try await service.quarantine(#require(result.findings.first))
    let stored = fixture.state.appendingPathComponent("Quarantine/\(item.id.uuidString).quarantine")
    #expect(getxattr(stored.path, "com.apple.ResourceFork", nil, 0, 0, 0) == -1)
    #expect(try aclText(file: stored) == "!#acl 1\n")
    try await service.restore(item)
    #expect(try getXattr("com.mengoh.test", file: file) == custom)
    #expect(try getXattr("com.apple.quarantine", file: file) == quarantineAttribute)
    #expect(try getXattr("com.apple.ResourceFork", file: file) == resourceFork)
    #expect(try aclText(file: file) == beforeACL)
    let after = try FileManager.default.attributesOfItem(atPath: file.path)
    #expect(before[.ownerAccountID] as? NSNumber == after[.ownerAccountID] as? NSNumber)
    #expect(before[.groupOwnerAccountID] as? NSNumber == after[.groupOwnerAccountID] as? NSNumber)
}

@Test func oversizedMetadataKeepsOriginalUntouched() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let file = try fixture.file("infected")
    let oversized = Data(repeating: 1, count: 4 * 1024 * 1024 + 1)
    try putXattr("com.apple.ResourceFork", value: oversized, file: file)
    let service = fixture.service()
    let result = try await service.scan(paths: [file.path], kind: .custom)
    await #expect(throws: (any Error).self) { try await service.quarantine(#require(result.findings.first)) }
    #expect(try Data(contentsOf: file) == Data("fixture".utf8))
    #expect(try getXattr("com.apple.ResourceFork", file: file) == oversized)
    #expect(await service.snapshot().quarantine.isEmpty)
}

@Test func invalidScanPathsAreRejectedBeforeHistoryChanges() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let service = fixture.service()
    for paths in [[], [""], ["relative/file"], ["/tmp/bad\0name"]] {
        await #expect(throws: (any Error).self) { try await service.scan(paths: paths, kind: .custom) }
    }
    #expect(await service.snapshot().scans.isEmpty)
    #expect(!FileManager.default.fileExists(atPath: fixture.state.appendingPathComponent("state.json").path))
}

@Test func settingsWriteDuringScanRetainsActiveQuarantineEvidence() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let infected = try fixture.file("infected"), slow = try fixture.file("slow")
    let service = fixture.service()
    let task = Task { try await service.scan(paths: [slow.path, infected.path], kind: .custom) }
    for _ in 0..<200 {
        if FileManager.default.fileExists(atPath: slow.path + ".pid") { break }
        try await Task.sleep(for: .milliseconds(20))
    }
    #expect(await service.snapshot().scans.first?.findings.count == 1)
    try await service.saveSettings(AVSettings(scheduleHour: 6))
    await service.cancelScan()
    let result = try await task.value
    let item = try await service.quarantine(#require(result.findings.first))
    #expect(!FileManager.default.fileExists(atPath: infected.path))
    #expect(await service.snapshot().quarantine.first == item)
}

@Test func stateProtectionUsesFilesystemIdentityAndExcludedRootsAreIncomplete() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let service = fixture.service()
    try await service.saveSettings(AVSettings())
    let alias = fixture.state.path.uppercased()
    if FileManager.default.fileExists(atPath: alias) {
        #expect(try PathPolicy.isWithinProtectedState(alias, directory: fixture.state.path))
        #expect(try PathPolicy.isWithinProtectedState(alias + "/STATE.JSON", directory: fixture.state.path))
        let record = try await service.scan(paths: [alias], kind: .custom)
        #expect(record.scannedFiles == 0)
        #expect(record.state == .failed)
        #expect(record.errors.contains { $0.contains("protected") })
    }
    let file = try fixture.file("clean")
    try await service.saveSettings(AVSettings(exclusions: [PathExclusion(path: file.path, isDirectory: false)]))
    let result = try await service.scan(paths: [file.path], kind: .custom)
    #expect(result.state == .failed)
    #expect(result.scannedFiles == 0)
    #expect(result.errors.contains { $0.contains("excluded") })
}

@Test func outputAndExecutionLimitsAreFailuresRatherThanUserCancellation() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let script = "#!/usr/bin/python3\nimport sys\nsys.stdout.write('X' * (3 * 1024 * 1024))\nsys.stdout.flush()\n"
    try Data(script.utf8).write(to: fixture.scanner)
    let file = try fixture.file("flood")
    let service = fixture.service()
    let result = try await service.scan(paths: [file.path], kind: .custom)
    #expect(result.state == .failed)
    #expect(result.errors.contains { $0.contains("2 MiB") })
    #expect(result.scannedFiles == 0)
    let slowScript = "#!/usr/bin/python3\nimport time\ntime.sleep(30)\n"
    try Data(slowScript.utf8).write(to: fixture.scanner)
    let handle = CancellationHandle()
    let timedOut = try await ScannerProcess.run(executable: fixture.scanner, arguments: [], cancellation: handle, timeout: 0.1)
    #expect(timedOut.resourceFailure?.contains("execution limit") == true)
    #expect(!handle.isCancelled)
}

@Test func errorCapReportsRemainingCoverageAndShutdownTerminatesWork() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let paths = (0..<505).map { fixture.root.appendingPathComponent("missing-\($0)").path }
    let service = fixture.service()
    let result = try await service.scan(paths: paths, kind: .custom)
    #expect(result.state == .failed)
    #expect(result.errors.count <= 501)
    #expect(result.errors.contains { $0.contains("500-error") })
    let slow = try fixture.file("slow")
    let task = Task { try await service.scan(paths: [slow.path], kind: .custom) }
    for _ in 0..<200 {
        if FileManager.default.fileExists(atPath: slow.path + ".pid") { break }
        try await Task.sleep(for: .milliseconds(20))
    }
    let pid = try #require(Int32(String(contentsOfFile: slow.path + ".pid", encoding: .utf8)))
    await service.shutdown()
    _ = try? await task.value
    #expect(kill(pid, 0) == -1)
    #expect(await service.snapshot().engine.available == false)
    await #expect(throws: (any Error).self) { try await service.saveSettings(AVSettings()) }
}

@Test func activeScanRejectsDetectionPolicyButAllowsClientSettings() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let file = try fixture.file("slow")
    let service = fixture.service()
    let task = Task { try await service.scan(paths: [file.path], kind: .custom) }
    for _ in 0..<200 {
        if FileManager.default.fileExists(atPath: file.path + ".pid") { break }
        try await Task.sleep(for: .milliseconds(20))
    }
    #expect(await service.snapshot().scans.first?.state == .running)
    for changed in [AVSettings(detectPUA: true), AVSettings(alertEncryptedArchives: true), AVSettings(alertBrokenExecutables: true)] {
        await #expect(throws: (any Error).self) { try await service.saveSettings(changed) }
    }
    let clientSettings = AVSettings(exclusions: [PathExclusion(path: "/private/tmp/ignored", isDirectory: false)], scheduleEnabled: true, scheduleHour: 9)
    try await service.saveSettings(clientSettings)
    #expect(await service.snapshot().settings == clientSettings)
    await service.cancelScan()
    #expect(try await task.value.state == .cancelled)
}

@Test func fullScanDeviceBoundaryDoesNotBlockExplicitMountedRoots() {
    #expect(PathPolicy.shouldSkipMountedFilesystem(kind: .full, rootDevice: 1, candidateDevice: 2))
    #expect(!PathPolicy.shouldSkipMountedFilesystem(kind: .full, rootDevice: 2, candidateDevice: 2))
    #expect(!PathPolicy.shouldSkipMountedFilesystem(kind: .custom, rootDevice: 1, candidateDevice: 2))
    var local = stat(), mounted = stat()
    #expect(lstat("/private/tmp", &local) == 0)
    #expect(lstat("/dev", &mounted) == 0)
    if local.st_dev != mounted.st_dev {
        #expect(PathPolicy.shouldSkipMountedFilesystem(kind: .full, rootDevice: local.st_dev, candidateDevice: mounted.st_dev))
        #expect(!PathPolicy.shouldSkipMountedFilesystem(kind: .full, rootDevice: mounted.st_dev, candidateDevice: mounted.st_dev))
    }
}

@Test func rootFullScanAllowsKnownDataVolumeButSkipsRawDuplicateAndOtherMounts() throws {
    let topology = PathPolicy.rootFullScanTopology(kind: .full, roots: ["/"])
    var root = stat(), data = stat(), publicUsers = stat(), rawUsers = stat(), external = stat()
    #expect(lstat("/", &root) == 0)
    #expect(lstat("/System/Volumes/Data", &data) == 0)
    #expect(lstat("/Users", &publicUsers) == 0)
    #expect(lstat("/System/Volumes/Data/Users", &rawUsers) == 0)
    #expect(topology.dataDevice == data.st_dev)
    #expect(topology.rawDataRoot == PathPolicy.Identity(data))
    #expect(PathPolicy.Identity(publicUsers) == PathPolicy.Identity(rawUsers))
    #expect(!PathPolicy.shouldSkipMountedFilesystem(kind: .full, rootDevice: root.st_dev, candidateDevice: publicUsers.st_dev, systemDataDevice: topology.dataDevice))
    // Separate-volume APFS layouts are covered even on hosts exposing one volume-group device.
    #expect(!PathPolicy.shouldSkipMountedFilesystem(kind: .full, rootDevice: 1, candidateDevice: 2, systemDataDevice: 2))
    #expect(PathPolicy.shouldSkipMountedFilesystem(kind: .full, rootDevice: 1, candidateDevice: 3, systemDataDevice: 2))
    if lstat("/Volumes/NAS", &external) == 0, external.st_dev != root.st_dev, external.st_dev != data.st_dev {
        #expect(PathPolicy.shouldSkipMountedFilesystem(kind: .full, rootDevice: root.st_dev, candidateDevice: external.st_dev, systemDataDevice: topology.dataDevice))
    }
    #expect(PathPolicy.rootFullScanTopology(kind: .custom, roots: ["/System/Volumes/Data"]).rawDataRoot == nil)
    #expect(PathPolicy.rootFullScanTopology(kind: .full, roots: ["/Users"]).dataDevice == nil)
}

@Test func symlinksAndSpecialFilesAreCountedWithoutStoppingEligibleScan() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let selected = fixture.root.appendingPathComponent("selected")
    try FileManager.default.createDirectory(at: selected, withIntermediateDirectories: false)
    let target = try fixture.file("target")
    _ = try fixture.file("selected/clean")
    for index in 0..<550 {
        try FileManager.default.createSymbolicLink(at: selected.appendingPathComponent("link-\(index)"), withDestinationURL: target)
    }
    #expect(mkfifo(selected.appendingPathComponent("fifo").path, 0o600) == 0)
    let record = try await fixture.service().scan(paths: [selected.path], kind: .custom)
    #expect(record.state == .completed)
    #expect(record.scannedFiles == 1)
    #expect(record.skippedEntries == 551)
    #expect(record.errors.isEmpty)
    #expect(record.findings.isEmpty)
}

@Test func engineLimitSignaturesProduceCoverageErrorsOnly() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let service = fixture.service()
    let limited = try fixture.file("limited"), mixed = try fixture.file("mixedlimits")
    let first = try await service.scan(paths: [limited.path], kind: .custom)
    #expect(first.state == .failed)
    #expect(first.scannedFiles == 0)
    #expect(first.findings.isEmpty)
    #expect(first.errors.contains { $0.contains("Heuristics.Limits.Exceeded.MaxFileSize") })
    let second = try await service.scan(paths: [mixed.path], kind: .custom)
    #expect(second.state == .failed)
    #expect(second.scannedFiles == 0)
    #expect(second.findings.map(\.signature) == ["Eicar-Signature"])
    let daemon = try await DaemonFixture(root: fixture.root, reply: "stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND")
    defer { daemon.cleanup() }
    try await service.close()
    let streamService = AntivirusService(stateDirectory: fixture.state, clamdSocketPath: daemon.socketPath)
    let streamed = try await streamService.scan(paths: [limited.path], kind: .custom)
    #expect(streamed.findings.isEmpty)
    #expect(streamed.state == .failed)
    #expect(streamed.errors.contains { $0.contains("engine limits") })
}

@Test func oldLimitPseudoDetectionsMigrateToCoverageHistory() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let initial = fixture.service()
    try await initial.saveSettings(AVSettings())
    try await initial.close()
    let file = fixture.state.appendingPathComponent("state.json")
    var saved = try #require(JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
    let old = ScanRecord(kind: .quick, paths: ["/fixture"], state: .completed, finishedAt: Date(), scannedFiles: 1,
        findings: [ScanFinding(path: "/fixture/large.dmg", signature: "Heuristics.Limits.Exceeded.MaxFileSize", kind: .heuristic)])
    saved["scans"] = try JSONSerialization.jsonObject(with: JSONEncoder().encode([old]))
    try JSONSerialization.data(withJSONObject: saved).write(to: file)
    let recovered = await fixture.service().snapshot()
    #expect(recovered.scans.first?.findings.isEmpty == true)
    #expect(recovered.scans.first?.state == .failed)
    #expect(recovered.scans.first?.errors.contains { $0.contains("historical engine limit") } == true)
    #expect(recovered.scans.first?.skippedEntries == nil)
}

@Test func managedDaemonPIDIsCheckedForVersionAndScan() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let daemon = try await DaemonFixture(root: fixture.root, reply: "stream: OK")
    defer { daemon.cleanup() }
    let file = try fixture.file("clean")
    let wrongPID = getpid(), expectedPID = daemon.process.processIdentifier
    await #expect(throws: (any Error).self) { try await ClamdClient.version(socketPath: daemon.socketPath, expectedPID: wrongPID) }
    await #expect(throws: (any Error).self) {
        try await ClamdClient.scan(path: file.path, socketPath: daemon.socketPath, cancellation: CancellationHandle(), expectedPID: wrongPID)
    }
    #expect(!FileManager.default.fileExists(atPath: fixture.root.appendingPathComponent("stream-count").path))
    #expect(try await ClamdClient.version(socketPath: daemon.socketPath, expectedPID: expectedPID).hasPrefix("ClamAV "))
    #expect(try await ClamdClient.scan(path: file.path, socketPath: daemon.socketPath, cancellation: CancellationHandle(), expectedPID: expectedPID).signature == nil)
    // Explicit external development mode retains its UID-only compatibility contract.
    #expect(try await ClamdClient.version(socketPath: daemon.socketPath).hasPrefix("ClamAV "))
}

@Test func knownOSMountsAreNarrowCountedSkipCandidates() {
    #expect(PathPolicy.isKnownSystemMount("/dev"))
    for path in ["/dev/null", "/System/Volumes/Data", "/System/Volumes/Data/Users", "/System/Volumes/UserDisk", "/Volumes/NAS"] {
        #expect(!PathPolicy.isKnownSystemMount(path))
    }
    var root = stat()
    #expect(lstat("/", &root) == 0)
    for path in ["/System/Volumes/Preboot", "/System/Volumes/VM", "/System/Volumes/Update"] {
        var mounted = stat()
        if lstat(path, &mounted) == 0, mounted.st_dev != root.st_dev {
            #expect(PathPolicy.isKnownSystemMount(path))
        }
    }
    #expect(PathPolicy.shouldSkipMountedFilesystem(kind: .full, rootDevice: 1, candidateDevice: 3, systemDataDevice: 2))
}

@Test func rootFullTraversalPrioritizesUserDataBeforeSealedTrees() {
    let home = "/Users/pilot"
    let rootVisit = Array(PathPolicy.fullScanStackOrder(parent: "/", children: ["/System", "/bin", "/private", "/Users", "/Library", "/Applications"], homeDirectory: home).reversed())
    #expect(rootVisit == ["/Users", "/Applications", "/Library", "/private", "/bin", "/System"])
    let usersVisit = Array(PathPolicy.fullScanStackOrder(parent: "/Users", children: ["/Users/Shared", "/Users/another", home], homeDirectory: home).reversed())
    #expect(usersVisit.first == home)
    let homeVisit = Array(PathPolicy.fullScanStackOrder(parent: home, children: [home + "/Library", home + "/Documents", home + "/Desktop", home + "/Downloads", home + "/Applications"], homeDirectory: home).reversed())
    #expect(homeVisit == [home + "/Downloads", home + "/Documents", home + "/Desktop", home + "/Applications", home + "/Library"])
    let usrVisit = Array(PathPolicy.fullScanStackOrder(parent: "/usr", children: ["/usr/lib", "/usr/local", "/usr/bin"], homeDirectory: home).reversed())
    #expect(usrVisit.first == "/usr/local")
}

@Test func streamFailuresAndInaccessibleFilesKeepPathContext() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let daemon = try await DaemonFixture(root: fixture.root, reply: "INSTREAM size limit exceeded. ERROR")
    defer { daemon.cleanup() }
    let file = try fixture.file("large-control")
    let streamService = AntivirusService(stateDirectory: fixture.state, clamdSocketPath: daemon.socketPath)
    let streamed = try await streamService.scan(paths: [file.path], kind: .custom)
    #expect(streamed.state == .failed)
    #expect(streamed.findings.isEmpty)
    #expect(streamed.errors.contains { $0.hasPrefix(file.path + ":") && $0.contains("INSTREAM size limit") })
    try await streamService.close()
    let unreadable = try fixture.file("unreadable")
    try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: unreadable.path)
    let fileService = fixture.service()
    let denied = try await fileService.scan(paths: [unreadable.path], kind: .custom)
    #expect(denied.state == .failed)
    #expect(denied.scannedFiles == 0)
    #expect(denied.skippedEntries == 0)
    #expect(denied.errors.contains { $0.hasPrefix(unreadable.path + ":") })
}

@Test func fileResponseReceiptsMatchVerifiedVaultAndCoverage() async throws {
    let fixture = try Fixture(); defer { fixture.cleanup() }
    let service = fixture.service()
    let infected = try fixture.file("infected-response")
    let result = try await service.respond(path: infected.path, trigger: .realTime)
    #expect(result.outcome == "quarantined")
    let snapshot = await service.snapshot()
    #expect(snapshot.scans.first?.responseQuarantineID == result.quarantineID)
    #expect(snapshot.scans.first?.responseOutcome == "quarantined")
    #expect(snapshot.quarantine.first?.id == result.quarantineID)
    #expect(!FileManager.default.fileExists(atPath: infected.path))
    let clean = try fixture.file("clean")
    #expect(try await service.respond(path: clean.path, trigger: .manual).outcome == "no_detection")
    #expect(try await service.respond(path: fixture.root.path, trigger: .manual).outcome == "incomplete")
    #expect(try await service.respond(path: fixture.file("partial").path, trigger: .manual).outcome == "incomplete")
}
