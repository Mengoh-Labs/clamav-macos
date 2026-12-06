import ClamAVCore
import Darwin
import Foundation
import Testing
@testable import ClamAVIPC

private func socketPair() throws -> (Int32, Int32) {
    var descriptors: [Int32] = [-1, -1]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0 else { throw IPCError.unavailable("socketpair failed") }
    try SocketIO.configure(descriptors[0])
    try SocketIO.configure(descriptors[1])
    return (descriptors[0], descriptors[1])
}

@Test func framedJSONPreservesNewlinesAndUnicode() throws {
    let (sender, receiver) = try socketPair()
    defer { Darwin.close(sender); Darwin.close(receiver) }
    let request = Request(operation: .scan, paths: ["/tmp/a\nb", "/tmp/日本語"], kind: .custom)
    try SocketIO.writeFrame(JSONEncoder().encode(request), fd: sender, limit: SocketIO.requestLimit)
    let decoded = try JSONDecoder().decode(Request.self, from: SocketIO.readFrame(fd: receiver, limit: SocketIO.requestLimit, timeout: 1))
    #expect(decoded.id == request.id)
    #expect(decoded.paths == request.paths)
}

@Test func readsBufferedFrameAfterPeerCloses() throws {
    let (sender, receiver) = try socketPair()
    defer { Darwin.close(receiver) }
    let payload = Data("complete buffered response".utf8)
    try SocketIO.writeFrame(payload, fd: sender, limit: 100)
    Darwin.close(sender)
    #expect(try SocketIO.readFrame(fd: receiver, limit: 100, timeout: 1) == payload)
}

@Test func rejectsOversizedAndTruncatedFrames() throws {
    let (sender, receiver) = try socketPair()
    defer { Darwin.close(sender); Darwin.close(receiver) }
    var length = UInt32(SocketIO.requestLimit + 1).bigEndian
    _ = withUnsafeBytes(of: &length) { Darwin.write(sender, $0.baseAddress, $0.count) }
    #expect(throws: IPCError.self) { try SocketIO.readFrame(fd: receiver, limit: SocketIO.requestLimit, timeout: 1) }
    var short = UInt32(5).bigEndian
    _ = withUnsafeBytes(of: &short) { Darwin.write(sender, $0.baseAddress, $0.count) }
    shutdown(sender, SHUT_WR)
    #expect(throws: IPCError.self) { try SocketIO.readFrame(fd: receiver, limit: SocketIO.requestLimit, timeout: 1) }
}

@Test func rejectsMalformedAndUnknownOperations() throws {
    #expect(throws: DecodingError.self) { try JSONDecoder().decode(Request.self, from: Data("{garbage}".utf8)) }
    #expect(throws: DecodingError.self) { try JSONDecoder().decode(Request.self, from: Data("{\"version\":1,\"id\":\"\(UUID())\",\"operation\":\"execute-shell\"}".utf8)) }
    #expect(SocketIO.authorized(peerUID: 501, expectedUID: 501))
    #expect(!SocketIO.authorized(peerUID: 0, expectedUID: 501))
    #expect(!SocketIO.authorized(peerUID: 502, expectedUID: 501))
}

@Test func incompleteFrameHasAnAbsoluteDeadline() throws {
    let (sender, receiver) = try socketPair()
    defer { Darwin.close(sender); Darwin.close(receiver) }
    let started = ProcessInfo.processInfo.systemUptime
    #expect(throws: IPCError.self) { try SocketIO.readFrame(fd: receiver, limit: SocketIO.requestLimit, timeout: 0.05) }
    #expect(ProcessInfo.processInfo.systemUptime - started < 1)
}

@Test func realClientServerSettingsScanAndPermissions() async throws {
    let directory = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("av-ipc-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let scanner = directory.appendingPathComponent("scanner")
    try Data("#!/bin/sh\n/bin/sleep 0.1\nexit 0\n".utf8).write(to: scanner)
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: scanner.path)
    let input = directory.appendingPathComponent("file\nwith-newline")
    try Data("clean fixture".utf8).write(to: input)
    let configuration = ServiceConfiguration(stateDirectory: directory.appendingPathComponent("State"), socketURL: directory.appendingPathComponent("IPC/s"), scannerURL: scanner, allowUnsignedDevelopmentClients: true)
    let host = try ServiceHost(configuration: configuration)
    host.start()
    defer { host.stop() }
    let first = AntivirusConnection(configuration: configuration)
    let second = AntivirusConnection(configuration: configuration)
    var settings = AVSettings()
    settings.detectPUA = true
    try await first.saveSettings(settings)
    #expect(await second.snapshot().settings.detectPUA)
    let scan = try await first.scan(paths: [input.path], kind: .custom)
    #expect(scan.scannedFiles == 1)
    #expect(scan.state == .completed)
    #expect(await second.snapshot().scans.contains { $0.id == scan.id })
    // A discarded client socket does not own the scan lifetime.
    let detachedID = UUID()
    let detached = try SocketIO.connect(path: configuration.socketURL.path, uid: geteuid(), timeout: 1)
    try SocketIO.writeFrame(JSONEncoder().encode(Request(id: detachedID, operation: .scan, paths: [input.path], kind: .custom)), fd: detached, limit: SocketIO.requestLimit)
    Darwin.close(detached)
    var completedAfterDisconnect = false
    for _ in 0..<30 {
        let snapshot = await second.snapshot()
        if snapshot.scans.contains(where: { $0.id != scan.id && $0.state == .completed }) {
            completedAfterDisconnect = true
            break
        }
        try await Task.sleep(for: .milliseconds(50))
    }
    #expect(completedAfterDisconnect)
    var info = stat()
    #expect(lstat(configuration.socketURL.path, &info) == 0)
    #expect(info.st_mode & 0o777 == 0o600)
    #expect(throws: IPCError.self) { _ = try ServiceHost(configuration: configuration) }
    let fd = try SocketIO.connect(path: configuration.socketURL.path, uid: geteuid(), timeout: 1)
    defer { Darwin.close(fd) }
    var request = Request(operation: .snapshot)
    request.version = 999
    try SocketIO.writeFrame(JSONEncoder().encode(request), fd: fd, limit: SocketIO.requestLimit)
    let response = try JSONDecoder().decode(Response.self, from: SocketIO.readFrame(fd: fd, limit: SocketIO.responseLimit, timeout: 1))
    #expect(response.error?.contains("version") == true)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["CLAMAV_SLOW_IPC_TEST"] == "1"))
func definitionUpdateCanOutliveOneMinuteWithoutClientTimeout() async throws {
    let directory = URL(fileURLWithPath: "/private/tmp/av-slow-update-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let updater = directory.appendingPathComponent("updater")
    try Data("#!/bin/sh\n/bin/sleep 61\nprintf 'Slow update completed\\n'\n".utf8).write(to: updater)
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: updater.path)
    let configuration = ServiceConfiguration(stateDirectory: directory.appendingPathComponent("State"), socketURL: directory.appendingPathComponent("IPC/s"), scannerURL: URL(fileURLWithPath: "/usr/bin/true"), updaterURL: updater, allowUnsignedDevelopmentClients: true)
    let host = try ServiceHost(configuration: configuration)
    host.start()
    defer { host.stop() }
    let client = AntivirusConnection(configuration: configuration)
    let started = ProcessInfo.processInfo.systemUptime
    let result = try await client.updateDefinitions()
    #expect(result.contains("Slow update completed"))
    #expect(ProcessInfo.processInfo.systemUptime - started >= 60)
    #expect(await client.snapshot().engine.signatureStatus.contains("freshclam completed"))
}
