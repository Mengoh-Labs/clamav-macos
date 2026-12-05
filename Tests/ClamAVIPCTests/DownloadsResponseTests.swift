import ClamAVCore
import Foundation
import Testing
@testable import ClamAVIPC

@Test func downloadsMonitoringBaselinesAndWaitsForStableRegularFiles() async throws {
    let fm = FileManager.default
    let dir = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
    try fm.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: dir) }
    let monitor = DownloadsResponseMonitor(directory: dir)
    let existing = dir.appendingPathComponent("existing")
    try Data("baseline".utf8).write(to: existing)
    #expect(try await monitor.poll().isEmpty)
    #expect(try await monitor.poll().isEmpty)
    let nested = dir.appendingPathComponent("folder")
    try fm.createDirectory(at: nested, withIntermediateDirectories: false)
    try Data().write(to: nested.appendingPathComponent("ignored"))
    try fm.createSymbolicLink(at: dir.appendingPathComponent("link"), withDestinationURL: existing)
    let added = dir.appendingPathComponent("new")
    try Data("first".utf8).write(to: added)
    #expect(try await monitor.poll().isEmpty)
    try Data("still writing".utf8).write(to: added)
    #expect(try await monitor.poll().isEmpty)
    let actual = try await monitor.poll()
    #expect(actual == [added.path])
}

@Test func downloadsMonitorQuarantinesOnlyNewFixtureAfterEnable() async throws {
    let fm = FileManager.default
    let root = URL(fileURLWithPath: "/private/tmp").appendingPathComponent(UUID().uuidString)
    try fm.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: root) }
    let dir = root.appendingPathComponent("Downloads")
    try fm.createDirectory(at: dir, withIntermediateDirectories: false)
    let scanner = root.appendingPathComponent("scanner")
    try Data("#!/bin/sh\nfor path do :; done\nprintf '%s: Eicar-Signature FOUND\\n' \"$path\"\nexit 1\n".utf8).write(to: scanner)
    try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: scanner.path)
    let service = AntivirusService(stateDirectory: root.appendingPathComponent("state"), scannerURL: scanner)
    var settings = AVSettings()
    settings.watchDownloads = true
    try await service.saveSettings(settings)
    let existing = dir.appendingPathComponent("baseline.txt")
    try Data("fixture".utf8).write(to: existing)
    let monitor = DownloadsResponseMonitor(directory: dir)
    let task = Task { await monitor.run(service: service) { try await service.respond(path: $0, trigger: .realTime) } }
    defer { task.cancel() }
    for _ in 0..<100 {
        if await monitor.status.hasPrefix("Watching") { break }
        try await Task.sleep(for: .milliseconds(30))
    }
    let file = dir.appendingPathComponent("new.txt")
    try Data("fixture".utf8).write(to: file)
    try fm.setAttributes([.groupOwnerAccountID: getgid()], ofItemAtPath: file.path)
    for _ in 0..<150 {
        if !fm.fileExists(atPath: file.path) { break }
        try await Task.sleep(for: .milliseconds(100))
    }
    task.cancel()
    await task.value
    let snap = await service.snapshot()
    #expect(snap.scans.first?.trigger == .realTime)
    #expect(snap.scans.first?.responseOutcome == "quarantined")
    #expect(snap.quarantine.first?.originalPath == file.path)
    #expect(fm.fileExists(atPath: existing.path))
}
