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
