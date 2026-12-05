import Darwin
import Foundation
import Testing
import zlib
@testable import ClamAVMac

private struct HistoryFixture {
    let root: URL
    let logs: URL
    var current: URL { logs.appendingPathComponent("scheduled-scan.log") }
    var cache: URL { root.appendingPathComponent("cache") }
    var configuration: HostHistory.Configuration { .init(logDirectories: [logs], cacheDirectory: cache) }
    init() throws {
        let project = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        root = project.appendingPathComponent(".build/host-history-fixtures/" + UUID().uuidString)
        logs = root.appendingPathComponent("logs")
        try FileManager.default.createDirectory(at: logs, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    }
    func write(_ text: String, to file: URL? = nil) throws { try Data(text.utf8).write(to: file ?? current) }
    func append(_ text: String) throws {
        let file = try FileHandle(forWritingTo: current)
        defer { try? file.close() }
        try file.seekToEnd(); try file.write(contentsOf: Data(text.utf8))
    }
    func gzip(_ text: String, to file: URL) throws {
        let stream = try #require(gzopen(file.path, "wb"))
        let data = Data(text.utf8)
        let count = data.withUnsafeBytes { gzwrite(stream, $0.baseAddress, UInt32($0.count)) }
        let status = gzclose(stream)
        #expect(count == data.count)
        #expect(status == Z_OK)
    }
    func cleanup() { try? FileManager.default.removeItem(at: root) }
}

@Test func hostHistoryPreservesColonPathsDatesAndMoveDestinations() throws {
    let fixture = try HistoryFixture(); defer { fixture.cleanup() }
    try fixture.write("Scan started: 2026-12-05T09:00:00Z\n/clean: OK\n/folder/a: name.txt: Win.Test.Signature FOUND\n/folder/item's name: moved to '/vault/file with spaces'\n")
    let history = HostHistory.load(configuration: fixture.configuration)
    #expect(history.issues.isEmpty)
    #expect(history.events.count == 2)
    #expect(history.events[0].moved)
    #expect(history.events[0].path == "/folder/item's name")
    #expect(history.events[0].detail == "/vault/file with spaces")
    #expect(history.events[1].path == "/folder/a: name.txt")
    #expect(history.events[1].detail == "Win.Test.Signature")
    #expect(history.events.allSatisfy { $0.scanDate == "2026-12-05T09:00:00Z" })
}

@Test func hostHistoryWarmCacheNeedsNoLogReadAndKeepsStableIDs() throws {
    let fixture = try HistoryFixture(); defer { fixture.cleanup() }
    try fixture.write("Scan started: first\n/one: Eicar-Signature FOUND\n")
    let cold = HostHistory.load(configuration: fixture.configuration)
    try FileManager.default.setAttributes([.posixPermissions: 0], ofItemAtPath: fixture.current.path)
    let warm = HostHistory.load(configuration: fixture.configuration)
    #expect(warm.events == cold.events)
    #expect(warm.issues.isEmpty)
    #expect(FileManager.default.fileExists(atPath: fixture.cache.appendingPathComponent("history.plist").path))
    let permissions = try FileManager.default.attributesOfItem(atPath: fixture.cache.appendingPathComponent("history.plist").path)[.posixPermissions] as? NSNumber
    #expect(permissions?.intValue == 0o600)
}

@Test func hostHistoryAppendsOnlyCompleteRecordsAndPreservesRepeatedLines() throws {
    let fixture = try HistoryFixture(); defer { fixture.cleanup() }
    try fixture.write("Scan started: first\n/one: Eicar-Signature FO")
    #expect(HostHistory.load(configuration: fixture.configuration).events.isEmpty)
    try fixture.append("UND\n")
    let first = HostHistory.load(configuration: fixture.configuration)
    #expect(first.events.count == 1)
    try fixture.append("/one: Eicar-Signature FOUND\n/two: Win.Second FOUND\n")
    let second = HostHistory.load(configuration: fixture.configuration)
    #expect(second.events.count == 3)
    #expect(second.events.filter { $0.path == "/one" }.count == 2)
    #expect(second.events.first?.path == "/two")
    #expect(second.events.last?.id == first.events.first?.id)
}

@Test func hostHistoryRenameAndCopyTruncateRotationsPreserveOldRows() throws {
    let fixture = try HistoryFixture(); defer { fixture.cleanup() }
    try fixture.write("Scan started: old\n/old: Eicar-Signature FOUND\n")
    let original = HostHistory.load(configuration: fixture.configuration)
    let rotated = fixture.logs.appendingPathComponent("scheduled-scan.log.0")
    try FileManager.default.moveItem(at: fixture.current, to: rotated)
    try fixture.write("Scan started: new\n/new: Win.Second FOUND\n")
    let renamed = HostHistory.load(configuration: fixture.configuration)
    #expect(renamed.events.count == 2)
    #expect(renamed.events.first?.path == "/new")
    #expect(renamed.events.last?.id == original.events.first?.id)
    let copy = fixture.logs.appendingPathComponent("scheduled-scan.log.1")
    try FileManager.default.copyItem(at: fixture.current, to: copy)
    let writer = try FileHandle(forWritingTo: fixture.current)
    try writer.truncate(atOffset: 0)
    try writer.write(contentsOf: Data("Scan started: newest\n/newest: Win.Third FOUND\n".utf8))
    try writer.close()
    let truncated = HostHistory.load(configuration: fixture.configuration)
    #expect(Set(truncated.events.map(\.path)) == ["/old", "/new", "/newest"])
    #expect(truncated.events.first?.path == "/newest")
}

@Test func hostHistoryGzipRotationDoesNotDoubleCountCompressedCopies() throws {
    let fixture = try HistoryFixture(); defer { fixture.cleanup() }
    let text = "Scan started: old\n/old: Eicar-Signature FOUND\n/old: moved to '/vault/old'\n"
    let rotation = fixture.logs.appendingPathComponent("scheduled-scan.log.0")
    try fixture.write(text, to: rotation)
    try fixture.write("Scan started: new\n/new: Win.New FOUND\n")
    let before = HostHistory.load(configuration: fixture.configuration)
    try fixture.gzip(text, to: fixture.logs.appendingPathComponent("scheduled-scan.log.0.gz"))
    try FileManager.default.removeItem(at: rotation)
    let after = HostHistory.load(configuration: fixture.configuration)
    #expect(after.events == before.events)
    #expect(after.events.filter(\.moved).count == 1)
    #expect(after.issues.isEmpty)
}

@Test func hostHistoryDetectsSameInodeRewriteAfterRegrowth() throws {
    let fixture = try HistoryFixture(); defer { fixture.cleanup() }
    try fixture.write("Scan started: old\n/old: Eicar-Signature FOUND\n" + String(repeating: "clean: OK\n", count: 500))
    #expect(HostHistory.load(configuration: fixture.configuration).events.count == 1)
    let writer = try FileHandle(forWritingTo: fixture.current)
    try writer.truncate(atOffset: 0)
    try writer.write(contentsOf: Data(("Scan started: replaced\n/replaced: Win.New FOUND\n" + String(repeating: "different: OK\n", count: 600)).utf8))
    try writer.close()
    let refreshed = HostHistory.load(configuration: fixture.configuration)
    #expect(refreshed.events.map(\.path) == ["/replaced"])
    #expect(refreshed.events.first?.scanDate == "replaced")
}

@Test func hostHistoryHandlesChunkBoundariesAndReportsRetention() throws {
    let fixture = try HistoryFixture(); defer { fixture.cleanup() }
    let header = Data("Scan started: split\n".utf8)
    var bytes = header
    bytes.append(Data(repeating: 65, count: 1024 * 1024 - 3 - header.count))
    bytes.append(Data("\n/split: Win.Split FOUND\n/second: Win.Second FOUND\n/third: Win.Third FOUND\n".utf8))
    try bytes.write(to: fixture.current)
    var configuration = fixture.configuration
    configuration.maximumEvents = 2
    let history = HostHistory.load(configuration: configuration)
    #expect(history.events.map(\.path) == ["/third", "/second"])
    #expect(history.events.allSatisfy { $0.scanDate == "split" })
    #expect(history.issues.contains { $0.contains("newest 2") })
    #expect(HostHistory.load(configuration: configuration).issues.contains { $0.contains("newest 2") })
}

@Test func hostHistoryRebuildsCorruptCacheAndSkipsLogSymlinks() throws {
    let fixture = try HistoryFixture(); defer { fixture.cleanup() }
    try fixture.write("Scan started: clean\n/one: Win.One FOUND\n")
    let initial = HostHistory.load(configuration: fixture.configuration)
    try Data("corrupt cache".utf8).write(to: fixture.cache.appendingPathComponent("history.plist"))
    let recovered = HostHistory.load(configuration: fixture.configuration)
    #expect(recovered.events == initial.events)
    #expect(recovered.issues.contains { $0.contains("rebuilding") })
    try FileManager.default.createSymbolicLink(at: fixture.logs.appendingPathComponent("scheduled-scan.log.2"), withDestinationURL: fixture.current)
    let linked = HostHistory.load(configuration: fixture.configuration)
    #expect(linked.events.count == 1)
    #expect(linked.issues.contains { $0.contains("non-regular") })
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["CLAMAV_HOST_HISTORY_BENCH"] == "1"))
func hostHistoryReadOnlyBenchmark() throws {
    let fixture = try HistoryFixture(); defer { fixture.cleanup() }
    var configuration = HostHistory.Configuration()
    configuration.cacheDirectory = fixture.cache
    let start = ContinuousClock.now
    let cold = HostHistory.load(configuration: configuration)
    let middle = ContinuousClock.now
    let warm = HostHistory.load(configuration: configuration)
    let end = ContinuousClock.now
    print("HOST_HISTORY cold=\(start.duration(to: middle)) warm=\(middle.duration(to: end)) detections=\(cold.events.filter { !$0.moved }.count) moves=\(cold.events.filter(\.moved).count) issues=\(cold.issues.count)")
    #expect(warm.events == cold.events)
}

@Test func hostHistoryPreservesRepeatedUnknownDateEventsAndSeparateLogs() throws {
    let fixture = try HistoryFixture(); defer { fixture.cleanup() }
    let repeated = "/repeat: Eicar-Signature FOUND\n/repeat: Eicar-Signature FOUND\n"
    try fixture.write(repeated)
    try fixture.write(repeated, to: fixture.logs.appendingPathComponent("scan-stdout.log"))
    let history = HostHistory.load(configuration: fixture.configuration)
    #expect(history.events.count == 4)
    #expect(Set(history.events.map(\.id)).count == 4)
    #expect(history.events.allSatisfy { $0.scanDate == "Unrecorded" })
    #expect(HostHistory.load(configuration: fixture.configuration).events == history.events)
}

@Test func concurrentHostHistoryLoadsShareOneConsistentCache() async throws {
    let fixture = try HistoryFixture(); defer { fixture.cleanup() }
    try fixture.write("Scan started: concurrent\n" + String(repeating: "/repeat: Win.Test FOUND\n", count: 1000))
    let configuration = fixture.configuration
    let results = await withTaskGroup(of: HostHistory.self) { group in
        for _ in 0..<3 { group.addTask(priority: .utility) { HostHistory.load(configuration: configuration) } }
        var values: [HostHistory] = []
        for await value in group { values.append(value) }
        return values
    }
    #expect(results.count == 3)
    #expect(results.allSatisfy { $0.events.count == 1000 && $0.issues.isEmpty })
    #expect(results.dropFirst().allSatisfy { $0.events == results.first?.events })
}
