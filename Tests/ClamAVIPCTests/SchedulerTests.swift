import ClamAVCore
import Foundation
import Testing
@testable import ClamAVIPC

private func date(_ value: String) -> Date { ISO8601DateFormatter().date(from: value)! }
private func calendar(_ zone: String) -> Calendar {
    var calendar = Calendar(identifier: .gregorian)
    calendar.timeZone = TimeZone(identifier: zone)!
    return calendar
}
private func schedulerDirectory() throws -> URL {
    let directory = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("av-scheduler-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    return directory
}
private actor ScheduledFixture {
    var state = AVSnapshot(engine: EngineStatus(available: true, version: "fixture", signatureStatus: "fixture", realTimeStatus: "unavailable"), settings: AVSettings(scheduleEnabled: true, scheduleHour: 3))
    var busy = false
    var accepted = 0
    var attempts = 0
    func snapshot() -> AVSnapshot { state }
    func setBusy(_ value: Bool) { busy = value }
    func scan(_ paths: [String], now: Date) throws -> ScanRecord {
        attempts += 1
        if busy { throw AntivirusError.busy }
        accepted += 1
        let record = ScanRecord(kind: .quick, paths: paths, state: .completed, startedAt: now, finishedAt: now, trigger: .scheduled)
        state.scans.insert(record, at: 0)
        return record
    }
}

@Test func dailyDueTimeUsesLocalCalendarAndDST() {
    let utc = calendar("UTC"), eastern = calendar("America/New_York"), pacific = calendar("America/Los_Angeles")
    #expect(!DailySchedule.isDue(date("2026-12-05T02:59:59Z"), hour: 3, calendar: utc))
    #expect(DailySchedule.isDue(date("2026-12-05T03:00:00Z"), hour: 3, calendar: utc))
    #expect(DailySchedule.isDue(date("2026-12-05T15:00:00Z"), hour: 10, calendar: eastern))
    #expect(!DailySchedule.isDue(date("2026-12-05T15:00:00Z"), hour: 10, calendar: pacific))
    #expect(!DailySchedule.isDue(date("2026-03-08T06:59:59Z"), hour: 2, calendar: eastern))
    #expect(DailySchedule.dueDate(date("2026-03-08T07:00:00Z"), hour: 2, calendar: eastern) == date("2026-03-08T07:00:00Z"))
    #expect(DailySchedule.dueDate(date("2026-11-01T06:30:00Z"), hour: 1, calendar: eastern) == date("2026-11-01T05:00:00Z"))
}

@Test func schedulerWaitsUntilDueAndJournalPreventsRestartDuplicate() async throws {
    let directory = try schedulerDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let clock = date("2026-12-05T03:00:00Z")
    let options = SchedulerOptions(now: { clock }, calendar: { calendar("UTC") }, quickScanPaths: ["/test/Downloads", "/test/Desktop", "/test/Documents"])
    let first = ScheduledFixture()
    let scheduler = try DailyScheduler(directory: directory, options: options, snapshot: { await first.snapshot() }, scan: { try await first.scan($0, now: clock) })
    await scheduler.tick(at: date("2026-12-05T02:59:00Z"))
    #expect(await first.accepted == 0)
    await scheduler.tick()
    await scheduler.tick()
    #expect(await first.accepted == 1)
    let replacement = ScheduledFixture() // Empty history proves the journal is sufficient.
    let restarted = try DailyScheduler(directory: directory, options: options, snapshot: { await replacement.snapshot() }, scan: { try await replacement.scan($0, now: clock) })
    await restarted.tick()
    #expect(await replacement.accepted == 0)
}

@Test func schedulerRetriesBusyWithoutConsumingDay() async throws {
    let directory = try schedulerDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let clock = date("2026-12-05T03:00:00Z")
    let fixture = ScheduledFixture()
    await fixture.setBusy(true)
    let scheduler = try DailyScheduler(directory: directory, options: SchedulerOptions(now: { clock }, calendar: { calendar("UTC") }), snapshot: { await fixture.snapshot() }, scan: { try await fixture.scan($0, now: clock) })
    await scheduler.tick()
    #expect(await fixture.accepted == 0)
    await fixture.setBusy(false)
    await scheduler.tick()
    #expect(await fixture.accepted == 1)
    #expect(await fixture.attempts == 2)
}

@Test func scheduledCoreScanRecordsTriggerAndInaccessibleRoots() async throws {
    let directory = try schedulerDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let scanner = directory.appendingPathComponent("scanner")
    try Data("#!/bin/sh\nexit 0\n".utf8).write(to: scanner)
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: scanner.path)
    let input = directory.appendingPathComponent("input")
    try Data("clean fixture".utf8).write(to: input)
    let stateDirectory = directory.appendingPathComponent("State")
    let service = AntivirusService(stateDirectory: stateDirectory, scannerURL: scanner)
    try await service.saveSettings(AVSettings(scheduleEnabled: true, scheduleHour: 3))
    let clock = date("2026-12-05T03:00:00Z")
    let scheduler = try DailyScheduler(directory: stateDirectory, options: SchedulerOptions(now: { clock }, calendar: { calendar("UTC") }, quickScanPaths: [input.path, directory.appendingPathComponent("missing").path]), snapshot: { await service.snapshot() }, scan: { try await service.scan(paths: $0, kind: .quick, trigger: .scheduled) })
    await scheduler.tick()
    let snapshot = await service.snapshot()
    #expect(snapshot.scans.count == 1)
    #expect(snapshot.scans.first?.trigger == .scheduled)
    #expect(snapshot.scans.first?.scannedFiles == 1)
    #expect(snapshot.scans.first?.errors.isEmpty == false)
    #expect(snapshot.scans.first?.state == .failed)
    try await service.close()
}
