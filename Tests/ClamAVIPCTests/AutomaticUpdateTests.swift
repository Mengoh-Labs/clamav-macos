import ClamAVCore
import Foundation
import Testing
@testable import ClamAVIPC

private actor UpdateFixture {
    enum Outcome { case success, busy, failed }
    var outcome: Outcome = .success
    var calls = 0
    var enabled: Bool? = nil
    func setOutcome(_ value: Outcome) { outcome = value }
    func setEnabled(_ value: Bool?) { enabled = value }
    func snapshot() -> AVSnapshot {
        AVSnapshot(engine: EngineStatus(available: true, version: "fixture", signatureStatus: "Existing definitions", realTimeStatus: "unavailable", policyManaged: true), settings: AVSettings(automaticUpdatesEnabled: enabled))
    }
    func update() throws -> String {
        calls += 1
        switch outcome {
        case .success: return "Fixture definitions checked"
        case .busy: throw AntivirusError.busy
        case .failed: throw IPCError.unavailable("Fixture network/permission failure")
        }
    }
}
private func updateDirectory() throws -> URL {
    let directory = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("av-update-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    return directory
}
private let updateEpoch = Date(timeIntervalSince1970: 1_796_443_200)

@Test func automaticChecksAreDueAtStartupAndAfterSixHoursAcrossRestart() async throws {
    let directory = try updateDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let first = UpdateFixture()
    let coordinator = AutomaticDefinitionUpdates(directory: directory, managed: true, options: .init(now: { updateEpoch }), snapshot: { await first.snapshot() }, update: { try await first.update() })
    await coordinator.tick(at: updateEpoch)
    await coordinator.tick(at: updateEpoch.addingTimeInterval(21_599))
    #expect(await first.calls == 1)
    let replacement = UpdateFixture()
    let restarted = AutomaticDefinitionUpdates(directory: directory, managed: true, options: .init(now: { updateEpoch }), snapshot: { await replacement.snapshot() }, update: { try await replacement.update() })
    await restarted.tick(at: updateEpoch.addingTimeInterval(21_599))
    #expect(await replacement.calls == 0)
    await restarted.tick(at: updateEpoch.addingTimeInterval(21_600))
    #expect(await replacement.calls == 1)
}

@Test func busyChecksRetryWithoutConsumingSuccessfulInterval() async throws {
    let directory = try updateDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let fixture = UpdateFixture()
    await fixture.setOutcome(.busy)
    let coordinator = AutomaticDefinitionUpdates(directory: directory, managed: true, options: .init(), snapshot: { await fixture.snapshot() }, update: { try await fixture.update() })
    await coordinator.tick(at: updateEpoch)
    #expect(await coordinator.status.contains("waiting"))
    await fixture.setOutcome(.success)
    await coordinator.tick(at: updateEpoch.addingTimeInterval(299))
    #expect(await fixture.calls == 1)
    await coordinator.tick(at: updateEpoch.addingTimeInterval(300))
    #expect(await fixture.calls == 2)
}

@Test func failedChecksPreserveEngineAndDoNotRecordSuccess() async throws {
    let directory = try updateDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let fixture = UpdateFixture()
    await fixture.setOutcome(.failed)
    let coordinator = AutomaticDefinitionUpdates(directory: directory, managed: true, options: .init(), snapshot: { await fixture.snapshot() }, update: { try await fixture.update() })
    await coordinator.tick(at: updateEpoch)
    #expect(await coordinator.status.contains("failed"))
    #expect(await fixture.snapshot().engine.available)
    #expect(!FileManager.default.fileExists(atPath: directory.appendingPathComponent("definition-updates.json").path))
    await coordinator.tick(at: updateEpoch.addingTimeInterval(299))
    #expect(await fixture.calls == 1)
    await fixture.setOutcome(.success)
    await coordinator.tick(at: updateEpoch.addingTimeInterval(300))
    #expect(await fixture.calls == 2)
}

@Test func disabledAndExternalEnginesNeverAutomaticallyUpdate() async throws {
    let directory = try updateDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let fixture = UpdateFixture()
    await fixture.setEnabled(false)
    let disabled = AutomaticDefinitionUpdates(directory: directory, managed: true, options: .init(), snapshot: { await fixture.snapshot() }, update: { try await fixture.update() })
    await disabled.tick(at: updateEpoch)
    #expect(await fixture.calls == 0)
    #expect(await disabled.status.contains("disabled"))
    await fixture.setEnabled(nil) // A migrated nil preference means enabled.
    let external = AutomaticDefinitionUpdates(directory: directory, managed: false, options: .init(), snapshot: { await fixture.snapshot() }, update: { try await fixture.update() })
    await external.tick(at: updateEpoch)
    #expect(await fixture.calls == 0)
    #expect(!FileManager.default.fileExists(atPath: directory.appendingPathComponent("definition-updates.json").path))
}

@Test func privateUpdateJournalRefusesSymlinkWithoutInvokingUpdater() async throws {
    let directory = try updateDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let target = directory.appendingPathComponent("untouched")
    try Data("untouched".utf8).write(to: target)
    try FileManager.default.createSymbolicLink(at: directory.appendingPathComponent("definition-updates.json"), withDestinationURL: target)
    let fixture = UpdateFixture()
    let coordinator = AutomaticDefinitionUpdates(directory: directory, managed: true, options: .init(), snapshot: { await fixture.snapshot() }, update: { try await fixture.update() })
    await coordinator.tick(at: updateEpoch)
    #expect(await fixture.calls == 0)
    #expect(await coordinator.status.contains("journal unavailable"))
    #expect(try String(contentsOf: target, encoding: .utf8) == "untouched")
}

@Test func coordinatorInvokesConfiguredFakeUpdaterWithoutNetwork() async throws {
    let directory = try updateDirectory()
    defer { try? FileManager.default.removeItem(at: directory) }
    let scanner = directory.appendingPathComponent("scanner")
    let updater = directory.appendingPathComponent("updater")
    let marker = directory.appendingPathComponent("invoked")
    try Data("#!/bin/sh\nexit 0\n".utf8).write(to: scanner)
    try Data("#!/bin/sh\nprintf checked > '\(marker.path)'\nprintf 'Fixture update complete\\n'\n".utf8).write(to: updater)
    for executable in [scanner, updater] { try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: executable.path) }
    let state = directory.appendingPathComponent("State")
    let service = AntivirusService(stateDirectory: state, scannerURL: scanner, updaterURL: updater)
    let coordinator = AutomaticDefinitionUpdates(directory: state, managed: true, options: .init(), snapshot: { await service.snapshot() }, update: { try await service.updateDefinitions() })
    await coordinator.tick(at: updateEpoch)
    #expect(FileManager.default.fileExists(atPath: marker.path))
    #expect(await coordinator.status.contains("Last successful"))
    #expect(FileManager.default.fileExists(atPath: state.appendingPathComponent("definition-updates.json").path))
    await service.shutdown()
}
