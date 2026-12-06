import ClamAVCore
import Foundation

public struct AutomaticUpdateOptions: Sendable {
    public var pollInterval: Duration
    public var checkInterval: TimeInterval
    public var retryDelay: TimeInterval
    public var now: @Sendable () -> Date
    public init(pollInterval: Duration = .seconds(60), checkInterval: TimeInterval = 6 * 60 * 60,
                retryDelay: TimeInterval = 5 * 60, now: @escaping @Sendable () -> Date = { Date() }) {
        self.pollInterval = pollInterval
        self.checkInterval = checkInterval
        self.retryDelay = retryDelay
        self.now = now
    }
}
private struct UpdateJournal: Codable {
    var version = 1
    var lastSuccessfulCheck: Date?
}

actor AutomaticDefinitionUpdates {
    private let managed: Bool
    private let journalURL: URL
    private let options: AutomaticUpdateOptions
    private let optionsValid: Bool
    private let snapshot: @Sendable () async -> AVSnapshot
    private let update: @Sendable () async throws -> String
    private var journal = UpdateJournal()
    private var journalIssue: String?
    private var nextAttempt = Date.distantPast
    private var inProgress = false
    private(set) var status: String

    init(directory: URL, managed: Bool, options: AutomaticUpdateOptions,
         snapshot: @escaping @Sendable () async -> AVSnapshot,
         update: @escaping @Sendable () async throws -> String) {
        self.managed = managed
        self.journalURL = directory.appendingPathComponent("definition-updates.json")
        self.options = options
        self.optionsValid = options.pollInterval > .zero && options.checkInterval.isFinite && options.checkInterval > 0 && options.retryDelay.isFinite && options.retryDelay > 0
        self.snapshot = snapshot
        self.update = update
        status = managed ? "Checking automatic definition update schedule…" : "Automatic definition updates are controlled by the external engine administrator."
        guard managed else { return }
        do {
            guard optionsValid else { throw IPCError.invalid("Automatic update intervals must be finite and positive.") }
            journal = try Self.loadJournal(from: journalURL)
        } catch {
            journalIssue = error.localizedDescription
            status = "Automatic update journal unavailable: \(error.localizedDescription)"
        }
    }

    func run() async {
        guard managed, optionsValid else { return }
        while !Task.isCancelled {
            await tick()
            do { try await Task.sleep(for: options.pollInterval) } catch { return }
        }
    }
    func tick(at date: Date? = nil) async {
        guard managed, optionsValid, !inProgress, !Task.isCancelled else { return }
        inProgress = true
        defer { inProgress = false }
        let now = date ?? options.now()
        let current = await snapshot()
        guard !Task.isCancelled else { return }
        guard current.settings.automaticUpdatesEnabled != false else { status = "Automatic definition updates are disabled."; return }
        guard now >= nextAttempt else { return }
        if journalIssue != nil {
            do { journal = try Self.loadJournal(from: journalURL); journalIssue = nil }
            catch { status = "Automatic update journal unavailable: \(error.localizedDescription)"; nextAttempt = now.addingTimeInterval(options.retryDelay); return }
        }
        if let last = journal.lastSuccessfulCheck, now.timeIntervalSince(last) >= 0, now.timeIntervalSince(last) < options.checkInterval {
            status = "Last successful definition check: \(last.formatted()). Automatic checks run every six hours."
            return
        }
        guard !current.scans.contains(where: { $0.state == .running || $0.state == .queued }) else {
            status = "Definition check is due; waiting for the active scan."
            nextAttempt = now.addingTimeInterval(options.retryDelay)
            return
        }
        do {
            try Task.checkCancellation()
            status = "Checking signed definition updates…"
            _ = try await update()
            try Task.checkCancellation()
            recordSuccess(at: date ?? options.now())
        } catch {
            // Failed/busy checks never consume the six-hour success interval.
            nextAttempt = now.addingTimeInterval(options.retryDelay)
            let previous = journal.lastSuccessfulCheck.map { " Last successful check: \($0.formatted())." } ?? " No successful check recorded."
            if let engineError = error as? AntivirusError, case .busy = engineError {
                status = "Definition check is due; waiting for the current engine operation. Retrying in five minutes." + previous
            } else {
                status = "Automatic definition check failed; retrying in five minutes: \(error.localizedDescription)" + previous
            }
        }
    }

    /// Manual successful checks also reset the automatic interval.
    func recordSuccess(at date: Date? = nil) {
        guard managed else { return }
        let now = date ?? options.now()
        journal.lastSuccessfulCheck = now
        nextAttempt = .distantPast
        do {
            try PrivateJournal.write(journal, to: journalURL)
            status = "Last successful definition check: \(now.formatted()). Automatic checks run every six hours."
        } catch {
            journalIssue = error.localizedDescription
            status = "Definitions were checked, but the last-check journal could not be saved: \(error.localizedDescription)"
            nextAttempt = now.addingTimeInterval(options.retryDelay)
        }
    }
    private static func loadJournal(from url: URL) throws -> UpdateJournal {
        let loaded = try PrivateJournal.read(UpdateJournal.self, from: url) ?? UpdateJournal()
        guard loaded.version == 1 else { throw IPCError.invalid("Unsupported definition-update journal version.") }
        return loaded
    }
}
