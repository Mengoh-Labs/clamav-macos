import ClamAVCore
import Darwin
import Foundation

public struct SchedulerOptions: Sendable {
    public var interval: Duration
    public var now: @Sendable () -> Date
    public var calendar: @Sendable () -> Calendar
    public var quickScanPaths: [String]
    public init(interval: Duration = .seconds(60), now: @escaping @Sendable () -> Date = { Date() },
                calendar: @escaping @Sendable () -> Calendar = { Calendar.current }, quickScanPaths: [String]? = nil) {
        self.interval = interval
        self.now = now
        self.calendar = calendar
        let home = FileManager.default.homeDirectoryForCurrentUser
        self.quickScanPaths = quickScanPaths ?? ["Downloads", "Desktop", "Documents"].map { home.appendingPathComponent($0).path }
    }
}

/// A local calendar day is the unit of scheduling. Missing spring hours run at
/// the next valid time; repeated fall hours use the first occurrence.
enum DailySchedule {
    static func dayKey(_ date: Date, calendar: Calendar) -> String {
        let parts = calendar.dateComponents([.era, .year, .month, .day], from: date)
        return "\(parts.era ?? 0)-\(parts.year ?? 0)-\(parts.month ?? 0)-\(parts.day ?? 0)"
    }
    static func dueDate(_ date: Date, hour: Int, calendar: Calendar) -> Date? {
        guard (0...23).contains(hour) else { return nil }
        return calendar.date(bySettingHour: hour, minute: 0, second: 0, of: date,
                             matchingPolicy: .nextTime, repeatedTimePolicy: .first, direction: .forward)
    }
    static func isDue(_ date: Date, hour: Int, calendar: Calendar) -> Bool {
        guard let scheduled = dueDate(date, hour: hour, calendar: calendar), calendar.isDate(scheduled, inSameDayAs: date) else { return false }
        return date >= scheduled
    }
}

private struct ScheduleJournal: Codable {
    var version = 1
    var lastScheduledDay: String?
}

actor DailyScheduler {
    private let directory: URL
    private let journalURL: URL
    private let options: SchedulerOptions
    private let snapshot: @Sendable () async -> AVSnapshot
    private let scan: @Sendable ([String]) async throws -> ScanRecord
    private var journal: ScheduleJournal
    private var inProgress = false
    private(set) var status = "Daily scheduler is starting."

    init(directory: URL, options: SchedulerOptions,
         snapshot: @escaping @Sendable () async -> AVSnapshot,
         scan: @escaping @Sendable ([String]) async throws -> ScanRecord) throws {
        guard options.interval > .zero, !options.quickScanPaths.isEmpty, options.quickScanPaths.count <= 1_000,
              options.quickScanPaths.allSatisfy({ $0.hasPrefix("/") && !$0.utf8.contains(0) }) else {
            throw IPCError.invalid("Scheduler requires a positive interval and absolute quick-scan paths.")
        }
        self.directory = directory
        self.journalURL = directory.appendingPathComponent("schedule.json")
        self.options = options
        self.snapshot = snapshot
        self.scan = scan
        try SocketIO.validateDirectory(directory, uid: geteuid())
        var info = stat()
        if lstat(journalURL.path, &info) == 0 {
            guard info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(), info.st_nlink == 1,
                  info.st_mode & 0o077 == 0, info.st_size <= 65_536 else { throw IPCError.invalid("The schedule journal is not a private regular file.") }
            let fd = open(journalURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { throw SocketIO.systemError("Read schedule journal") }
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            let data = try handle.read(upToCount: 65_537) ?? Data()
            guard data.count <= 65_536 else { throw IPCError.invalid("The schedule journal exceeds its size limit.") }
            journal = try JSONDecoder().decode(ScheduleJournal.self, from: data)
            guard journal.version == 1 else { throw IPCError.invalid("Unsupported schedule journal version.") }
        } else { journal = ScheduleJournal() }
    }

    func run() async {
        while !Task.isCancelled {
            await tick()
            do { try await Task.sleep(for: options.interval) } catch { return }
        }
    }

    func tick(at date: Date? = nil) async {
        guard !inProgress, !Task.isCancelled else { return }
        inProgress = true
        defer { inProgress = false }
        let now = date ?? options.now()
        let calendar = options.calendar()
        let current = await snapshot()
        guard !Task.isCancelled else { return }
        guard current.settings.scheduleEnabled else { status = "Daily scheduled scanning is disabled."; return }
        let hour = current.settings.scheduleHour
        let key = DailySchedule.dayKey(now, calendar: calendar)
        guard DailySchedule.isDue(now, hour: hour, calendar: calendar) else {
            status = "Daily quick scan is scheduled for \(hour):00 local time."
            return
        }
        guard journal.lastScheduledDay != key else { status = "Today's scheduled scan has already been attempted. See History for coverage."; return }
        // Recover accepted scans if the process died between scan acceptance and
        // completion. Scan history is durable independently of this journal.
        if current.scans.contains(where: { $0.trigger == .scheduled && DailySchedule.dayKey($0.startedAt, calendar: calendar) == key }) {
            do { journal.lastScheduledDay = key; try persist(); status = "Today's scheduled scan is recorded in History." }
            catch { status = "Scheduler journal error: \(error.localizedDescription)" }
            return
        }
        guard !current.scans.contains(where: { $0.state == .running || $0.state == .queued }) else {
            status = "Daily scan is due; waiting for the active scan to finish."
            return
        }
        guard current.engine.available else { status = "Daily scan is due; waiting for an available engine."; return }
        let previous = journal
        do {
            // Reserve before starting: a service restart cannot run this day twice.
            journal.lastScheduledDay = key
            try persist()
        } catch {
            journal = previous
            status = "Scheduled scan did not start: \(error.localizedDescription)"
            return
        }
        do {
            try Task.checkCancellation()
            status = "Daily quick scan is running."
            let record = try await scan(options.quickScanPaths)
            status = "Daily quick scan \(record.state.rawValue): \(record.scannedFiles) files, \(record.errors.count) coverage errors."
        } catch {
            // Busy includes definition updates, which are not a scan record.
            // No accepted result means retry on the next tick, without marking done.
            journal = previous
            do { try persist(); status = "Daily scan will retry: \(error.localizedDescription)" }
            catch { status = "Scheduler could not clear its retry reservation: \(error.localizedDescription)" }
        }
    }

    private func persist() throws {
        try SocketIO.validateDirectory(directory, uid: geteuid())
        var existing = stat()
        if lstat(journalURL.path, &existing) == 0 {
            guard existing.st_mode & S_IFMT == S_IFREG, existing.st_uid == geteuid(), existing.st_nlink == 1,
                  existing.st_mode & 0o077 == 0 else { throw IPCError.invalid("Refusing an unsafe schedule journal.") }
        }
        let temporary = directory.appendingPathComponent(".schedule-\(UUID().uuidString).tmp")
        let fd = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw SocketIO.systemError("Create schedule journal") }
        defer { Darwin.close(fd); unlink(temporary.path) }
        let data = try JSONEncoder().encode(journal)
        try data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let count = Darwin.write(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                if count < 0 && errno == EINTR { continue }
                guard count > 0 else { throw SocketIO.systemError("Write schedule journal") }
                offset += count
            }
        }
        guard fsync(fd) == 0, rename(temporary.path, journalURL.path) == 0 else { throw SocketIO.systemError("Commit schedule journal") }
        let parent = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parent >= 0 else { throw SocketIO.systemError("Open scheduler directory") }
        defer { Darwin.close(parent) }
        guard fsync(parent) == 0 else { throw SocketIO.systemError("Sync scheduler directory") }
    }
}
