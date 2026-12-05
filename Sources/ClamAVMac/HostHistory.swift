import Foundation
import SwiftUI
import Darwin
import zlib

struct HostEvent: Identifiable, Codable, Equatable, Sendable {
    let id: Int
    let path: String
    let detail: String
    let scanDate: String
    let moved: Bool
}

struct HostHistory: Sendable {
    var events: [HostEvent] = []
    var issues: [String] = []

    struct Configuration: Sendable {
        var logDirectories: [URL] = ["/opt/homebrew/var/log/clamav", "/usr/local/var/log/clamav"].map { URL(filePath: $0) }
        var cacheDirectory: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Caches/com.mengohlabs.clamav/HostHistory-v1", isDirectory: true)
        var maximumEvents = 20_000
        var maximumRotationsPerLog = 12
        var maximumBytesPerFile = Int.max
    }

    /// Reads host logs only; never invokes a shell or touches managed antivirus state.
    /// Cache checkpoints use device/inode identity, preserving IDs across rename rotation.
    static func load(configuration: Configuration = .init()) -> Self {
        HostHistoryLoader(configuration: configuration).load()
    }
}

private struct HistoryFingerprint: Codable, Equatable {
    var size: Int64
    var seconds: Int64
    var nanoseconds: Int64
    init(_ info: stat) {
        size = info.st_size
        seconds = Int64(info.st_mtimespec.tv_sec)
        nanoseconds = Int64(info.st_mtimespec.tv_nsec)
    }
}
private struct HistoryCheckpoint: Codable {
    var fingerprint: HistoryFingerprint
    var offset: Int64 = 0
    var date = "Unrecorded"
    var initialDate: String?
    var path: String?
    var complete: Bool?
    var pending = Data()
    var droppingLongLine = false
    var anchor = Data()
    var compressed = false
    var family: String
    var issue: String?
}
private struct HistoryCachedEvent: Codable {
    var event: HostEvent
    var sources: [String]
    var offset: Int64
}
private struct HistoryCache: Codable {
    var version = 2
    var nextID = 0
    var omittedOlderRows: Bool?
    var files: [String: HistoryCheckpoint] = [:]
    var events: [HistoryCachedEvent] = []
}
private struct HistoryEventKey: Hashable {
    let source: String
    let offset: Int64
    let path: String
    let detail: String
    let date: String
    let moved: Bool
    init(_ event: HostEvent, source: String, offset: Int64) { self.source = source; self.offset = offset; path = event.path; detail = event.detail; date = event.scanDate; moved = event.moved }
}
private struct HistorySource {
    let url: URL
    let family: String
    let key: String
    let fingerprint: HistoryFingerprint
    let compressed: Bool
}

private final class HostHistoryLoader {
    private let configuration: HostHistory.Configuration
    private let manager = FileManager.default
    private var cache = HistoryCache()
    private var issues: [String] = []
    private var indices: [HistoryEventKey: Int] = [:]
    private var discoveredKeys = Set<String>()
    private var reuseSource: String?
    private var dirty = false
    private let maximumCacheBytes = 32 * 1024 * 1024
    private let maximumLineBytes = 1024 * 1024
    private var cacheURL: URL { configuration.cacheDirectory.appendingPathComponent("history.plist") }

    init(configuration: HostHistory.Configuration) { self.configuration = configuration }

    func load() -> HostHistory {
        let lock: Int32
        do {
            let parent = configuration.cacheDirectory.deletingLastPathComponent()
            try manager.createDirectory(at: parent, withIntermediateDirectories: true)
            // Create the leaf with its final permissions before another reader can open it.
            guard mkdir(configuration.cacheDirectory.path, 0o700) == 0 || errno == EEXIST else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            var info = stat()
            guard lstat(configuration.cacheDirectory.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
                  info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else { throw ReadFailure("Host history cache must be a private directory owned by this user.") }
            lock = open(configuration.cacheDirectory.appendingPathComponent("cache.lock").path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0o600)
            guard lock >= 0 else { throw ReadFailure("Could not open the host history cache lock.") }
        } catch {
            // Logs remain available when cache storage is unavailable.
            issues.append("Host history cache unavailable: " + error.localizedDescription)
            return loadSources(persist: false)
        }
        defer { flock(lock, LOCK_UN); Darwin.close(lock) }
        let deadline = Date().addingTimeInterval(60)
        while flock(lock, LOCK_EX | LOCK_NB) != 0 {
            if Date() >= deadline {
                readCache()
                return HostHistory(events: cache.events.reversed().map(\.event), issues: issues + ["Host history is updating in another window; showing cached records."])
            }
            usleep(20_000)
        }
        readCache()
        return loadSources(persist: true)
    }

    private func loadSources(persist: Bool) -> HostHistory {
        let sources = discover()
        discoveredKeys = Set(sources.map(\.key))
        rebuildIndices()
        var familyDates: [String: String] = [:]
        for source in sources {
            if let old = cache.files[source.key], old.fingerprint == source.fingerprint,
               old.compressed == source.compressed, (old.compressed ? old.complete == true : old.offset == old.fingerprint.size) {
                if old.path != source.url.path { cache.files[source.key]?.path = source.url.path; dirty = true }
                familyDates[source.family] = old.date
                if let warning = old.issue { issues.append(warning) }
                continue
            }
            do {
                try read(source, inheritedDate: familyDates[source.family] ?? "Unrecorded")
                familyDates[source.family] = cache.files[source.key]?.date
            } catch { issues.append("Could not read \(source.url.path): \(error.localizedDescription)") }
        }
        let eventLimit = min(20_000, max(1, configuration.maximumEvents))
        if cache.events.count > eventLimit {
            cache.events.removeFirst(cache.events.count - eventLimit)
            cache.omittedOlderRows = true
            dirty = true
        }
        if cache.omittedOlderRows == true { issues.append("Host history retains the newest \(eventLimit) imported records; older rows are not shown.") }
        // Checkpoints can be dropped independently; retained rows stay bounded and
        // deduplicated if an old compressed rotation must be imported again.
        if cache.files.count > 512 {
            let retained = Set(cache.files.sorted { $0.value.fingerprint.seconds > $1.value.fingerprint.seconds }.prefix(512).map(\.key))
            cache.files = cache.files.filter { retained.contains($0.key) }
        }
        if persist, dirty { writeCache() }
        return HostHistory(events: cache.events.reversed().map(\.event), issues: Array(Set(issues)).sorted())
    }

    private func discover() -> [HistorySource] {
        var sources: [HistorySource] = [], seen = Set<String>()
        for directory in configuration.logDirectories {
            var isDirectory: ObjCBool = false
            guard manager.fileExists(atPath: directory.path, isDirectory: &isDirectory), isDirectory.boolValue else { continue }
            let entries: [URL]
            do { entries = try manager.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil) }
            catch { issues.append("Could not list host history directory \(directory.path): \(error.localizedDescription)"); continue }
            for name in ["scheduled-scan.log", "scan-stdout.log"] {
                var matches: [HistorySource] = []
                for url in entries where Self.isLogName(url.lastPathComponent, base: name) {
                    var info = stat()
                    guard lstat(url.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG else {
                        issues.append("Host history skips non-regular log \(url.path)."); continue
                    }
                    let key = "\(info.st_dev):\(info.st_ino)"
                    matches.append(HistorySource(url: url, family: directory.appendingPathComponent(name).path, key: key, fingerprint: HistoryFingerprint(info), compressed: url.pathExtension == "gz"))
                }
                let limit = min(32, max(1, configuration.maximumRotationsPerLog))
                matches.sort {
                    if ($0.url.lastPathComponent == name) != ($1.url.lastPathComponent == name) { return $0.url.lastPathComponent == name }
                    if $0.fingerprint.seconds != $1.fingerprint.seconds { return $0.fingerprint.seconds > $1.fingerprint.seconds }
                    return $0.url.lastPathComponent < $1.url.lastPathComponent
                }
                if matches.count > limit { issues.append("Host history retains the newest \(limit) log files for \(name); older rotations were not imported.") }
                for source in matches.prefix(limit) where seen.insert(source.key).inserted { sources.append(source) }
            }
        }
        return sources.sorted {
            if $0.fingerprint.seconds != $1.fingerprint.seconds { return $0.fingerprint.seconds < $1.fingerprint.seconds }
            if $0.fingerprint.nanoseconds != $1.fingerprint.nanoseconds { return $0.fingerprint.nanoseconds < $1.fingerprint.nanoseconds }
            return $0.url.path > $1.url.path // Numeric .0 precedes the active name when timestamps tie.
        }
    }

    static func isLogName(_ candidate: String, base: String) -> Bool {
        if candidate == base { return true }
        let plain = candidate.hasSuffix(".gz") ? String(candidate.dropLast(3)) : candidate
        if plain == base + ".old" { return true }
        if plain.hasPrefix(base + ".") {
            let suffix = plain.dropFirst(base.count + 1)
            return !suffix.isEmpty && suffix.allSatisfy(\.isNumber)
        }
        if plain.hasPrefix(base + "-") {
            let suffix = plain.dropFirst(base.count + 1)
            return !suffix.isEmpty && suffix.allSatisfy { $0.isNumber || $0 == "-" }
        }
        return false
    }

    private func read(_ source: HistorySource, inheritedDate: String) throws {
        let fd = open(source.url.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { throw ReadFailure(String(cString: strerror(errno))) }
        var fdOwned = true
        defer { if fdOwned { Darwin.close(fd) } }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              source.key == "\(info.st_dev):\(info.st_ino)" else { throw ReadFailure("The log rotated while it was being opened; refresh history to retry.") }
        let previous = cache.files[source.key]
        let canonicalPath = source.compressed ? String(source.url.path.dropLast(3)) : source.url.path
        reuseSource = cache.files.first { key, value in
            guard key != source.key, value.family == source.family, value.compressed == false else { return false }
            if source.compressed { return value.path == canonicalPath }
            // Only a new copy-truncate rotation may reuse current-file rows. A
            // separate scan with repeated text must keep distinct occurrences.
            return previous == nil && source.url.lastPathComponent.hasSuffix(".0") && value.path == source.family && discoveredKeys.contains(key) && value.fingerprint == source.fingerprint
        }?.key
        defer { reuseSource = nil }
        var checkpoint = cache.files[source.key] ?? HistoryCheckpoint(fingerprint: source.fingerprint, compressed: source.compressed, family: source.family)
        var reset = checkpoint.compressed != source.compressed || source.compressed
        if !source.compressed {
            if source.fingerprint.size < checkpoint.offset { reset = true }
            else if checkpoint.offset > 0, !checkpoint.anchor.isEmpty {
                var current = Data(count: checkpoint.anchor.count)
                let count = current.withUnsafeMutableBytes { pread(fd, $0.baseAddress, $0.count, off_t(checkpoint.offset - Int64($0.count))) }
                if count != current.count || current != checkpoint.anchor { reset = true }
            }
        }
        if reset {
            removeSource(source.key)
            checkpoint = HistoryCheckpoint(fingerprint: source.fingerprint, compressed: source.compressed, family: source.family)
        }
        if checkpoint.offset == 0 {
            checkpoint.date = reuseSource.flatMap { cache.files[$0]?.initialDate } ?? inheritedDate
            checkpoint.initialDate = checkpoint.date
        }
        checkpoint.path = source.url.path
        checkpoint.complete = false
        checkpoint.fingerprint = source.fingerprint
        checkpoint.family = source.family
        let budget = source.compressed ? min(16 * 1024 * 1024 * 1024, max(1_024, configuration.maximumBytesPerFile)) : max(1_024, configuration.maximumBytesPerFile)
        if !source.compressed, source.fingerprint.size - checkpoint.offset > budget {
            checkpoint.offset = source.fingerprint.size - Int64(budget)
            checkpoint.pending.removeAll(keepingCapacity: true)
            checkpoint.droppingLongLine = true // The first tail fragment is not a complete record.
            checkpoint.date = "Unrecorded"
            checkpoint.issue = "Only the most recent \(budget) bytes of \(source.url.path) were imported; earlier records and scan dates may be unavailable."
        }
        let compressed: gzFile?
        if source.compressed {
            compressed = gzdopen(fd, "rb")
            guard compressed != nil else { throw ReadFailure("Could not open gzip rotation.") }
            fdOwned = false
        } else {
            compressed = nil
            guard lseek(fd, off_t(checkpoint.offset), SEEK_SET) >= 0 else { throw ReadFailure("Could not seek to the cached log position.") }
        }
        defer { if let compressed { gzclose(compressed) } }
        var buffer = [UInt8](repeating: 0, count: 1024 * 1024), consumed = 0
        while consumed < budget {
            let remaining = source.compressed ? budget - consumed : min(budget - consumed, Int(source.fingerprint.size - checkpoint.offset))
            if remaining <= 0 { break }
            let count: Int
            if let compressed { count = Int(gzread(compressed, &buffer, UInt32(min(buffer.count, remaining)))) }
            else { count = Darwin.read(fd, &buffer, min(buffer.count, remaining)) }
            guard count >= 0 else { cache.files[source.key] = checkpoint; throw ReadFailure("A log read failed.") }
            if count == 0 { break }
            buffer.withUnsafeBytes { bytes in
                consume(UnsafeRawBufferPointer(rebasing: bytes[..<count]), checkpoint: &checkpoint, source: source.key)
            }
            checkpoint.offset += Int64(count)
            consumed += count
            // Match IDs remain stable while memory stays bounded during a cold import.
            if cache.events.count > 40_000 { cache.events.removeFirst(cache.events.count - 20_000); cache.omittedOlderRows = true; rebuildIndices() }
        }
        if let compressed, gzeof(compressed) == 0 {
            checkpoint.issue = "Compressed host history \(source.url.path) exceeded its \(budget)-byte import budget or is incomplete. Some records were not imported."
        }
        if !source.compressed, checkpoint.offset > 0 {
            let count = min(128, Int(checkpoint.offset))
            var anchor = Data(count: count)
            let read = anchor.withUnsafeMutableBytes { pread(fd, $0.baseAddress, count, off_t(checkpoint.offset - Int64(count))) }
            if read == count { checkpoint.anchor = anchor }
        }
        checkpoint.complete = true
        if source.compressed, let previousSource = reuseSource, !discoveredKeys.contains(previousSource) { removeSource(previousSource) }
        cache.files[source.key] = checkpoint
        dirty = true
        if let warning = checkpoint.issue { issues.append(warning) }
    }

    private func consume(_ bytes: UnsafeRawBufferPointer, checkpoint: inout HistoryCheckpoint, source: String) {
        // Most host logs contain millions of clean paths. Search rare markers in C
        // rather than allocating Strings or running a Swift loop for every line.
        var data = Data()
        var baseOffset = checkpoint.offset - Int64(checkpoint.droppingLongLine ? 0 : checkpoint.pending.count)
        if !checkpoint.droppingLongLine { data.append(checkpoint.pending) }
        checkpoint.pending.removeAll(keepingCapacity: true)
        data.append(bytes.bindMemory(to: UInt8.self).baseAddress!, count: bytes.count)
        if checkpoint.droppingLongLine {
            guard let newline = data.firstIndex(of: 10) else { return }
            baseOffset += Int64(newline + 1)
            data = Data(data.suffix(from: newline + 1))
            checkpoint.droppingLongLine = false
        }
        guard let lastNewline = data.lastIndex(of: 10) else {
            if data.count <= maximumLineBytes { checkpoint.pending = data }
            else { checkpoint.droppingLongLine = true; checkpoint.issue = "Host history skipped a log line over 1 MiB." }
            return
        }
        let completeCount = lastNewline + 1
        let tail = data.count - completeCount
        if tail <= maximumLineBytes { checkpoint.pending = Data(data.suffix(tail)) }
        else { checkpoint.droppingLongLine = true; checkpoint.issue = "Host history skipped a log line over 1 MiB." }
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            let needles: [StaticString] = ["Scan started: ", " FOUND", ": moved to '"]
            var lines = Set<Int>()
            for needle in needles {
                var offset = 0
                while offset < completeCount, let match = memmem(base.advanced(by: offset), completeCount - offset, needle.utf8Start, needle.utf8CodeUnitCount) {
                    let position = base.distance(to: UnsafeRawPointer(match))
                    guard let endPointer = memchr(base.advanced(by: position), 10, completeCount - position) else { break }
                    let end = base.distance(to: UnsafeRawPointer(endPointer))
                    var start = position
                    while start > 0, position - start <= maximumLineBytes, raw[start - 1] != 10 { start -= 1 }
                    if end - start <= maximumLineBytes { lines.insert(start) }
                    else { checkpoint.issue = "Host history skipped a log line over 1 MiB." }
                    offset = end + 1
                }
            }
            for start in lines.sorted() {
                guard let newline = memchr(base.advanced(by: start), 10, completeCount - start) else { continue }
                let length = base.advanced(by: start).distance(to: UnsafeRawPointer(newline))
                parse(UnsafeRawBufferPointer(start: base.advanced(by: start), count: length), date: &checkpoint.date, source: source, offset: baseOffset + Int64(start))
            }
        }
    }

    private func parse(_ raw: UnsafeRawBufferPointer, date: inout String, source: String, offset: Int64) {
        var bytes = raw
        if bytes.last == 13 { bytes = UnsafeRawBufferPointer(rebasing: bytes.dropLast()) }
        guard let base = bytes.baseAddress, let first = bytes.first else { return }
        if first == 83, bytes.count >= 14, memcmp(base, ("Scan started: " as StaticString).utf8Start, 14) == 0 {
            date = bytes.count <= 526 ? String(decoding: bytes.dropFirst(14), as: UTF8.self) : "Unrecorded (oversized scan header)"
            return
        }
        guard first == 47, (bytes.count >= 6 && memcmp(base.advanced(by: bytes.count - 6), (" FOUND" as StaticString).utf8Start, 6) == 0) || bytes.last == 39 else { return }
        let line = String(decoding: bytes, as: UTF8.self)
        let path: String, detail: String, moved: Bool
        if let split = line.range(of: ": moved to '", options: .backwards), line.hasSuffix("'") {
            path = String(line[..<split.lowerBound]); detail = String(line[split.upperBound...].dropLast()); moved = true
        } else if line.hasSuffix(" FOUND"), let split = line.range(of: ": ", options: .backwards) {
            path = String(line[..<split.lowerBound]); detail = String(line[split.upperBound...].dropLast(6)); moved = false
        } else { return }
        guard !path.utf8.contains(0), !detail.utf8.contains(0) else { return }
        guard path.utf8.count <= 4096, detail.utf8.count <= 8192 else { issues.append("Host history skipped an oversized path or signature record."); return }
        let candidate = HostEvent(id: cache.nextID, path: path, detail: detail, scanDate: date, moved: moved)
        let key = HistoryEventKey(candidate, source: source, offset: offset)
        let reusable = reuseSource.flatMap { indices[HistoryEventKey(candidate, source: $0, offset: offset)] }
        if let index = indices[key] ?? reusable {
            indices[key] = index
            if !cache.events[index].sources.contains(source) {
                cache.events[index].sources.append(source)
                if cache.events[index].sources.count > 8 { cache.events[index].sources.removeFirst() }
            }
        } else {
            guard cache.nextID < Int.max else { return }
            indices[key] = cache.events.count
            cache.events.append(HistoryCachedEvent(event: candidate, sources: [source], offset: offset))
            cache.nextID += 1
        }
    }

    private func removeSource(_ source: String) {
        for index in cache.events.indices { cache.events[index].sources.removeAll { $0 == source } }
        cache.events.removeAll { $0.sources.isEmpty }
        rebuildIndices()
    }
    private func rebuildIndices() {
        indices.removeAll(keepingCapacity: true)
        for (index, row) in cache.events.enumerated() {
            for source in row.sources { indices[HistoryEventKey(row.event, source: source, offset: row.offset)] = index }
        }
    }
    private func readCache() {
        let fd = open(cacheURL.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard fd >= 0 else { return }
        defer { Darwin.close(fd) }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(), info.st_mode & 0o077 == 0, info.st_size <= maximumCacheBytes else {
            issues.append("Host history cache has unsafe permissions or exceeds its size limit; rebuilding it."); return
        }
        do {
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: false)
            let data = try handle.readToEnd() ?? Data()
            let loaded = try PropertyListDecoder().decode(HistoryCache.self, from: data)
            guard loaded.version == 2, loaded.events.count <= 40_000, loaded.files.count <= 512,
                  loaded.nextID >= 0, loaded.events.allSatisfy({ $0.event.id >= 0 && $0.event.id < loaded.nextID }),
                  loaded.files.values.allSatisfy({ $0.offset >= 0 && $0.pending.count <= maximumLineBytes && $0.anchor.count <= 128 }) else { throw ReadFailure("Invalid cache checkpoint.") }
            cache = loaded
        } catch { issues.append("Host history cache was unreadable; rebuilding it from the logs.") }
    }
    private func writeCache() {
        do {
            let encoder = PropertyListEncoder(); encoder.outputFormat = .binary
            let data = try encoder.encode(cache)
            guard data.count <= maximumCacheBytes else { throw ReadFailure("The cache exceeded its 32 MiB limit.") }
            if manager.fileExists(atPath: cacheURL.path) {
                var info = stat()
                guard lstat(cacheURL.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw ReadFailure("The cache is not a regular file.") }
            }
            try data.write(to: cacheURL, options: .atomic)
            try manager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: cacheURL.path)
        } catch { issues.append("Could not persist host history cache: " + error.localizedDescription) }
    }
    private struct ReadFailure: LocalizedError {
        var message: String
        init(_ message: String) { self.message = message }
        var errorDescription: String? { message }
    }
}

struct HostHistorySection<Current: View>: View {
    let moved: Bool
    let history: HostHistory?
    @Bindable var state: AppState
    var onRefresh: (() -> Void)? = nil
    @ViewBuilder var current: Current
    @State private var showHost = false
    @State private var search = ""
    @State private var selection: Int?
    @State private var pendingRelease: HostEvent?
    @State private var releasing = false
    @State private var releasedIDs = Set<Int>()
    private var rows: [HostEvent] {
        history?.events.filter { $0.moved == moved && (search.isEmpty || $0.path.localizedCaseInsensitiveContains(search) || $0.detail.localizedCaseInsensitiveContains(search)) } ?? []
    }
    private var selected: HostEvent? { rows.first { $0.id == selection } }
    var body: some View {
        VStack(spacing: 12) {
            Picker("Record source", selection: $showHost) {
                Text(moved ? "Managed vault" : "App scans").tag(false)
                Text("Host history").tag(true)
            }.pickerStyle(.segmented).frame(maxWidth: 340).padding(.horizontal, 20)
            if !showHost { current }
            else if let history {
                VStack(alignment: .leading, spacing: 12) {
                    VStack(spacing: 0) {
                        RecordToolbar(title: moved ? "Historical quarantine moves" : "Host detection records", count: rows.count, search: $search, prompt: moved ? "Search original or stored path" : "Search path or signature") {
                            if moved {
                                Button("Release…", systemImage: "arrow.uturn.backward") { pendingRelease = selected }
                                    .buttonStyle(ClamActionStyle(primary: false))
                                    .disabled(selected == nil || releasing || selected.map { releasedIDs.contains($0.id) } == true)
                            }
                        }
                        if rows.isEmpty {
                            ClamEmptyState(title: search.isEmpty ? "No host records found." : "No matching host records.", detail: "These records are separate from app scans and the managed quarantine inventory.", symbol: moved ? "archivebox" : "doc.text.magnifyingglass")
                        } else {
                            WideTable(minimumWidth: 950) {
                                Table(rows, selection: $selection) {
                                    TableColumn("Scan started") { Text($0.scanDate).padding(.vertical, 7) }.width(160)
                                    TableColumn(moved ? "Recorded stored path" : "Recorded signature") { Text($0.detail).help($0.detail) }.width(min: 250, ideal: 350)
                                    TableColumn("Original path") { Text($0.path).help($0.path) }.width(min: 300, ideal: 400)
                                    TableColumn("Record status") { Text($0.moved ? (releasedIDs.contains($0.id) ? "Released this session" : "Historical move") : "Historical finding") }.width(150)
                                }.tableStyle(.inset(alternatesRowBackgrounds: true)).accessibilityLabel(moved ? "Host quarantine move records" : "Host detection records")
                                    .accessibilityHint("Select a record to inspect its source, paths, and evidence")
                            }
                        }
                    }.frame(maxWidth: .infinity, maxHeight: .infinity)
                    Text("Host logs are historical observations, not the managed vault inventory or a current scan. A move record alone does not prove that its stored file still exists.").font(.system(size: 11)).foregroundStyle(.secondary)
                    ForEach(history.issues, id: \.self) { Text($0).font(.system(size: 11)).foregroundStyle(.secondary).textSelection(.enabled) }
                }.padding(.horizontal, 32).padding(.bottom, 32)
            } else {
                RecordSkeleton(label: "Loading host history").padding(.horizontal, 32).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            }
        }
        .onChange(of: search) { _, _ in selection = nil }
        .onChange(of: showHost) { _, _ in selection = nil }
        .recordDetails(isPresented: showHost && selected != nil) {
            if let event = selected {
                FileDetailsView(evidence: evidence(event), onClose: { selection = nil },
                                onRelease: moved && !releasedIDs.contains(event.id) ? { pendingRelease = event } : nil,
                                onAddException: { addExactFileException(event.path, state: state) }, actionsEnabled: !releasing && !state.isMutating)
                    .id("host-\(moved)-\(event.id)")
            }
        }
        .alert("Release this recorded file?", isPresented: Binding(get: { pendingRelease != nil }, set: { if !$0 { pendingRelease = nil } }), presenting: pendingRelease) { event in
            Button("Cancel", role: .cancel) { pendingRelease = nil }
            Button("Release", role: .destructive) { release(event); pendingRelease = nil }
        } message: { event in Text(evidence(event).releaseSummary) }
    }
    private func evidence(_ event: HostEvent) -> FileEvidence {
        let signature = event.moved ? history?.events.first(where: { !$0.moved && $0.path == event.path && $0.scanDate == event.scanDate })?.detail : event.detail
        return FileEvidence(id: "host-\(event.moved)-\(event.id)", source: event.moved ? "Host quarantine move log" : "Host detection log",
                            originalPath: event.path, storedPath: event.moved ? event.detail : nil, signature: signature,
                            recordedAt: event.scanDate,
                            limitations: "Imported host logs do not provide a verified hash or a current malware verdict. A matching signature is associated by recorded original path and scan time.")
    }
    private func release(_ event: HostEvent) {
        guard !releasing else { return }
        releasing = true
        Task { @MainActor in
            defer { releasing = false }
            do {
                try await LegacyRelease.release(event: event)
                releasedIDs.insert(event.id)
                state.operationMessage = "Released to \(event.path). The historical move record is retained."
                onRefresh?()
            } catch { state.errorMessage = "Could not release the recorded file: \(error.localizedDescription)" }
        }
    }
}
