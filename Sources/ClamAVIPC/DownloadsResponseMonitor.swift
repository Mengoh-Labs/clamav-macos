import ClamAVCore
import Darwin
import Foundation

/// Compares regular-file metadata in Downloads. Two observations let in-progress
/// downloads settle. Existing files at enable/start time form the baseline.
actor DownloadsResponseMonitor {
    private struct Stamp: Equatable {
        let device: dev_t
        let inode: ino_t
        let size: off_t
        let seconds: Int
        let nanos: Int
    }
    private let directory: URL
    private var baseline: [String: Stamp]?
    private var pending: [String: Stamp] = [:]
    private(set) var status = "Downloads monitoring is off."

    init(directory: URL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Downloads")) {
        self.directory = directory
    }

    func run(service: AntivirusService, respond: @Sendable (String) async throws -> MalwareResponse) async {
        while !Task.isCancelled {
            let snapshot = await service.snapshot()
            if snapshot.settings.watchDownloads == true {
                do {
                    let paths = try poll()
                    if snapshot.engine.available {
                        for path in paths.prefix(12) {
                            guard !Task.isCancelled, await service.snapshot().settings.watchDownloads == true else { break }
                            do {
                                let result = try await respond(path)
                                if result.outcome == "response_failed" || result.outcome == "incomplete" {
                                    status = "Last response " + result.outcome + " for " + path
                                }
                                pending.removeValue(forKey: path)
                            } catch {
                                status = "Response pending: " + error.localizedDescription
                                break
                            }
                        }
                    } else { status = "Waiting for the scanning engine." }
                } catch { status = "Downloads monitoring interrupted: " + error.localizedDescription }
            } else {
                baseline = nil
                pending.removeAll()
                status = "Downloads monitoring is off."
            }
            do { try await Task.sleep(for: .seconds(5)) } catch { return }
        }
    }

    func poll() throws -> [String] {
        var root = stat()
        guard lstat(directory.path, &root) == 0, root.st_mode & S_IFMT == S_IFDIR else {
            throw IPCError.unavailable("Downloads is unavailable or is a symbolic link.")
        }
        var enumerationError: Error?
        guard let entries = FileManager.default.enumerator(at: directory, includingPropertiesForKeys: nil,
                options: [.skipsSubdirectoryDescendants], errorHandler: { _, error in enumerationError = error; return false }) else {
            throw IPCError.unavailable("Could not read Downloads.")
        }
        var current: [String: Stamp] = [:]
        var count = 0
        for case let url as URL in entries {
            count += 1
            guard count <= 5000 else { throw IPCError.unavailable("Downloads exceeds the 5,000-entry monitoring limit.") }
            var info = stat()
            guard lstat(url.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { continue }
            current[url.path] = Stamp(device: info.st_dev, inode: info.st_ino, size: info.st_size,
                                      seconds: info.st_mtimespec.tv_sec, nanos: info.st_mtimespec.tv_nsec)
        }
        if let enumerationError { throw enumerationError }
        defer { baseline = current }
        status = "Watching new and changed files directly in Downloads every five seconds."
        guard let previous = baseline else { return [] }
        pending = pending.filter { current[$0.key] != nil }
        var ready = [String]()
        for (path, stamp) in current {
            if previous[path] != stamp { pending[path] = stamp }
            else if pending[path] == stamp { ready.append(path) }
        }
        return ready.sorted()
    }
}
