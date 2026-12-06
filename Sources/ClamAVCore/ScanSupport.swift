import Foundation
import CryptoKit
import Darwin

public enum AntivirusError: LocalizedError, Sendable {
    case unavailable(String), unsafePath(String), invalidState(String), busy, cancelled
    public var errorDescription: String? {
        switch self {
        case .unavailable(let s), .unsafePath(let s), .invalidState(let s): s
        case .busy: "Another scan or definition update is already running."
        case .cancelled: "Scan cancelled."
        }
    }
}

enum ClamOutputParser {
    static func isCoverageLimit(_ signature: String) -> Bool { signature.lowercased().hasPrefix("heuristics.limits.") }
    static func kind(_ signature: String) -> FindingKind {
        let value = signature.lowercased()
        if value.contains("eicar") { return .testSignature }
        if value.hasPrefix("heuristics.") { return .heuristic }
        if value.hasPrefix("pua.") { return .potentiallyUnwanted }
        return .malware
    }
    static func findings(output: String, path: String) -> [ScanFinding] {
        // A single-file process retains the known path, including colons and LF.
        let prefix = path + ": "
        var seen = Set<String>()
        return output.components(separatedBy: prefix).dropFirst().compactMap { part in
            guard let end = part.range(of: " FOUND"),
                  !part[..<end.lowerBound].contains("\n") else { return nil }
            let signature = String(part[..<end.lowerBound])
            guard !signature.isEmpty, seen.insert(signature).inserted else { return nil }
            return ScanFinding(path: path, signature: signature, kind: kind(signature))
        }
    }
}

enum PathPolicy {
    static func normalized(_ path: String) -> String {
        // Foundation standardization rewrites /private/var to symlinked /var on macOS.
        // Normalize lexical components only; symlink handling must remain explicit.
        var parts: [Substring] = []
        for part in path.split(separator: "/") {
            if part == "." { continue }
            if part == ".." { if !parts.isEmpty { parts.removeLast() } }
            else { parts.append(part) }
        }
        return "/" + parts.joined(separator: "/")
    }
    static func isExcluded(_ path: String, exclusions: [PathExclusion]) -> Bool {
        let path = normalized(path)
        return exclusions.contains {
            let excluded = normalized($0.path)
            return path == excluded || ($0.isDirectory && path.hasPrefix(excluded == "/" ? "/" : excluded + "/"))
        }
    }
    static func firstSymlink(in path: String) throws -> String? {
        guard path.hasPrefix("/"), !path.utf8.contains(0) else { throw AntivirusError.unsafePath("An absolute path without NUL is required.") }
        var current = ""
        for component in normalized(path).split(separator: "/") {
            current += "/" + component
            var info = stat()
            guard lstat(current, &info) == 0 else { throw AntivirusError.unsafePath("Cannot inspect \(current): \(String(cString: strerror(errno)))") }
            if info.st_mode & S_IFMT == S_IFLNK { return current }
        }
        return nil
    }
    static func noSymlinks(_ path: String) throws {
        if let link = try firstSymlink(in: path) { throw AntivirusError.unsafePath("Symbolic links are not followed: \(link)") }
    }
    struct Identity: Hashable, Sendable {
        var device: dev_t
        var inode: ino_t
        init(_ info: stat) { device = info.st_dev; inode = info.st_ino }
    }
    struct RootFullScanTopology: Sendable {
        var dataDevice: dev_t?
        var rawDataRoot: Identity?
    }
    static func rootFullScanTopology(kind: ScanKind, roots: Set<String>) -> RootFullScanTopology {
        guard kind == .full, roots.contains("/") else { return .init() }
        var data = stat()
        guard lstat("/System/Volumes/Data", &data) == 0, data.st_mode & S_IFMT == S_IFDIR else { return .init() }
        // Some APFS releases share st_dev across the volume group; others expose
        // the Data volume separately. Permit this exact known volume either way.
        return .init(dataDevice: data.st_dev, rawDataRoot: Identity(data))
    }
    static func shouldSkipMountedFilesystem(kind: ScanKind, rootDevice: dev_t?, candidateDevice: dev_t, systemDataDevice: dev_t? = nil) -> Bool {
        kind == .full && rootDevice.map { $0 != candidateDevice } == true && systemDataDevice != candidateDevice
    }
    static func isKnownSystemMount(_ path: String) -> Bool {
        let path = normalized(path)
        let auxiliary: Set<String> = [
            "/System/Volumes/VM", "/System/Volumes/Preboot", "/System/Volumes/Update",
            "/System/Volumes/xarts", "/System/Volumes/iSCPreboot", "/System/Volumes/Hardware",
            "/System/Volumes/Recovery", "/System/Volumes/BaseSystem", "/System/Volumes/FieldService",
            "/System/Volumes/FieldServiceDiagnostic", "/System/Volumes/FieldServiceRepair",
            "/System/Volumes/Update/mnt1", "/System/Volumes/Update/SFR/mnt1"
        ]
        guard path == "/dev" || path == "/home" || path == "/net" || auxiliary.contains(path) else { return false }
        var filesystem = statfs()
        guard statfs(path, &filesystem) == 0 else { return false }
        let type = withUnsafeBytes(of: &filesystem.f_fstypename) { String(cString: $0.baseAddress!.assumingMemoryBound(to: CChar.self)) }
        let mountedAt = withUnsafeBytes(of: &filesystem.f_mntonname) { String(cString: $0.baseAddress!.assumingMemoryBound(to: CChar.self)) }
        let mount = normalized(mountedAt)
        if path == "/dev" { return type == "devfs" && mount == "/dev" }
        if path == "/home" || path == "/net" {
            return type == "autofs" && (mount == path || mount == "/System/Volumes/Data" + path)
        }
        // Exact, locally mounted OS auxiliary locations only. Data and arbitrary
        // /System/Volumes children are intentionally not covered by this list.
        return auxiliary.contains(path) && mount == path && ["apfs", "hfs"].contains(type) && filesystem.f_flags & UInt32(MNT_LOCAL) != 0
    }
    static func fullScanStackOrder(parent: String, children: [String], homeDirectory: String) -> [String] {
        let parent = normalized(parent), home = normalized(homeDirectory)
        func priority(_ path: String) -> Int {
            let path = normalized(path)
            if parent == "/" {
                let order = ["/Users": 0, "/Applications": 10, "/Library": 20, "/opt": 30, "/private": 40, "/usr": 50, "/System": 100]
                return order[path] ?? 80
            }
            if parent == "/Users" { return path == home ? 0 : (URL(fileURLWithPath: path).lastPathComponent == "Shared" ? 20 : 10) }
            if parent == home {
                let name = URL(fileURLWithPath: path).lastPathComponent
                return ["Downloads": 0, "Documents": 1, "Desktop": 2, "Library": 100][name] ?? 20
            }
            if parent == "/usr" { return path == "/usr/local" ? 0 : 100 }
            return 50
        }
        // The traversal pops the last entry. Reverse priority and lexical order
        // make user-data roots deterministic and earlier than sealed OS trees.
        return children.sorted {
            let lhs = priority($0), rhs = priority($1)
            return lhs == rhs ? $0 > $1 : lhs > rhs
        }
    }
    static func contextualScanError(_ error: any Error, path: String) -> String {
        let message = error.localizedDescription
        return message.hasPrefix(path + ":") ? message : path + ": " + message
    }
    static func isWithinProtectedState(_ path: String, directory: String) throws -> Bool {
        var protected = stat()
        guard lstat(directory, &protected) == 0 else { throw AntivirusError.unsafePath("Cannot identify protected application state.") }
        var candidate = normalized(path)
        while true {
            var info = stat()
            // stat resolves APFS case aliases and firmlinks. The scan's separate
            // noSymlinks check still rejects symbolic-link traversal.
            if stat(candidate, &info) == 0, info.st_dev == protected.st_dev, info.st_ino == protected.st_ino { return true }
            if candidate == "/" { return false }
            candidate = URL(fileURLWithPath: candidate).deletingLastPathComponent().path
        }
    }
    static func requireEmptyACL(_ path: String) throws {
        let stored = acl_get_file(path, ACL_TYPE_EXTENDED)
        if stored == nil, errno == ENOENT {
            var info = stat()
            guard lstat(path, &info) == 0 else { throw AntivirusError.unsafePath("Private storage disappeared during ACL validation.") }
            return // macOS reports ENOENT when an existing inode has no extended ACL.
        }
        guard let acl = stored else { throw AntivirusError.unsafePath("Cannot validate private storage ACLs.") }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        var size = 0
        guard let text = acl_to_text(acl, &size) else { throw AntivirusError.unsafePath("Cannot validate private storage ACLs.") }
        defer { acl_free(text) }
        guard String(cString: text).trimmingCharacters(in: .whitespacesAndNewlines) == "!#acl 1" else {
            throw AntivirusError.unsafePath("Private storage has extended ACL entries. Use a private directory without inherited access grants.")
        }
    }
    static func regularFile(_ path: String) throws -> Int32 {
        try noSymlinks(path)
        let fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { throw AntivirusError.unsafePath("Cannot open \(path): \(String(cString: strerror(errno)))") }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else {
            close(fd); throw AntivirusError.unsafePath("Only regular files are supported: \(path)")
        }
        return fd
    }
    static func hash(fd: Int32) throws -> String {
        guard lseek(fd, 0, SEEK_SET) >= 0 else { throw AntivirusError.unsafePath("Cannot seek file.") }
        var hash = SHA256()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = read(fd, &buffer, buffer.count)
            guard count >= 0 else { throw AntivirusError.unsafePath("Cannot read file: \(String(cString: strerror(errno)))") }
            if count == 0 { break }
            hash.update(data: Data(buffer.prefix(count)))
        }
        return hash.finalize().map { String(format: "%02x", $0) }.joined()
    }
}

final class CancellationHandle: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false
    private var process: Process?
    private var socketFD: Int32 = -1
    var isCancelled: Bool { lock.withLock { cancelled } }
    func attach(_ process: Process) {
        lock.withLock { self.process = process; if cancelled && process.isRunning { process.terminate() } }
    }
    func attach(socket: Int32) { lock.withLock { socketFD = socket; if cancelled { shutdown(socket, SHUT_RDWR) } } }
    func detachSocket() { lock.withLock { socketFD = -1 } }
    func cancel() {
        lock.withLock {
            cancelled = true
            if let process, process.isRunning { process.terminate() }
            if socketFD >= 0 { shutdown(socketFD, SHUT_RDWR) }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 2) { [self] in
            lock.withLock { if let process, process.isRunning { kill(process.processIdentifier, SIGKILL) } }
        }
    }
}

struct ProcessResult: Sendable { var status: Int32; var output: String; var resourceFailure: String? = nil }
private final class ProcessLimits: @unchecked Sendable {
    private let process: Process
    private let lock = NSLock()
    private var reason: String?
    init(process: Process) { self.process = process }
    var failure: String? { lock.withLock { reason } }
    func stop(reason: String) {
        let first = lock.withLock {
            guard self.reason == nil else { return false }
            self.reason = reason
            if process.isRunning { process.terminate() }
            return true
        }
        guard first else { return }
        DispatchQueue.global().asyncAfter(deadline: .now() + 2) { [self] in
            if process.isRunning { kill(process.processIdentifier, SIGKILL) }
        }
    }
}
enum ScannerProcess {
    static func run(executable: URL, arguments: [String], cancellation: CancellationHandle, timeout: TimeInterval = 300, progress: @escaping @Sendable (String) -> Void = { _ in }) async throws -> ProcessResult {
        try await withTaskCancellationHandler {
            try await Task.detached(priority: .utility) {
                if cancellation.isCancelled { throw AntivirusError.cancelled }
                let process = Process(), pipe = Pipe()
                process.executableURL = executable
                process.environment = try RuntimeEnvironment.environment(for: executable)
                process.arguments = arguments
                process.standardOutput = pipe
                process.standardError = pipe
                process.standardInput = FileHandle.nullDevice
                try process.run()
                cancellation.attach(process)
                let limits = ProcessLimits(process: process)
                let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
                timer.schedule(deadline: .now() + max(0.01, timeout))
                timer.setEventHandler { limits.stop(reason: "Process exceeded its \(timeout)-second execution limit.") }
                timer.resume()
                defer { timer.cancel() }
                var data = Data()
                while let chunk = try pipe.fileHandleForReading.read(upToCount: 16 * 1024), !chunk.isEmpty {
                    progress(String(decoding: chunk, as: UTF8.self))
                    if data.count + chunk.count <= 2 * 1024 * 1024 { data.append(chunk) }
                    else { limits.stop(reason: "Process output exceeded the 2 MiB safety limit; coverage is incomplete.") }
                }
                process.waitUntilExit()
                return ProcessResult(status: process.terminationStatus, output: String(decoding: data, as: UTF8.self), resourceFailure: limits.failure)
            }.value
        } onCancel: { cancellation.cancel() }
    }
}

struct StreamResult: Sendable { var signature: String?; var sha256: String }
enum ClamdClient {
    static func version(socketPath: String, expectedPID: pid_t? = nil) async throws -> String {
        try await Task.detached(priority: .utility) {
            let fd = socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else { throw AntivirusError.unavailable("Cannot create scanner socket.") }
            defer { close(fd) }
            var address = sockaddr_un()
            address.sun_family = sa_family_t(AF_UNIX)
            let bytes = Array(socketPath.utf8) + [0]
            guard bytes.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw AntivirusError.unavailable("Scanner socket path is too long.") }
            withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
            var timeout = timeval(tv_sec: 2, tv_usec: 0), noPipe: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noPipe, socklen_t(MemoryLayout<Int32>.size))
            let result = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
            }
            guard result == 0 else { throw AntivirusError.unavailable("ClamAV daemon is unavailable at " + socketPath) }
            try verifyPeer(fd, expectedPID: expectedPID)
            let command = Data("zVERSION\0".utf8)
            let sent = command.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, 0) }
            guard sent == command.count else { throw AntivirusError.unavailable("Cannot query daemon version.") }
            var response = Data(), buffer = [UInt8](repeating: 0, count: 1024)
            while !response.contains(0) {
                let count = recv(fd, &buffer, buffer.count, 0)
                guard count > 0, response.count + count <= 8_192 else { throw AntivirusError.unavailable("Invalid or timed-out daemon version response.") }
                response.append(contentsOf: buffer.prefix(count))
            }
            let version = String(decoding: response.prefix { $0 != 0 }, as: UTF8.self)
            guard version.hasPrefix("ClamAV ") else { throw AntivirusError.unavailable("Socket did not identify as ClamAV.") }
            return version
        }.value
    }
    private static func verifyPeer(_ fd: Int32, expectedPID: pid_t?) throws {
        var uid: uid_t = 0, gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, uid == geteuid() || uid == 0 else {
            throw AntivirusError.unavailable("Scanner socket peer is not owned by this user or root.")
        }
        if let expectedPID {
            var actualPID: pid_t = 0
            var size = socklen_t(MemoryLayout<pid_t>.size)
            guard expectedPID > 0, getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &actualPID, &size) == 0,
                  size == socklen_t(MemoryLayout<pid_t>.size), actualPID == expectedPID else {
                throw AntivirusError.unavailable("Scanner socket does not belong to the expected owned daemon PID.")
            }
        }
    }
    static func scan(path: String, socketPath: String, cancellation: CancellationHandle, expectedPID: pid_t? = nil) async throws -> StreamResult {
        try await withTaskCancellationHandler {
            try await Task.detached(priority: .utility) {
                let source = try PathPolicy.regularFile(path)
                defer { close(source) }
                let fd = socket(AF_UNIX, SOCK_STREAM, 0)
                guard fd >= 0 else { throw AntivirusError.unavailable("Cannot create scanner socket.") }
                cancellation.attach(socket: fd)
                defer { cancellation.detachSocket(); close(fd) }
                var address = sockaddr_un()
                address.sun_family = sa_family_t(AF_UNIX)
                let bytes = Array(socketPath.utf8) + [0]
                guard bytes.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw AntivirusError.unavailable("Scanner socket path is too long.") }
                withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
                var timeout = timeval(tv_sec: 30, tv_usec: 0), noPipe: Int32 = 1
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
                setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
                setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noPipe, socklen_t(MemoryLayout<Int32>.size))
                let connected = withUnsafePointer(to: &address) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
                }
                guard connected == 0 else { throw AntivirusError.unavailable("Cannot connect to clamd at \(socketPath): \(String(cString: strerror(errno))). Start the development daemon or install the signed service.") }
                try verifyPeer(fd, expectedPID: expectedPID)
                func sendAll(_ data: Data) throws {
                    try data.withUnsafeBytes { raw in
                        var offset = 0
                        while offset < raw.count {
                            if cancellation.isCancelled { throw AntivirusError.cancelled }
                            let sent = Darwin.send(fd, raw.baseAddress!.advanced(by: offset), raw.count - offset, 0)
                            guard sent > 0 else { throw AntivirusError.unavailable("Scanner stream write failed: \(String(cString: strerror(errno)))") }
                            offset += sent
                        }
                    }
                }
                try sendAll(Data("zINSTREAM\0".utf8))
                var hash = SHA256(), buffer = [UInt8](repeating: 0, count: 64 * 1024)
                while true {
                    if cancellation.isCancelled { throw AntivirusError.cancelled }
                    let count = read(source, &buffer, buffer.count)
                    guard count >= 0 else { throw AntivirusError.unsafePath("Cannot read \(path)") }
                    var length = UInt32(count).bigEndian
                    try sendAll(withUnsafeBytes(of: &length) { Data($0) })
                    if count == 0 { break }
                    let chunk = Data(buffer.prefix(count))
                    hash.update(data: chunk)
                    try sendAll(chunk)
                }
                var response = Data(), replyBuffer = [UInt8](repeating: 0, count: 4096)
                while !response.contains(0) {
                    if cancellation.isCancelled { throw AntivirusError.cancelled }
                    let received = recv(fd, &replyBuffer, replyBuffer.count, 0)
                    guard received > 0, response.count + received <= 64 * 1024 else { throw AntivirusError.unavailable("Scanner response was missing, too large, or timed out.") }
                    response.append(contentsOf: replyBuffer.prefix(received))
                }
                let reply = String(decoding: response.prefix { $0 != 0 }, as: UTF8.self)
                let signature: String?
                if reply == "stream: OK" { signature = nil }
                else if reply.hasPrefix("stream: "), reply.hasSuffix(" FOUND") { signature = String(reply.dropFirst(8).dropLast(6)) }
                else { throw AntivirusError.unavailable("ClamAV: \(reply)") }
                return StreamResult(signature: signature, sha256: hash.finalize().map { String(format: "%02x", $0) }.joined())
            }.value
        } onCancel: { cancellation.cancel() }
    }
}
