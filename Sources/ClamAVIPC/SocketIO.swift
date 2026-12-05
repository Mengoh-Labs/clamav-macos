import Darwin
import Foundation

/// Blocking socket work always runs on a Dispatch worker, never a Swift actor executor.
enum SocketIO {
    static let requestLimit = 1_048_576
    static let responseLimit = 32 * 1_048_576

    static func perform<T: Sendable>(_ work: @escaping @Sendable () throws -> T) async throws -> T {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                do { continuation.resume(returning: try work()) }
                catch { continuation.resume(throwing: error) }
            }
        }
    }
    static func systemError(_ operation: String) -> IPCError { .unavailable("\(operation): \(String(cString: strerror(errno)))") }
    static func authorized(peerUID: uid_t, expectedUID: uid_t) -> Bool { peerUID == expectedUID }
    static func checkPeer(_ fd: Int32, expectedUID: uid_t) throws {
        var uid: uid_t = 0, gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, authorized(peerUID: uid, expectedUID: expectedUID) else {
            throw IPCError.invalid("The service socket peer does not belong to the current user.")
        }
    }
    static func configure(_ fd: Int32) throws {
        // macOS rejects setsockopt after the peer closes, even when unread
        // bytes remain. Frame deadlines use poll and nonblocking I/O instead.
        guard fcntl(fd, F_SETFD, FD_CLOEXEC) >= 0 else { throw systemError("Configure service descriptor") }
    }
    static func address(_ path: String) throws -> sockaddr_un {
        let bytes = Array(path.utf8)
        var address = sockaddr_un()
        guard path.hasPrefix("/"), !bytes.contains(0), bytes.count < MemoryLayout.size(ofValue: address.sun_path) else {
            throw IPCError.invalid("Service socket path must be absolute, contain no NUL, and fit a Unix socket address.")
        }
        address.sun_family = sa_family_t(AF_UNIX)
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &address.sun_path) { target in
            target.initializeMemory(as: UInt8.self, repeating: 0)
            target.copyBytes(from: bytes)
        }
        return address
    }
    static func connect(path: String, uid: uid_t, timeout: Int) throws -> Int32 {
        try validateSocket(path, uid: uid)
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw systemError("Create socket") }
        do {
            try configure(fd)
            let flags = fcntl(fd, F_GETFL)
            guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) >= 0 else { throw systemError("Configure nonblocking connection") }
            var address = try address(path)
            let result = withUnsafePointer(to: &address) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
            }
            if result != 0 {
                guard errno == EINPROGRESS || errno == EAGAIN else { throw systemError("Connect to ClamAV service") }
                try waitReady(fd: fd, events: Int16(POLLOUT), deadline: ProcessInfo.processInfo.systemUptime + Double(timeout))
                var socketError: Int32 = 0
                var size = socklen_t(MemoryLayout.size(ofValue: socketError))
                guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &size) == 0, socketError == 0 else {
                    throw IPCError.unavailable("Connect to ClamAV service: \(String(cString: strerror(socketError)))")
                }
            }
            try checkPeer(fd, expectedUID: uid)
            return fd
        } catch { Darwin.close(fd); throw error }
    }
    static func validateSocket(_ path: String, uid: uid_t) throws {
        try validateDirectory(URL(fileURLWithPath: path).deletingLastPathComponent(), uid: uid)
        var info = stat()
        guard lstat(path, &info) == 0, info.st_mode & S_IFMT == S_IFSOCK,
              info.st_uid == uid, info.st_mode & 0o077 == 0 else {
            throw IPCError.unavailable("The private ClamAV service socket is unavailable or has unsafe permissions.")
        }
    }
    static func validateDirectory(_ directory: URL, uid: uid_t) throws {
        try rejectSymlinks(directory.path)
        var info = stat()
        guard lstat(directory.path, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == uid, info.st_mode & 0o077 == 0 else {
            throw IPCError.invalid("The socket directory must belong to this user and have permissions 0700.")
        }
    }
    static func rejectSymlinks(_ path: String) throws {
        guard path.hasPrefix("/"), !path.utf8.contains(0) else { throw IPCError.invalid("Expected an absolute path without NUL.") }
        var current = ""
        for part in path.split(separator: "/") {
            guard part != ".", part != ".." else { throw IPCError.invalid("Relative path components are not allowed.") }
            current += "/" + part
            var info = stat()
            guard lstat(current, &info) == 0, info.st_mode & S_IFMT != S_IFLNK else { throw IPCError.invalid("Missing or symbolic-link path component: \(current)") }
        }
    }
    static func writeFrame(_ data: Data, fd: Int32, limit: Int, timeout: TimeInterval = 60) throws {
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        guard !data.isEmpty, data.count <= limit else { throw IPCError.invalid("IPC frame exceeds the allowed size.") }
        var length = UInt32(data.count).bigEndian
        var frame = withUnsafeBytes(of: &length) { Data($0) }
        frame.append(data)
        try frame.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                try waitReady(fd: fd, events: Int16(POLLOUT), deadline: deadline)
                let count = Darwin.send(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset, MSG_DONTWAIT | MSG_NOSIGNAL)
                if count < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) { continue }
                guard count > 0 else { throw systemError("Write service frame") }
                offset += count
            }
        }
    }
    static func readFrame(fd: Int32, limit: Int, timeout: TimeInterval = 60) throws -> Data {
        let deadline = ProcessInfo.processInfo.systemUptime + timeout
        let header = try readExactly(fd: fd, count: 4, deadline: deadline)
        let size = header.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        guard size > 0, size <= limit else { throw IPCError.invalid("Invalid or oversized IPC frame.") }
        return try readExactly(fd: fd, count: Int(size), deadline: deadline)
    }
    private static func waitReady(fd: Int32, events: Int16, deadline: TimeInterval) throws {
        while true {
            let remaining = deadline - ProcessInfo.processInfo.systemUptime
            guard remaining > 0 else { throw IPCError.unavailable("The service frame deadline expired.") }
            var descriptor = pollfd(fd: fd, events: events, revents: 0)
            let milliseconds = Int32(min(Double(Int32.max), max(1, (remaining * 1_000).rounded(.up))))
            let result = Darwin.poll(&descriptor, 1, milliseconds)
            if result < 0 && errno == EINTR { continue }
            guard result >= 0 else { throw systemError("Poll service connection") }
            if result == 0 { continue }
            guard descriptor.revents & Int16(POLLNVAL) == 0 else { throw IPCError.unavailable("The service descriptor is no longer valid.") }
            // POLLHUP can accompany buffered response bytes. Let recv drain them.
            if descriptor.revents & (events | Int16(POLLHUP) | Int16(POLLERR)) != 0 { return }
        }
    }
    private static func readExactly(fd: Int32, count: Int, deadline: TimeInterval) throws -> Data {
        var data = Data(count: count)
        try data.withUnsafeMutableBytes { bytes in
            var offset = 0
            while offset < count {
                try waitReady(fd: fd, events: Int16(POLLIN), deadline: deadline)
                let received = Darwin.recv(fd, bytes.baseAddress!.advanced(by: offset), count - offset, MSG_DONTWAIT)
                if received < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) { continue }
                guard received > 0 else { throw IPCError.unavailable("The service connection closed or timed out before a complete response.") }
                offset += received
            }
        }
        return data
    }
}
