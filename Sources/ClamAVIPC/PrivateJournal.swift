import Darwin
import Foundation

/// Small per-user metadata, committed by rename only after its contents are synced.
enum PrivateJournal {
    static func read<Value: Decodable>(_ type: Value.Type, from url: URL) throws -> Value? {
        try SocketIO.validateDirectory(url.deletingLastPathComponent(), uid: geteuid())
        let fd = open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT { return nil }
            throw SocketIO.systemError("Open private journal")
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == geteuid(),
              info.st_nlink == 1, info.st_mode & 0o077 == 0, info.st_size <= 65_536 else { throw IPCError.invalid("Journal must be a private regular file within its size limit.") }
        let data = try handle.read(upToCount: 65_537) ?? Data()
        guard data.count <= 65_536 else { throw IPCError.invalid("Private journal is too large.") }
        return try JSONDecoder().decode(type, from: data)
    }
    static func write<Value: Encodable>(_ value: Value, to url: URL) throws {
        let directory = url.deletingLastPathComponent()
        try SocketIO.validateDirectory(directory, uid: geteuid())
        var existing = stat()
        if lstat(url.path, &existing) == 0 {
            guard existing.st_mode & S_IFMT == S_IFREG, existing.st_uid == geteuid(), existing.st_nlink == 1,
                  existing.st_mode & 0o077 == 0 else { throw IPCError.invalid("Refusing an unsafe private journal.") }
        } else if errno != ENOENT { throw SocketIO.systemError("Inspect private journal") }
        let data = try JSONEncoder().encode(value)
        guard data.count <= 65_536 else { throw IPCError.invalid("Private journal is too large.") }
        let temporary = directory.appendingPathComponent(".journal-\(UUID().uuidString).tmp")
        let fd = open(temporary.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw SocketIO.systemError("Create private journal") }
        defer { Darwin.close(fd); unlink(temporary.path) }
        try data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let written = Darwin.write(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                if written < 0 && errno == EINTR { continue }
                guard written > 0 else { throw SocketIO.systemError("Write private journal") }
                offset += written
            }
        }
        guard fsync(fd) == 0, rename(temporary.path, url.path) == 0 else { throw SocketIO.systemError("Commit private journal") }
        let parent = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parent >= 0 else { throw SocketIO.systemError("Open journal directory") }
        defer { Darwin.close(parent) }
        guard fsync(parent) == 0 else { throw SocketIO.systemError("Sync journal directory") }
    }
}
