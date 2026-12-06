import Darwin
import Foundation

enum LegacyRelease {
    private static let vaults = ["/opt/homebrew/var/lib/clamav/quarantine", "/usr/local/var/lib/clamav/quarantine"]

    static func release(event: HostEvent) async throws {
        try await Task.detached(priority: .userInitiated) {
            try move(event: event, allowedVaults: vaults)
        }.value
    }

    private static func refused(_ reason: String) -> NSError {
        NSError(domain: "ClamAV.Release", code: 1, userInfo: [NSLocalizedDescriptionKey: reason])
    }

    // Walk each component from a pinned directory, including the final parent.
    private static func directory(_ components: ArraySlice<Substring>) throws -> Int32 {
        var fd = open("/", O_DIRECTORY | O_RDONLY | O_CLOEXEC)
        guard fd >= 0 else { throw POSIXError(.EACCES) }
        for part in components {
            let next = openat(fd, String(part), O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC)
            let saved = errno
            close(fd)
            guard next >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: saved) ?? .EIO) }
            fd = next
        }
        return fd
    }

    static func move(event: HostEvent, allowedVaults: [String]) throws {
        let source = event.detail, target = event.path
        let paths = [source, target]
        guard event.moved, paths.allSatisfy({ path in
            path.hasPrefix("/") && !path.utf8.contains(0) && !path.contains("//") && !path.hasSuffix("/") &&
            !path.split(separator: "/").contains(where: { $0 == "." || $0 == ".." })
        }) else { throw refused("The move record has an invalid path.") }
        // macOS exposes these system-owned aliases for the corresponding /private directories.
        let targetParts = target.split(separator: "/")
        var destination = target
        if let first = targetParts.first, ["tmp", "var", "etc"].contains(String(first)),
           (try? FileManager.default.destinationOfSymbolicLink(atPath: "/" + first)) == "private/" + first {
            destination = "/private" + target
        }
        let src = source.split(separator: "/"), dst = destination.split(separator: "/")
        guard let name = src.last, let original = dst.last,
              allowedVaults.contains("/" + src.dropLast().joined(separator: "/")),
              !allowedVaults.contains(where: { target.hasPrefix($0 + "/") }) else {
            throw refused("The recorded file is outside a recognized ClamAV quarantine.")
        }
        let suffix = name.dropFirst(original.count)
        guard name == original || (name.hasPrefix(original) && suffix.first == "." && suffix.count >= 4 &&
            suffix.dropFirst().utf8.allSatisfy { (48...57).contains($0) }) else {
            throw refused("The quarantine filename does not match the recorded original.")
        }
        let from = try directory(src.dropLast())
        defer { close(from) }
        let to = try directory(dst.dropLast())
        defer { close(to) }
        var info = stat()
        guard fstat(from, &info) == 0, info.st_mode & 0o022 == 0,
              info.st_uid == getuid() || info.st_uid == 0 else { throw refused("The quarantine directory has unsafe ownership or permissions.") }
        guard fstatat(from, String(name), &info, AT_SYMLINK_NOFOLLOW) == 0 else { throw refused("The quarantined file is no longer available.") }
        guard info.st_mode & S_IFMT == S_IFREG, info.st_nlink == 1, info.st_uid == getuid() else {
            throw refused("Only a regular file owned by this account can be released.")
        }
        guard renameatx_np(from, String(name), to, String(original), UInt32(RENAME_EXCL)) == 0 else {
            let code = errno
            if code == EEXIST { throw refused("A file already exists at the original path.") }
            if code == EXDEV { throw refused("The original path and quarantine are on different volumes.") }
            throw POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
        }
    }
}
