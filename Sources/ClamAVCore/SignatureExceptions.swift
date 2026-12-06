import Darwin
import Foundation

/// Versioned, exact database-signature exception. It never represents a path or pattern.
public struct SignatureException: Codable, Sendable, Identifiable, Equatable {
    public var version: Int
    public var id: UUID
    public var signature: String
    public init(version: Int = 1, id: UUID = UUID(), signature: String) {
        self.version = version
        self.id = id
        self.signature = signature
    }

    /// ClamAV appends .UNOFFICIAL to displayed local-database matches, while
    /// .ign2 operates on the original database signature name.
    public static func canonicalName(_ input: String) throws -> String {
        var name = input
        if name.hasSuffix(".UNOFFICIAL") { name.removeLast(".UNOFFICIAL".count) }
        guard (3...256).contains(name.utf8.count),
              name.utf8.allSatisfy({ (65...90).contains($0) || (97...122).contains($0) ||
                  (48...57).contains($0) || [45, 46, 95].contains($0) }),
              !name.hasSuffix(".UNOFFICIAL") else {
            throw AntivirusError.invalidState("Enter one exact signature name (3–256 letters, numbers, dots, underscores or hyphens). Patterns, hashes and line breaks are not allowed.")
        }
        guard !name.hasPrefix("Heuristics.") else {
            throw AntivirusError.invalidState("Runtime heuristic alerts cannot be disabled with a signature database exception. Use the Detection settings for those alerts.")
        }
        return name
    }
}

extension AVSettings {
    public var effectiveSignatureExceptions: [SignatureException] { signatureExceptions ?? [] }

    func validatedSignaturePolicy() throws -> AVSettings {
        let entries = effectiveSignatureExceptions
        guard entries.count <= 1_000, Set(entries.map(\.id)).count == entries.count else {
            throw AntivirusError.invalidState("At most 1000 signature exceptions with unique identifiers are allowed.")
        }
        var names = Set<String>()
        let validated = try entries.map { entry -> SignatureException in
            guard entry.version == 1 else { throw AntivirusError.invalidState("Unsupported signature exception version.") }
            var value = entry
            value.signature = try SignatureException.canonicalName(entry.signature)
            guard names.insert(value.signature).inserted else {
                throw AntivirusError.invalidState("The exact signature exception is already present.")
            }
            return value
        }
        var result = self
        // Preserve absent legacy fields; an explicit empty array records removal.
        if signatureExceptions != nil { result.signatureExceptions = validated }
        return result
    }
    func sameSignaturePolicy(as other: AVSettings) -> Bool {
        Set(effectiveSignatureExceptions.map(\.signature)) == Set(other.effectiveSignatureExceptions.map(\.signature))
    }
}

/// The one app-owned ignore database. Writes are anchored to the verified private
/// directory and replace the leaf atomically; no external daemon DB is edited.
enum SignatureExceptionDatabase {
    static let filename = "mengoh-signature-exceptions.ign2"

    static func contents(for settings: AVSettings) throws -> Data {
        let policy = try settings.validatedSignaturePolicy()
        let names = policy.effectiveSignatureExceptions.map(\.signature).sorted()
        return Data(("# Managed exact database-signature exceptions v1\n" + names.map { $0 + "\n" }.joined()).utf8)
    }

    static func validateDestination(in directory: URL) throws {
        let path = directory.appendingPathComponent(filename).path
        var info = stat()
        if lstat(path, &info) != 0 {
            guard errno == ENOENT else { throw AntivirusError.unsafePath("Cannot inspect the managed signature exception database.") }
            return
        }
        let fd = try PathPolicy.regularFile(path)
        defer { Darwin.close(fd) }
        guard fstat(fd, &info) == 0, info.st_uid == geteuid(),
              info.st_nlink == 1, info.st_mode & 0o077 == 0 else {
            throw AntivirusError.unsafePath("The managed signature exception database must be a private file owned by this user.")
        }
    }

    static func write(settings: AVSettings, in directory: URL) throws {
        let data = try contents(for: settings)
        try PathPolicy.noSymlinks(directory.path)
        try validateDestination(in: directory)
        let parent = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard parent >= 0 else { throw AntivirusError.unsafePath("Cannot open the managed definition directory.") }
        defer { Darwin.close(parent) }
        var info = stat()
        guard fstat(parent, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == geteuid(), info.st_mode & 0o077 == 0 else {
            throw AntivirusError.unsafePath("The managed definition directory is not private.")
        }
        let temporary = ".signature-exceptions-" + UUID().uuidString + ".tmp"
        let fd = openat(parent, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw AntivirusError.unavailable("Cannot stage the signature exception database.") }
        defer { Darwin.close(fd); unlinkat(parent, temporary, 0) }
        try data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let count = Darwin.write(fd, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                if count < 0, errno == EINTR { continue }
                guard count > 0 else { throw AntivirusError.unavailable("Cannot write the signature exception database.") }
                offset += count
            }
        }
        guard fsync(fd) == 0, renameat(parent, temporary, parent, filename) == 0 else {
            throw AntivirusError.unavailable("Cannot install the signature exception database.")
        }
    }
}
