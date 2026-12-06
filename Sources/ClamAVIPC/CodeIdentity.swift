import Darwin
import Foundation
import Security

/// Immutable Security.framework requirements are safe to share across request workers.
struct CodeIdentityPolicy: @unchecked Sendable {
    let teamID: String?
    private let requirement: SecRequirement?

    init(pinnedTeamID: String?, allowUnsignedDevelopment: Bool, identifiers: [String]) throws {
        let ownTeam = try Self.ownTeamID()
        if let pinnedTeamID, let ownTeam, pinnedTeamID != ownTeam { throw IPCError.invalid("Configured signing Team ID does not match this executable.") }
        teamID = pinnedTeamID ?? ownTeam
        guard let teamID else {
            guard allowUnsignedDevelopment else { throw IPCError.invalid("Unsigned IPC is disabled. Use a Developer ID signed app, or explicitly select unsigned development mode.") }
            requirement = nil
            return
        }
        guard !teamID.isEmpty, teamID.utf8.allSatisfy({ (65...90).contains($0) || (48...57).contains($0) }) else { throw IPCError.invalid("Invalid signing Team ID.") }
        let identity = identifiers.map { "identifier \"\($0)\"" }.joined(separator: " or ")
        let text = "anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\" and (\(identity))"
        var compiled: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, SecCSFlags(), &compiled) == errSecSuccess, let compiled else { throw IPCError.invalid("Cannot compile the client signing requirement.") }
        requirement = compiled
    }

    func validatePeer(_ fd: Int32) throws {
        guard let requirement else { return } // Explicit unsigned development only.
        var token = audit_token_t()
        var size = socklen_t(MemoryLayout<audit_token_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &size) == 0, size == MemoryLayout<audit_token_t>.size else {
            throw IPCError.invalid("Cannot obtain the socket peer's audit identity.")
        }
        let audit = withUnsafeBytes(of: &token) { Data($0) }
        let attributes = [kSecGuestAttributeAudit as String: audit] as CFDictionary
        var guest: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attributes, SecCSFlags(), &guest) == errSecSuccess, let guest,
              SecCodeCheckValidity(guest, SecCSFlags(rawValue: kSecCSStrictValidate), requirement) == errSecSuccess else {
            throw IPCError.invalid("The socket peer is not an approved, validly signed ClamAV executable from this Team ID.")
        }
    }

    func validateExecutable(_ url: URL) throws {
        guard let requirement else { return }
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, SecCSFlags(), &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate), requirement) == errSecSuccess else {
            throw IPCError.invalid("The service helper does not satisfy the expected signing identity.")
        }
    }

    private static func ownTeamID() throws -> String? {
        var own: SecCode?
        guard SecCodeCopySelf(SecCSFlags(), &own) == errSecSuccess, let own else { throw IPCError.invalid("Cannot inspect this executable's code identity.") }
        let validity = SecCodeCheckValidity(own, SecCSFlags(), nil)
        if validity == errSecCSUnsigned { return nil }
        guard validity == errSecSuccess else { throw IPCError.invalid("This executable has an invalid code signature.") }
        var code: SecStaticCode?
        var information: CFDictionary?
        guard SecCodeCopyStaticCode(own, SecCSFlags(), &code) == errSecSuccess, let code,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess else { throw IPCError.invalid("Cannot inspect this executable's signing Team ID.") }
        return (information as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
    }
}

enum HelperValidation {
    /// The standard root-owned Applications directory is admin-writable on macOS.
    /// Allow only that exact root after signature validation; descendants stay strict.
    static func permitsAdministrativeInstallRoot(_ path: String, info: stat, validatedSignature: Bool) -> Bool {
        guard validatedSignature, path == "/Applications", let admin = getgrnam("admin") else { return false }
        return info.st_uid == 0 && info.st_gid == admin.pointee.gr_gid && info.st_mode & S_IFMT == S_IFDIR && info.st_mode & 0o002 == 0
    }
    static func validatePath(_ url: URL, uid: uid_t = geteuid(), validatedSignature: Bool = false) throws {
        try SocketIO.rejectSymlinks(url.path)
        var current = ""
        let components = url.path.split(separator: "/")
        for (index, part) in components.enumerated() {
            current += "/" + part
            var info = stat()
            guard lstat(current, &info) == 0, info.st_uid == uid || info.st_uid == 0 else { throw IPCError.invalid("Helper path is not owned by this user or root: \(current)") }
            let isFile = index == components.count - 1
            if isFile {
                guard info.st_mode & S_IFMT == S_IFREG, info.st_mode & 0o022 == 0, info.st_nlink == 1,
                      info.st_mode & 0o111 != 0 else { throw IPCError.invalid("Service helper must be a protected regular executable.") }
            } else {
                let protectedStickyRoot = info.st_uid == 0 && info.st_mode & S_ISVTX != 0
                guard info.st_mode & S_IFMT == S_IFDIR, info.st_mode & 0o022 == 0 || protectedStickyRoot || permitsAdministrativeInstallRoot(current, info: info, validatedSignature: validatedSignature) else { throw IPCError.invalid("Service helper has a writable parent directory: \(current)") }
            }
        }
    }
}
