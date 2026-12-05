import CryptoKit
import Foundation

struct RunningServiceIdentity: Codable, Sendable, Equatable {
    var helperPath: String
    var helperSHA256: String
    var arguments: [String]
}

enum ServiceInstallation {
    static func arguments(helper: URL, configuration: ServiceConfiguration) -> [String] {
        var values = [helper.path, "--run", "--socket", configuration.socketURL.path, "--state", configuration.stateDirectory.path, "--uid", String(configuration.userID)]
        if let team = configuration.pinnedClientTeamID { values += ["--team-id", team] }
        if configuration.allowUnsignedDevelopmentClients { values.append("--allow-unsigned-development") }
        return values
    }
    static func validateProductionLocation(_ helper: URL, home: URL = FileManager.default.homeDirectoryForCurrentUser) throws {
        let path = helper.standardizedFileURL.path
        guard !path.contains("/AppTranslocation/"), !path.contains("/Downloads/") else { throw IPCError.invalid("Install ClamAV for Mac in /Applications or ~/Applications before registering its background service.") }
        let components = helper.pathComponents
        let bases = [URL(fileURLWithPath: "/Applications"), home.appendingPathComponent("Applications")]
        let valid = bases.contains { base in
            let prefix = base.pathComponents
            guard components.starts(with: prefix), components.count == prefix.count + 4 else { return false }
            return components[prefix.count].hasSuffix(".app") && Array(components.suffix(3)) == ["Contents", "Helpers", "clamav-service"]
        }
        guard valid else { throw IPCError.invalid("The signed background service must be launched from an app installed in /Applications or ~/Applications.") }
    }
    static func digest(_ url: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var hash = SHA256(), size = 0
        while let block = try handle.read(upToCount: 64 * 1024), !block.isEmpty {
            size += block.count
            guard size <= 256 * 1024 * 1024 else { throw IPCError.invalid("Service executable exceeds its identity size limit.") }
            hash.update(data: block)
        }
        return hash.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
