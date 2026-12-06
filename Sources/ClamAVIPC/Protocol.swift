import ClamAVCore
import Darwin
import Foundation

public enum IPCError: Error, LocalizedError, Sendable {
    case invalid(String), unavailable(String), remote(String)
    public var errorDescription: String? {
        switch self { case .invalid(let text), .unavailable(let text), .remote(let text): text }
    }
}

enum Operation: String, Codable, Sendable { case snapshot, scan, respond, cancel, update, settings, quarantine, restore, delete, serviceInfo, prepareUpgrade }
struct Request: Codable, Sendable {
    var version = 1
    var id = UUID()
    var operation: Operation
    var paths: [String]?
    var kind: ScanKind?
    var settings: AVSettings?
    var finding: ScanFinding?
    var item: QuarantineItem?
}
struct Response: Codable, Sendable {
    var version = 1
    var id: UUID
    var snapshot: AVSnapshot?
    var scan: ScanRecord?
    var message: String?
    var item: QuarantineItem?
    var error: String?
    var malwareResponse: MalwareResponse?
    var serviceInfo: RunningServiceIdentity?
}

public struct ServiceConfiguration: Sendable {
    public var stateDirectory: URL
    public var socketURL: URL
    public var userID: UInt32
    public var scannerURL: URL?
    public var updaterURL: URL?
    public var clamdSocketPath: String?
    public var schedulerOptions: SchedulerOptions
    public var automaticUpdateOptions: AutomaticUpdateOptions
    public var pinnedClientTeamID: String?
    public var allowUnsignedDevelopmentClients: Bool
    public init(stateDirectory: URL = AntivirusService.defaultStateDirectory, socketURL: URL? = nil,
                userID: UInt32 = UInt32(geteuid()), scannerURL: URL? = nil, updaterURL: URL? = nil, clamdSocketPath: String? = nil, schedulerOptions: SchedulerOptions = .init(), automaticUpdateOptions: AutomaticUpdateOptions = .init(), pinnedClientTeamID: String? = nil, allowUnsignedDevelopmentClients: Bool = false) {
        self.stateDirectory = stateDirectory
        self.socketURL = socketURL ?? stateDirectory.appendingPathComponent("IPC/service.sock")
        self.userID = userID
        self.scannerURL = scannerURL
        self.updaterURL = updaterURL
        self.clamdSocketPath = clamdSocketPath
        self.schedulerOptions = schedulerOptions
        self.automaticUpdateOptions = automaticUpdateOptions
        self.pinnedClientTeamID = pinnedClientTeamID
        self.allowUnsignedDevelopmentClients = allowUnsignedDevelopmentClients
    }
}
