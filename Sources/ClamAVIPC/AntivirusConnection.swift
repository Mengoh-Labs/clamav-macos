import ClamAVCore
import Darwin
import Foundation

public actor AntivirusConnection {
    private let configuration: ServiceConfiguration
    private let automaticLaunch: Bool
    private let supervisor = ServiceSupervisor()
    private var lastSnapshot: AVSnapshot?
    private var cancellationError: String?
    private var serverIdentity: CodeIdentityPolicy?
    private var installationReconciled = false
    private var upgradeDeferred = false

    public init() {
        #if DEBUG
        configuration = .init(allowUnsignedDevelopmentClients: true)
        #else
        configuration = .init()
        #endif
        automaticLaunch = true
    }
    public init(allowUnsignedDevelopmentClients: Bool) {
        configuration = .init(allowUnsignedDevelopmentClients: allowUnsignedDevelopmentClients)
        automaticLaunch = true
    }
    /// Explicit configurations do not install or start a LaunchAgent by default.
    public init(configuration: ServiceConfiguration, automaticLaunch: Bool = false) {
        self.configuration = configuration
        self.automaticLaunch = automaticLaunch
    }
    private func exchange(_ request: Request) async throws -> Response {
        if serverIdentity == nil {
            serverIdentity = try CodeIdentityPolicy(pinnedTeamID: configuration.pinnedClientTeamID, allowUnsignedDevelopment: configuration.allowUnsignedDevelopmentClients, identifiers: ["com.mengohlabs.clamav.service"])
        }
        let identity = serverIdentity!
        if automaticLaunch && !installationReconciled {
            installationReconciled = try await supervisor.ensureRunning(configuration: configuration)
            upgradeDeferred = !installationReconciled
        }
        let configuration = configuration
        var fd: Int32
        do {
            fd = try await SocketIO.perform { try SocketIO.connect(path: configuration.socketURL.path, uid: configuration.userID, timeout: 10) }
        } catch {
            guard automaticLaunch else { throw error }
            installationReconciled = try await supervisor.ensureRunning(configuration: configuration)
            upgradeDeferred = !installationReconciled
            fd = try await SocketIO.perform { try SocketIO.connect(path: configuration.socketURL.path, uid: configuration.userID, timeout: 10) }
        }
        let descriptor = fd
        return try await SocketIO.perform {
            defer { Darwin.close(descriptor) }
            // Response budgets include the service's bounded engine operations.
            // FreshClam can take five minutes plus a 90-second daemon reload;
            // detection-policy settings can require a restart and rollback.
            let responseTimeout: TimeInterval
            switch request.operation {
            case .scan, .respond: responseTimeout = 86_400
            case .update: responseTimeout = 600
            case .settings: responseTimeout = 240
            default: responseTimeout = 60
            }
            try SocketIO.configure(descriptor)
            try identity.validatePeer(descriptor)
            try SocketIO.writeFrame(JSONEncoder().encode(request), fd: descriptor, limit: SocketIO.requestLimit)
            let response = try JSONDecoder().decode(Response.self, from: SocketIO.readFrame(fd: descriptor, limit: SocketIO.responseLimit, timeout: responseTimeout))
            guard response.version == 1, response.id == request.id else { throw IPCError.invalid("Service response version or request identity did not match.") }
            if let error = response.error { throw IPCError.remote(error) }
            return response
        }
    }
    public func snapshot() async -> AVSnapshot {
        do {
            let response = try await exchange(Request(operation: .snapshot))
            guard var snapshot = response.snapshot else { throw IPCError.invalid("Service response omitted its snapshot.") }
            if upgradeDeferred { snapshot.engine.signatureStatus += " Background service upgrade deferred until active work finishes." }
            if let cancellationError { snapshot.engine.signatureStatus += " Cancel request failed: \(cancellationError)"; self.cancellationError = nil }
            lastSnapshot = snapshot
            return snapshot
        } catch {
            let unavailable = EngineStatus(available: false, version: "Background service unavailable", signatureStatus: error.localizedDescription,
                                           realTimeStatus: "Not available — Endpoint Security setup required")
            return AVSnapshot(engine: unavailable, settings: lastSnapshot?.settings ?? .init(), scans: lastSnapshot?.scans ?? [], quarantine: lastSnapshot?.quarantine ?? [], schedulerStatus: "Background service unavailable; scheduled execution cannot be confirmed.", definitionUpdateStatus: "Background service unavailable; automatic definition checks cannot be confirmed.")
        }
    }
    public func scan(paths: [String], kind: ScanKind) async throws -> ScanRecord {
        let response = try await exchange(Request(operation: .scan, paths: paths, kind: kind))
        guard let scan = response.scan else { throw IPCError.invalid("Service response omitted its scan result.") }; return scan
    }
    public func respond(path: String) async throws -> MalwareResponse {
        let reply = try await exchange(Request(operation: .respond, paths: [path]))
        guard let result = reply.malwareResponse else { throw IPCError.invalid("Missing malware response receipt.") }
        return result
    }
    public func cancelScan() async {
        do { _ = try await exchange(Request(operation: .cancel)) }
        catch { cancellationError = error.localizedDescription }
    }
    public func updateDefinitions() async throws -> String {
        let response = try await exchange(Request(operation: .update))
        guard let message = response.message else { throw IPCError.invalid("Service response omitted its update result.") }; return message
    }
    public func saveSettings(_ settings: AVSettings) async throws { _ = try await exchange(Request(operation: .settings, settings: settings)) }
    public func quarantine(_ finding: ScanFinding) async throws -> QuarantineItem {
        let response = try await exchange(Request(operation: .quarantine, finding: finding))
        guard let item = response.item else { throw IPCError.invalid("Service response omitted its quarantine item.") }; return item
    }
    public func restore(_ item: QuarantineItem) async throws { _ = try await exchange(Request(operation: .restore, item: item)) }
    public func deleteQuarantine(_ item: QuarantineItem) async throws { _ = try await exchange(Request(operation: .delete, item: item)) }
}
