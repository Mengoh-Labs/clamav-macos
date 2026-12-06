import Foundation

public enum ScanKind: String, Codable, Sendable, CaseIterable { case quick, full, custom }
public enum ScanTrigger: String, Codable, Sendable { case manual, scheduled, realTime }
public enum ScanState: String, Codable, Sendable { case queued, running, completed, cancelled, failed }
public enum FindingKind: String, Codable, Sendable { case malware, potentiallyUnwanted, heuristic, testSignature }
public struct ScanFinding: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    public var path: String
    public var signature: String
    public var kind: FindingKind
    public var detectedAt: Date
    public init(id: UUID = UUID(), path: String, signature: String, kind: FindingKind, detectedAt: Date = Date()) { self.id = id; self.path = path; self.signature = signature; self.kind = kind; self.detectedAt = detectedAt }
}
public struct ScanRecord: Codable, Sendable, Identifiable, Equatable {
    public var responseOutcome: String?
    public var responseQuarantineID: UUID?
    public var responseError: String?
    public var id: UUID
    public var kind: ScanKind
    public var paths: [String]
    public var state: ScanState
    public var startedAt: Date
    public var finishedAt: Date?
    public var scannedFiles: Int
    public var findings: [ScanFinding]
    public var errors: [String]
    public var trigger: ScanTrigger?
    /// Encountered entries deliberately not opened/traversed: exclusions, protected
    /// state, symlinks, special files, duplicate directories and mount boundaries.
    /// A skipped directory counts once; descendants are not estimated. nil means legacy/unknown.
    public var skippedEntries: Int?
    public init(id: UUID = UUID(), kind: ScanKind, paths: [String], state: ScanState = .queued, startedAt: Date = Date(), finishedAt: Date? = nil, scannedFiles: Int = 0, findings: [ScanFinding] = [], errors: [String] = [], trigger: ScanTrigger? = .manual, skippedEntries: Int? = nil) { self.id = id; self.kind = kind; self.paths = paths; self.state = state; self.startedAt = startedAt; self.finishedAt = finishedAt; self.scannedFiles = scannedFiles; self.findings = findings; self.errors = errors; self.trigger = trigger; self.skippedEntries = skippedEntries }
}
public struct QuarantineItem: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    public var originalPath: String
    public var signature: String
    public var quarantinedAt: Date
    public var sha256: String
    public init(id: UUID = UUID(), originalPath: String, signature: String, quarantinedAt: Date = Date(), sha256: String) { self.id = id; self.originalPath = originalPath; self.signature = signature; self.quarantinedAt = quarantinedAt; self.sha256 = sha256 }
}
public struct PathExclusion: Codable, Sendable, Identifiable, Equatable {
    public var id: UUID
    public var path: String
    public var isDirectory: Bool
    public init(id: UUID = UUID(), path: String, isDirectory: Bool) { self.id = id; self.path = path; self.isDirectory = isDirectory }
}
public struct AVSettings: Codable, Sendable, Equatable {
    public var exclusions: [PathExclusion]
    public var detectPUA: Bool
    public var alertEncryptedArchives: Bool
    public var alertBrokenExecutables: Bool
    public var scheduleEnabled: Bool
    public var scheduleHour: Int
    public var watchDownloads: Bool?
    public var automaticUpdatesEnabled: Bool?
    public var signatureExceptions: [SignatureException]?
    public init(exclusions: [PathExclusion] = [], detectPUA: Bool = false, alertEncryptedArchives: Bool = false, alertBrokenExecutables: Bool = false, scheduleEnabled: Bool = false, scheduleHour: Int = 3, automaticUpdatesEnabled: Bool? = nil, signatureExceptions: [SignatureException]? = nil) { self.exclusions = exclusions; self.detectPUA = detectPUA; self.alertEncryptedArchives = alertEncryptedArchives; self.alertBrokenExecutables = alertBrokenExecutables; self.scheduleEnabled = scheduleEnabled; self.scheduleHour = scheduleHour; self.automaticUpdatesEnabled = automaticUpdatesEnabled; self.signatureExceptions = signatureExceptions }
}
public struct EngineStatus: Codable, Sendable, Equatable {
    public var available: Bool
    public var version: String
    public var signatureStatus: String
    public var realTimeStatus: String
    public var policyManaged: Bool?
    public init(available: Bool, version: String, signatureStatus: String, realTimeStatus: String, policyManaged: Bool? = nil) { self.available = available; self.version = version; self.signatureStatus = signatureStatus; self.realTimeStatus = realTimeStatus; self.policyManaged = policyManaged }
}
public struct AVSnapshot: Codable, Sendable, Equatable {
    public var engine: EngineStatus
    public var settings: AVSettings
    public var scans: [ScanRecord]
    public var quarantine: [QuarantineItem]
    public var malwareResponseStatus: String?
    public var schedulerStatus: String?
    public var definitionUpdateStatus: String?
    public init(engine: EngineStatus, settings: AVSettings = .init(), scans: [ScanRecord] = [], quarantine: [QuarantineItem] = [], schedulerStatus: String? = nil, definitionUpdateStatus: String? = nil) { self.engine = engine; self.settings = settings; self.scans = scans; self.quarantine = quarantine; self.schedulerStatus = schedulerStatus; self.definitionUpdateStatus = definitionUpdateStatus }
}
