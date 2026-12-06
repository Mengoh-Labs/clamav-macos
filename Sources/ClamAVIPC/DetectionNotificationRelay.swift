import AppKit
import ClamAVCore
import Foundation

/// UserNotifications permission and durable delivery dedup belong to the app.
/// The service can wake only its validated enclosing app, without activation.
actor DetectionNotificationRelay {
    private let configuration: ServiceConfiguration
    private var lastWake = Date.distantPast
    init(configuration: ServiceConfiguration) { self.configuration = configuration }
    func wakeForFindings(_ findings: [ScanFinding]) async {
        guard !findings.isEmpty, Date().timeIntervalSince(lastWake) > 2,
              let executable = Bundle.main.executableURL,
              executable.deletingLastPathComponent().lastPathComponent == "Helpers" else { return }
        let app = executable.deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().resolvingSymlinksInPath()
        guard app.pathExtension == "app", let hostExecutable = Bundle(url: app)?.executableURL else { return }
        do {
            let identity = try CodeIdentityPolicy(pinnedTeamID: configuration.pinnedClientTeamID, allowUnsignedDevelopment: configuration.allowUnsignedDevelopmentClients, identifiers: ["com.mengohlabs.clamav"])
            try identity.validateExecutable(hostExecutable)
            try HelperValidation.validatePath(hostExecutable, validatedSignature: identity.teamID != nil)
            if identity.teamID != nil || !configuration.allowUnsignedDevelopmentClients { try ServiceInstallation.validateProductionLocation(executable.resolvingSymlinksInPath()) }
            lastWake = Date()
            await MainActor.run {
                if NSWorkspace.shared.runningApplications.contains(where: { $0.bundleURL?.resolvingSymlinksInPath() == app }) { return }
                let options = NSWorkspace.OpenConfiguration()
                options.activates = false
                options.hides = true
                options.arguments = ["--background-notifications"]
                NSWorkspace.shared.openApplication(at: app, configuration: options) { _, _ in }
            }
        } catch {
            // History retains every finding. An invalid/moved host is never launched.
        }
    }
}
