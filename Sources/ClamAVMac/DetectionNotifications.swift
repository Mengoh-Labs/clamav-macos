import ClamAVCore
import CryptoKit
import Foundation
import UserNotifications

@MainActor
final class DetectionNotifications {
    private let defaultsKey = "notifiedDetectionKeys.v1"
    private var delivered: Set<String>
    private var posting = Set<String>()

    init() {
        delivered = Set(UserDefaults.standard.stringArray(forKey: defaultsKey) ?? [])
    }

    func requestPermission() async -> String {
        guard Bundle.main.bundleIdentifier != nil else { return "Notifications require the packaged macOS app." }
        do {
            let granted = try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
            return granted ? "Detection notifications are enabled." : "Notifications are not allowed. You can change this in System Settings."
        } catch { return "Could not enable notifications: \(error.localizedDescription)" }
    }

    func post(_ findings: [ScanFinding]) async -> String? {
        guard !findings.isEmpty, Bundle.main.bundleIdentifier != nil else { return nil }
        let center = UNUserNotificationCenter.current()
        let settings = await center.notificationSettings()
        guard settings.authorizationStatus == .authorized || settings.authorizationStatus == .provisional else { return nil }
        var failed = 0
        for finding in findings {
            // A length-prefixed tuple avoids ambiguous path/signature concatenation.
            let keyMaterial = "\(finding.path.utf8.count):\(finding.path)\(finding.signature.utf8.count):\(finding.signature)"
            let key = SHA256.hash(data: Data(keyMaterial.utf8)).map { String(format: "%02x", $0) }.joined()
            guard !delivered.contains(key), posting.insert(key).inserted else { continue }
            let content = UNMutableNotificationContent()
            content.title = "ClamAV: \(finding.kind.displayName)"
            content.subtitle = finding.signature
            content.body = finding.path
            content.sound = .default
            content.userInfo = ["path": finding.path, "signature": finding.signature, "kind": finding.kind.rawValue]
            do {
                try await center.add(UNNotificationRequest(identifier: "clamav.finding.\(key)", content: content, trigger: nil))
                delivered.insert(key)
                UserDefaults.standard.set(Array(delivered), forKey: defaultsKey)
            } catch {
                failed += 1
            }
            posting.remove(key)
        }
        return failed == 0 ? nil : "Could not deliver \(failed) detection notifications. Findings remain available in the console."
    }
}
