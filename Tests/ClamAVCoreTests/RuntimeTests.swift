import Darwin
import Foundation
import Testing
@testable import ClamAVCore

@Test func scannerEnvironmentIsMinimalAndBundleResourcesAreExplicit() throws {
    let plain = try RuntimeEnvironment.environment(for: URL(fileURLWithPath: "/usr/bin/true"))
    #expect(Set(plain.keys) == Set(["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL"]))
    #expect(plain["DYLD_INSERT_LIBRARIES"] == nil)
    #expect(plain["GH_TOKEN"] == nil)
    let root = FileManager.default.temporaryDirectory.resolvingSymlinksInPath().appendingPathComponent("av-runtime-" + UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: root) }
    let contents = root.appendingPathComponent("Native.app/Contents")
    for part in ["Helpers", "Frameworks", "Resources/EngineCertificates"] {
        try FileManager.default.createDirectory(at: contents.appendingPathComponent(part), withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
    }
    try Data().write(to: contents.appendingPathComponent("Info.plist"))
    try Data().write(to: contents.appendingPathComponent("Helpers/clamd"))
    let configured = try RuntimeEnvironment.environment(for: contents.appendingPathComponent("Helpers/clamd"))
    let canonical = try #require(realpath(contents.path, nil))
    defer { free(canonical) }
    let canonicalContents = String(cString: canonical)
    #expect(configured["CVD_CERTS_DIR"] == canonicalContents + "/Resources/EngineCertificates")
    #expect(configured["LD_LIBRARY_PATH"] == canonicalContents + "/Frameworks")
    let certificates = contents.appendingPathComponent("Resources/EngineCertificates")
    try FileManager.default.removeItem(at: certificates)
    try FileManager.default.createSymbolicLink(at: certificates, withDestinationURL: root)
    #expect(throws: (any Error).self) { try RuntimeEnvironment.environment(for: contents.appendingPathComponent("Helpers/clamd")) }
}
