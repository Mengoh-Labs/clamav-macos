import Foundation
import Testing
@testable import ClamAVMac

@Test func legacyReleasePreservesCollisionAndMovesDisposableFile() throws {
    let fm = FileManager.default
    let root = URL(filePath: "/private/tmp").appendingPathComponent(UUID().uuidString)
    let vault = root.appendingPathComponent("vault")
    try fm.createDirectory(at: vault, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: root) }
    let dest = root.appendingPathComponent("sample.txt")
    let src = vault.appendingPathComponent("sample.txt.001")
    try Data("control".utf8).write(to: src)
    try Data("existing".utf8).write(to: dest)
    let event = HostEvent(id: 0, path: dest.path, detail: src.path, scanDate: "", moved: true)
    #expect(throws: (any Error).self) { try LegacyRelease.move(event: event, allowedVaults: [vault.path]) }
    #expect(try String(contentsOf: dest, encoding: .utf8) == "existing")
    try fm.removeItem(at: dest)
    try LegacyRelease.move(event: event, allowedVaults: [vault.path])
    #expect(try String(contentsOf: dest, encoding: .utf8) == "control")
    #expect(!fm.fileExists(atPath: src.path))
}

@Test func legacyReleaseRejectsSymlinkedDestinationParent() throws {
    let fm = FileManager.default
    let root = URL(filePath: "/private/tmp").appendingPathComponent(UUID().uuidString)
    let vault = root.appendingPathComponent("vault")
    let actual = root.appendingPathComponent("actual")
    let alias = root.appendingPathComponent("alias")
    try fm.createDirectory(at: vault, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: root) }
    try fm.createDirectory(at: actual, withIntermediateDirectories: false)
    try fm.createSymbolicLink(at: alias, withDestinationURL: actual)
    let source = vault.appendingPathComponent("sample.txt")
    try Data("fixture".utf8).write(to: source)
    let event = HostEvent(id: 0, path: alias.appendingPathComponent("sample.txt").path,
                          detail: source.path, scanDate: "", moved: true)
    #expect(throws: (any Error).self) { try LegacyRelease.move(event: event, allowedVaults: [vault.path]) }
    #expect(fm.fileExists(atPath: source.path))
    #expect(!fm.fileExists(atPath: actual.appendingPathComponent("sample.txt").path))
}
