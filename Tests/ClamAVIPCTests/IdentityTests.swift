import Darwin
import Foundation
import Testing
@testable import ClamAVIPC

@Test func pinnedIdentityNeverFallsBackToUnsignedDevelopment() throws {
    var descriptors: [Int32] = [-1, -1]
    #expect(socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0)
    defer { Darwin.close(descriptors[0]); Darwin.close(descriptors[1]) }
    #expect(throws: IPCError.self) {
        let policy = try CodeIdentityPolicy(pinnedTeamID: "AAAAAAAAAA", allowUnsignedDevelopment: true, identifiers: ["com.mengohlabs.clamav"])
        try policy.validatePeer(descriptors[0])
    }
}

@Test func helperValidationRejectsWritableParentsAndSymlinks() throws {
    let directory = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("av-helper-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let helper = directory.appendingPathComponent("helper")
    try Data("fixture".utf8).write(to: helper)
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: helper.path)
    try HelperValidation.validatePath(helper)
    try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: directory.path)
    #expect(throws: IPCError.self) { try HelperValidation.validatePath(helper) }
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
    let link = directory.appendingPathComponent("link")
    try FileManager.default.createSymbolicLink(at: link, withDestinationURL: helper)
    #expect(throws: IPCError.self) { try HelperValidation.validatePath(link) }
}

@Test func standardApplicationsRootRequiresValidatedSignatureAndAdministrativeOwnership() throws {
    let admin = try #require(getgrnam("admin"))
    var info = stat()
    info.st_uid = 0
    info.st_gid = admin.pointee.gr_gid
    info.st_mode = S_IFDIR | 0o775
    #expect(HelperValidation.permitsAdministrativeInstallRoot("/Applications", info: info, validatedSignature: true))
    #expect(!HelperValidation.permitsAdministrativeInstallRoot("/Applications", info: info, validatedSignature: false))
    #expect(!HelperValidation.permitsAdministrativeInstallRoot("/Applications/Unsafe.app", info: info, validatedSignature: true))
    info.st_mode = S_IFDIR | 0o777
    #expect(!HelperValidation.permitsAdministrativeInstallRoot("/Applications", info: info, validatedSignature: true))
    info.st_mode = S_IFDIR | 0o775
    info.st_uid = 501
    #expect(!HelperValidation.permitsAdministrativeInstallRoot("/Applications", info: info, validatedSignature: true))
    info.st_uid = 0
    info.st_gid = 20
    #expect(!HelperValidation.permitsAdministrativeInstallRoot("/Applications", info: info, validatedSignature: true))
}
