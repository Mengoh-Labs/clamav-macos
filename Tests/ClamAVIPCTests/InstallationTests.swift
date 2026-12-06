import ClamAVCore
import Darwin
import Foundation
import Testing
@testable import ClamAVIPC

@Test func productionAgentRequiresStableInstalledApp() throws {
    try ServiceInstallation.validateProductionLocation(URL(fileURLWithPath: "/Applications/ClamAV for Mac.app/Contents/Helpers/clamav-service"))
    let home = URL(fileURLWithPath: "/Users/fixture")
    try ServiceInstallation.validateProductionLocation(home.appendingPathComponent("Applications/ClamAV for Mac.app/Contents/Helpers/clamav-service"), home: home)
    for path in ["/Users/fixture/Downloads/ClamAV for Mac.app/Contents/Helpers/clamav-service", "/private/var/folders/x/AppTranslocation/random/ClamAV for Mac.app/Contents/Helpers/clamav-service", "/Applications-Nearby/ClamAV for Mac.app/Contents/Helpers/clamav-service"] {
        #expect(throws: IPCError.self) { try ServiceInstallation.validateProductionLocation(URL(fileURLWithPath: path), home: home) }
    }
}

@Test func installationIdentityChangesForHelperReplacementAndArguments() throws {
    let directory = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("av-install-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let helper = directory.appendingPathComponent("clamav-service")
    try Data("first executable".utf8).write(to: helper)
    let first = try ServiceInstallation.digest(helper)
    try Data("replacement executable".utf8).write(to: helper)
    #expect(try ServiceInstallation.digest(helper) != first)
    let configuration = ServiceConfiguration(stateDirectory: directory, allowUnsignedDevelopmentClients: true)
    let arguments = ServiceInstallation.arguments(helper: helper, configuration: configuration)
    #expect(arguments.first == helper.path)
    #expect(arguments.contains("--allow-unsigned-development"))
    #expect(arguments.contains(directory.path))
}

@Test func upgradePreparationDoesNotCancelAnActiveScan() async throws {
    let directory = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("av-upgrade-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let scanner = directory.appendingPathComponent("scanner")
    let gate = directory.appendingPathComponent("release-scanner")
    let script = "#!/bin/bash\nfor i in {1..200}; do [ -f '\(gate.path)' ] && exit 0; /bin/sleep 0.05; done\nexit 2\n"
    try Data(script.utf8).write(to: scanner)
    try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: scanner.path)
    let input = directory.appendingPathComponent("input")
    try Data("clean".utf8).write(to: input)
    let configuration = ServiceConfiguration(stateDirectory: directory.appendingPathComponent("State"), socketURL: directory.appendingPathComponent("IPC/s"), scannerURL: scanner, allowUnsignedDevelopmentClients: true)
    let host = try ServiceHost(configuration: configuration)
    host.start()
    defer { host.stop() }
    let client = AntivirusConnection(configuration: configuration)
    let scanning = Task { try await client.scan(paths: [input.path], kind: .custom) }
    for _ in 0..<200 {
        if await client.snapshot().scans.contains(where: { $0.state == .running }) { break }
        try await Task.sleep(for: .milliseconds(5))
    }
    func request(_ operation: ClamAVIPC.Operation) throws -> Response {
        let fd = try SocketIO.connect(path: configuration.socketURL.path, uid: geteuid(), timeout: 1)
        defer { Darwin.close(fd) }
        let request = Request(operation: operation)
        try SocketIO.writeFrame(JSONEncoder().encode(request), fd: fd, limit: SocketIO.requestLimit)
        return try JSONDecoder().decode(Response.self, from: SocketIO.readFrame(fd: fd, limit: SocketIO.responseLimit, timeout: 5))
    }
    #expect(try request(.prepareUpgrade).error != nil)
    try Data().write(to: gate)
    #expect(try await scanning.value.state == .completed)
    #expect(try request(.serviceInfo).serviceInfo != nil)
    #expect(try request(.prepareUpgrade).message == "Ready for service replacement.")
    // A client that died after preparation can safely retry the handshake.
    #expect(try request(.prepareUpgrade).message == "Ready for service replacement.")
    await host.shutdown()
}
