import Foundation
import Darwin
import ClamAVCore
import ClamAVIPC

@main struct ClamAVCommand {
    static func main() async {
        do { try await run() }
        catch { FileHandle.standardError.write(Data("Error: \(error.localizedDescription)\n".utf8)); exit(2) }
    }
    static func output<T: Encodable>(_ value: T) throws {
        let encoder = JSONEncoder(); encoder.outputFormatting = [.prettyPrinted, .sortedKeys]; encoder.dateEncodingStrategy = .iso8601
        var data = try encoder.encode(value); data.append(10); FileHandle.standardOutput.write(data)
    }
    static func run() async throws {
        let arguments = Array(CommandLine.arguments.dropFirst())
        let service = AntivirusConnection()
        switch arguments.first ?? "status" {
        case "status": try output(await service.snapshot())
        case "scan":
            var scanArguments = Array(arguments.dropFirst())
            let kind: ScanKind = scanArguments.first == "--full" ? .full : .custom
            if kind == .full { scanArguments.removeFirst() }
            let paths = scanArguments.filter { $0 != "--" }
            let selectedPaths = kind == .full && paths.isEmpty ? ["/"] : paths
            guard !selectedPaths.isEmpty else { throw CLIError.usage("scan requires one or more file or directory paths") }
            let interrupt = DispatchSource.makeSignalSource(signal: SIGINT, queue: .global(qos: .userInitiated))
            signal(SIGINT, SIG_IGN)
            interrupt.setEventHandler {
                Task { await service.cancelScan(); exit(130) }
            }
            interrupt.resume()
            defer { interrupt.cancel(); signal(SIGINT, SIG_DFL) }
            let record = try await service.scan(paths: selectedPaths, kind: kind)
            try output(record)
            if record.state == .cancelled { exit(130) }
            if record.state != .completed { exit(2) }
            if !record.findings.isEmpty { exit(1) }
        case "respond":
            guard arguments.count == 3, arguments[1] == "--" else { throw CLIError.usage("respond -- /absolute/file") }
            try output(try await service.respond(path: arguments[2]))
        case "update": try output(try await service.updateDefinitions())
        case "cancel":
            await service.cancelScan()
            try output(["message": "Cancellation requested for the active scan."])
        case "exclude":
            let rest = Array(arguments.dropFirst())
            guard rest.count == 3, ["add", "remove"].contains(rest[0]), ["--file", "--directory"].contains(rest[1]), rest[2].hasPrefix("/"), !rest[2].utf8.contains(0) else { throw CLIError.usage("exclude add|remove --file|--directory /absolute/path") }
            var settings = await service.snapshot().settings
            let directory = rest[1] == "--directory"
            if rest[0] == "remove" { settings.exclusions.removeAll { $0.path == rest[2] && $0.isDirectory == directory } }
            else if !settings.exclusions.contains(where: { $0.path == rest[2] && $0.isDirectory == directory }) { settings.exclusions.append(PathExclusion(path: rest[2], isDirectory: directory)) }
            try await service.saveSettings(settings)
            try output(settings)
        case "quarantine", "restore", "delete":
            guard arguments.count == 2, let id = UUID(uuidString: arguments[1]) else { throw CLIError.usage("Provide a recorded finding or quarantine UUID") }
            let snapshot = await service.snapshot()
            if arguments[0] == "quarantine" {
                guard let finding = snapshot.scans.flatMap(\.findings).first(where: { $0.id == id }) else { throw CLIError.usage("Unknown finding UUID") }
                try output(try await service.quarantine(finding))
            } else {
                guard let item = snapshot.quarantine.first(where: { $0.id == id }) else { throw CLIError.usage("Unknown quarantine UUID") }
                if arguments[0] == "restore" { try await service.restore(item) }
                else { try await service.deleteQuarantine(item) }
                try output(await service.snapshot())
            }
        case "help", "--help", "-h": print("clamav-mac status | respond -- /absolute/file | scan [--full] -- <path>... | cancel | update | exclude add|remove --file|--directory /path | quarantine <finding-id> | restore <item-id> | delete <item-id>")
        default: throw CLIError.usage("Unknown command; run clamav-mac help")
        }
    }
}
enum CLIError: LocalizedError {
    case usage(String)
    var errorDescription: String? { switch self { case .usage(let text): text } }
}
