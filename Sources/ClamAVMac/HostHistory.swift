import Foundation
import SwiftUI

struct HostEvent: Identifiable, Sendable {
    let id: Int
    let path: String
    let detail: String
    let scanDate: String
    let moved: Bool
}

struct HostHistory: Sendable {
    var events: [HostEvent] = []
    var issues: [String] = []

    static func load() -> Self {
        var result = Self()
        for prefix in ["/opt/homebrew", "/usr/local"] {
            let directory = URL(filePath: prefix + "/var/log/clamav")
            for name in ["scheduled-scan.log", "scan-stdout.log"] {
                let url = directory.appendingPathComponent(name)
                guard FileManager.default.fileExists(atPath: url.path) else { continue }
                let grep = Process()
                grep.executableURL = URL(filePath: "/usr/bin/grep")
                grep.arguments = ["-aE", "^Scan started: | FOUND$|: moved to '", url.path]
                grep.environment = ["LC_ALL": "C"]
                let pipe = Pipe()
                grep.standardOutput = pipe
                grep.standardError = FileHandle.nullDevice
                var date = "Unrecorded"
                do {
                    try grep.run()
                    var buffer = Data()
                    let reader = pipe.fileHandleForReading
                    while let chunk = try reader.read(upToCount: 65536), !chunk.isEmpty {
                        buffer.append(chunk)
                        while let newline = buffer.firstIndex(of: 10) {
                            let line = String(decoding: buffer[..<newline], as: UTF8.self)
                            buffer.removeSubrange(...newline)
                            if line.hasPrefix("Scan started: ") {
                                date = String(line.dropFirst(14))
                            } else if line.hasPrefix("/") {
                                if let split = line.range(of: ": moved to '", options: .backwards), line.hasSuffix("'") {
                                    result.events.append(HostEvent(id: result.events.count, path: String(line[..<split.lowerBound]), detail: String(line[split.upperBound...].dropLast()), scanDate: date, moved: true))
                                } else if line.hasSuffix(" FOUND"), let split = line.range(of: ": ", options: .backwards) {
                                    result.events.append(HostEvent(id: result.events.count, path: String(line[..<split.lowerBound]), detail: String(line[split.upperBound...].dropLast(6)), scanDate: date, moved: false))
                                }
                            }
                        }
                    }
                    grep.waitUntilExit()
                    if grep.terminationStatus > 1 { result.issues.append("Could not read " + url.path) }
                } catch { result.issues.append("Could not read " + url.path) }
            }
        }
        result.events.reverse()
        return result
    }
}

struct HostHistorySection<Current: View>: View {
    let moved: Bool
    let history: HostHistory?
    @ViewBuilder var current: Current
    @State private var showHost = false
    @State private var search = ""
    var body: some View {
        VStack(spacing: 12) {
            Picker("Record source", selection: $showHost) {
                Text(moved ? "Managed vault" : "App scans").tag(false)
                Text("Host history").tag(true)
            }.pickerStyle(.segmented).frame(maxWidth: 340)
            if !showHost { current }
            else if let history {
                let rows = history.events.filter { $0.moved == moved && (search.isEmpty || $0.path.localizedCaseInsensitiveContains(search) || $0.detail.localizedCaseInsensitiveContains(search)) }
                VStack(alignment: .leading, spacing: 12) {
                    ClamSearchField(text: $search, prompt: moved ? "Search original or quarantine path" : "Search path or signature")
                    Text("\(rows.count) recorded " + (moved ? "quarantine moves" : "detections")).font(.headline)
                    ForEach(history.issues, id: \.self) { Text($0) }
                    WideTable(minimumWidth: 850) {
                        Table(rows) {
                            TableColumn("Scan started") { Text($0.scanDate) }.width(150)
                            TableColumn(moved ? "Quarantine destination" : "Signature") { Text($0.detail).help($0.detail) }
                            TableColumn("Original path") { Text($0.path).help($0.path) }
                        }
                    }
                }.padding(.horizontal, 32).padding(.bottom, 32)
            } else { ProgressView("Reading host scan logs…").frame(maxWidth: .infinity, maxHeight: .infinity) }
        }
    }
}
