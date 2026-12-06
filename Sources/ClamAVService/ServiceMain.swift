import ClamAVIPC
import Foundation

@main
struct ClamAVServiceExecutable {
    static func main() async {
        do { try await ServiceHost.run() }
        catch { FileHandle.standardError.write(Data("clamav-service: \(error.localizedDescription)\n".utf8)); exit(1) }
    }
}
