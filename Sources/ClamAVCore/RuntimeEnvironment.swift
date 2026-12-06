import Darwin
import Foundation

/// Scanner processes parse untrusted files and do not inherit shell tokens or injection variables.
enum RuntimeEnvironment {
    static func environment(for executable: URL) throws -> [String: String] {
        var environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": FileManager.default.homeDirectoryForCurrentUser.path,
                           "TMPDIR": FileManager.default.temporaryDirectory.resolvingSymlinksInPath().path, "LANG": "en_US.UTF-8", "LC_ALL": "C"]
        guard let canonical = realpath(executable.path, nil) else {
            throw AntivirusError.unavailable("Scanner executable is missing.")
        }
        defer { free(canonical) }
        let components = String(cString: canonical).split(separator: "/")
        let contents = "/" + components.dropLast(2).joined(separator: "/")
        if components.dropLast(2).last == "Contents", FileManager.default.fileExists(atPath: contents + "/Info.plist") {
            let certificates = contents + "/Resources/EngineCertificates"
            let frameworks = contents + "/Frameworks"
            try PathPolicy.noSymlinks(certificates)
            try PathPolicy.noSymlinks(frameworks)
            var certificateInfo = stat(), frameworkInfo = stat()
            guard lstat(certificates, &certificateInfo) == 0, lstat(frameworks, &frameworkInfo) == 0,
                  certificateInfo.st_mode & S_IFMT == S_IFDIR, frameworkInfo.st_mode & S_IFMT == S_IFDIR,
                  certificateInfo.st_mode & 0o022 == 0, frameworkInfo.st_mode & 0o022 == 0 else {
                throw AntivirusError.unsafePath("Bundled engine resources have unsafe permissions.")
            }
            environment["CVD_CERTS_DIR"] = certificates
            // ClamAV explicitly reads LD_LIBRARY_PATH for its optional dlopen modules.
            // This is a validated, bundle-local path, not an inherited dyld override.
            environment["LD_LIBRARY_PATH"] = frameworks
        }
        return environment
    }
}
