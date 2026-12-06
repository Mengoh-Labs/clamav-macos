// swift-tools-version: 6.4
import PackageDescription
let package = Package(
    name: "ClamAVMacOS",
    platforms: [.macOS(.v15)],
    products: [.library(name: "ClamAVCore", targets: ["ClamAVCore"]), .executable(name: "ClamAVMac", targets: ["ClamAVMac"]), .executable(name: "clamav-mac", targets: ["ClamAVCLI"]), .library(name: "ClamAVIPC", targets: ["ClamAVIPC"]), .executable(name: "clamav-service", targets: ["ClamAVService"])],
    targets: [.target(name: "ClamAVCore"), .target(name: "ClamAVIPC", dependencies: ["ClamAVCore"]), .executableTarget(name: "ClamAVService", dependencies: ["ClamAVIPC"]), .executableTarget(name: "ClamAVMac", dependencies: ["ClamAVCore", "ClamAVIPC"], resources: [.process("Resources")]), .executableTarget(name: "ClamAVCLI", dependencies: ["ClamAVCore", "ClamAVIPC"]), .testTarget(name: "ClamAVCoreTests", dependencies: ["ClamAVCore"]), .testTarget(name: "ClamAVIPCTests", dependencies: ["ClamAVIPC", "ClamAVCore"]), .testTarget(name: "ClamAVMacTests", dependencies: ["ClamAVMac", "ClamAVCore"])],
    swiftLanguageModes: [.v6]
)
