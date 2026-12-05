# ClamAV for Mac

A native macOS antivirus project from Mengoh Labs, built with Swift 6.4.2 and the ClamAV scanning engine. This is active development, not a production-ready antivirus release.

## Repositories
- [Native app and service](https://github.com/Mengoh-Labs/clamav-macos)
- [Upstream-tracking engine fork](https://github.com/Mengoh-Labs/clamav)

## Implemented development surface
Native SwiftUI console, custom/quick/full scan actions, typed findings and history, local ClamAV integration, path exclusions, quarantine/restore controls, signature-update action, menu-bar controls, keyboard shortcuts, and Finder Open With/Services registration. Check tests and current source for the verified subset; UI availability is explicit.

## Reviewing a file

Open **Detections** or **Quarantine** and select a row to inspect its source, path, signature and available file metadata. **Host history** indexes local ClamAV scan logs and caches the results privately. The inspector can explain recorded evidence using Apple’s on-device Foundation Models on supported Macs with Apple Intelligence enabled.

**Release to Original Path** shows the stored file and destination for confirmation. Managed vault items undergo an integrity check. Host quarantine moves can be reversed when the recorded regular file is still present in a recognized quarantine directory and the original destination is available on the same volume.

**Settings → Exclusions** manages file and directory exclusions and exact database signature exceptions for the app-owned engine. A signature exception applies to every file scanned with that engine. The inspector offers a narrower exact-path exception for an individual file.

## Build
Requires macOS 15+, Xcode 27.2 / Swift 6.4.2 or compatible newer stable Mac toolchain. See [signing and development modes](docs/build-signing.md).

```sh
swift test
CONFIGURATION=debug scripts/build-app.sh
open 'artifacts/ClamAV for Mac.app'
```

The background service owns its ClamAV daemon, socket and definitions. Source-only development can bootstrap from a local engine. The bundled ARM64 build uses the private macOS 15 runtime from [the engine build recipe](docs/engine-build.md), without a Homebrew runtime dependency. Ordinary users must not need Homebrew or a separate CLI installation. Existing signed definitions can be verified and copied once; FreshClam then maintains the private database.

CLI development entry points:

```sh
swift run clamav-mac status
swift run clamav-mac scan -- /path/to/a/file
# Full scope uses root filesystem boundaries; / is the default without paths.
swift run clamav-mac scan --full -- /
```

The service state is user-scoped and exclusively owned by a background service. The console and CLI share it through versioned, bounded local IPC. Developer ID builds validate the client/service team and bundle identifiers; unsigned source builds require explicit development mode. This user-owned service is not a root-owned tamper-resistant security boundary.

## Remaining release requirements
- Root-owned privileged service installation and production tamper resistance. Per-user IPC, daemon supervision and daily scheduling are implemented.
- Intel/universal engine validation and atomic application updates. An ARM64 runtime bundle, owned definitions and automatic FreshClam checks are implemented.
- Real-time Endpoint Security extension, Apple's grant, activation and Full Disk Access approval.
- Signed/notarized single installer, upgrade/rollback and end-to-end tests.
- Broader end-to-end coverage on supported macOS releases. Inaccessible files, cancelled scans and archive limits already remain explicit errors.
- Broader DMG/container coverage validation; FAT64 both-endian dispatch and inner-slice detection are tested. No claim of comprehensive APFS/LZFSE scanning yet.

FSEvents observation is not execution prevention. Real-time protection must remain unavailable in the console until a granted ES extension is running and its enforcement has been tested.

## Safety and licensing
No automatic deletion based on a signature label. Malware, PUA, heuristics and EICAR test signatures remain distinguishable. Quarantine actions require recorded findings and integrity checks. Files and user telemetry are not uploaded by this project.

GPL-2.0; see LICENSE and THIRD-PARTY-NOTICES.md. Preserve ClamAV's upstream license/notices and provide required source/build scripts with distributed modified binaries.
