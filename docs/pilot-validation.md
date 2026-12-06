# Local macOS pilot validation

This is a development pilot, not a production antivirus release. The native console, CLI and per-user background service share durable state and an app-owned ClamAV engine. Real-time Endpoint Security enforcement and a privileged helper are not implemented.

## Verified controls

- 76 integrated Swift tests passed (51 Core, 23 IPC and 2 native layout tests), including the full suite with `CLAMAV_LIVE_TEST=1 CLAMAV_SLOW_IPC_TEST=1 swift test`; the optional IPC regression deliberately waits 61 seconds to exercise an update response longer than the former one-minute client deadline.
- Private ARM64 runtime for macOS 15: all 24 engine/dependency Mach-O files declare macOS 15.0; the 17 files selected for the app are relocated and audited without Homebrew load-command dependencies or absolute build-directory search paths.
- Both-endian FAT64 dispatch, inner-slice detections, malformed-table controls and legacy universal binaries: 15 engine regression methods passed. The configured engine CTest suite passed 8/8.
- Developer ID signed app, CLI, service and nested engine; final bundle passes strict deep signature verification.
- On a current Apple Silicon Mac: signed app-owned daemon starts, reads independently verified definitions, clean file returns exit 0, EICAR returns exit 1 and is classified as a test signature. Quarantine removes the disposable source and restore returns identical bytes.
- A disposable copy of a real downloaded file retained `com.apple.macl`, `com.apple.provenance`, `com.apple.quarantine` and last-used metadata through scan/quarantine/restore. The user's source file was untouched. Unsupported group ownership was refused before removing its source.
- FreshClam updated the owned database to the current day's release and reloaded the daemon. Automatic update success is durable across restart; explicit path exclusions also persist.
- Native console visibly reports the available engine, definition freshness and detection columns. The actual SwiftUI console fits 36 populated layout cases: six pages at 640×480, 760×600 and 1120×760 with the sidebar visible and hidden, including selected long-path details. Installed-app checks verified light appearance, returning from Light to System/Dark, sidebar collapse, native table selection and the unified titlebar.
- Conflicting optional UnRAR library copies are rejected by the packager before copying.

## Scope and release gates

Execution on an actual macOS 15 host and Intel/universal validation remain pending. A deployment target is not proof of execution compatibility. The existing external antivirus installation is retained during development; the pilot does not take ownership of it.

Before a production release: finish a root-owned helper with authorization and race-safe remediation, granted and activated Endpoint Security enforcement, notarized single installer with upgrade/rollback, supported-OS end-to-end coverage and full binary distribution/license compliance. There is no public binary release or claim of full-disk access, tamper resistance or execution prevention.

Full Scan policy skips narrowly verified pseudo-filesystems and named OS auxiliary mounts, keeps external/inaccessible coverage errors, and prioritizes public user-data trees before sealed OS paths. Root-scan completion still depends on access permissions and bounded traversal; no whole-host clean claim follows from a partial or cancelled run.

A controlled full-root traversal (`scan --full -- /`) on the pilot Mac reached a disposable EICAR marker in the current user's Downloads after 14 inspected files. It was then intentionally cancelled: zero coverage errors at cancellation and no traversal-cap exhaustion. The marker was removed. This proves prioritized user-data traversal, not completed whole-disk coverage. The native file picker also completed a clean Downloads-file scan and showed its result in the console.
