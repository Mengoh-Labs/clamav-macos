# Service signing and development builds

The app uses a per-user LaunchAgent and Unix socket. This is not a root-owned or tamper-proof service. Endpoint Security enforcement and a privileged helper are separate shipping requirements.

## Release signing contract

Sign all three executables with the same Developer ID Application Team ID:

| Product | Required signing identifier |
| --- | --- |
| Native app | `com.mengohlabs.clamav` |
| CLI | `com.mengohlabs.clamav.cli` |
| Background service | `com.mengohlabs.clamav.service` |

The service derives its Team ID from its validated signature and accepts only the app and CLI identities above from that team. The client also validates the service identity. Peer validation uses the kernel-provided socket audit token rather than a reusable process ID. A configured `pinnedClientTeamID` must match the executable's own Team ID when present; it never enables an unsigned fallback.

The bundled helper belongs at `ClamAV for Mac.app/Contents/Helpers/clamav-service`. The helper and all resolved parent directories must be owned by the current user or root and must not be writable by group or others. Root-owned sticky temporary directories are recognized. The exact root-owned, admin-group `/Applications` directory may have group write permission only after the helper passes its required signing identity; nested app directories and the executable remain protected, and world-writable installation roots are rejected. A valid signature does not bypass the path checks. Re-sign nested engine binaries and libraries before signing their enclosing app, then verify the final bundle and notarize the distribution.

Code identity narrows direct IPC clients. It is not a security boundary against the same user, who can launch the approved CLI or change user-owned state. Production privilege separation still requires a separately authorized, root-owned helper with its own authorization policy.

## Explicit unsigned development

Unsigned access is disabled by default. A Debug build's no-argument `AntivirusConnection()` explicitly selects development mode with `#if DEBUG`; release builds do not. A source-only caller can select it explicitly with:

```swift
let connection = AntivirusConnection(allowUnsignedDevelopmentClients: true)
```

Test fixtures use `ServiceConfiguration(allowUnsignedDevelopmentClients: true)` and avoid installing a LaunchAgent. A manually launched unsigned service requires `--allow-unsigned-development` after `--run`. Automatic development bootstrap passes that flag into the exact per-user LaunchAgent definition.

If the service has a Team ID or an explicit Team ID pin, the signing requirement remains mandatory even when the development flag is present. Do not add an automatic fallback after a signature failure.

The LaunchAgent label is `ai.mengoh.clamav.service`; its plist is stored in `~/Library/LaunchAgents/ai.mengoh.clamav.service.plist`. SIGTERM and SIGINT request graceful shutdown, which cancels active work and stops the owned daemon. An app upgrade must reload the agent so an old in-memory service cannot continue using an earlier protocol or policy.

## Signing on another Mac

Build on the source host with `SIGN_IDENTITY=-`, transfer the compiled `.app` using an archive that preserves its bundle layout, and run `SIGN_IDENTITY=<Developer-ID-identity> scripts/sign-app.sh "/path/to/ClamAV for Mac.app"` on the signing Mac. This signs the relocated engine libraries and helpers before the host app and verifies the complete bundle. No private key is copied.

The app bundle records `MLSourceRevision` (with a dirty suffix when applicable) and `MLBuildFingerprint` (SHA-256 over ordered source/resource, Package.swift and packaging metadata inputs). The console footer identifies the actual build without presenting an unrelated clean Git revision for uncommitted development code.
