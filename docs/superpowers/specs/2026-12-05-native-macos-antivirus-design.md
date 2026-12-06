# Native macOS Antivirus

Build a standalone, open-source macOS antivirus for Mengoh Labs, based on an upstream-tracking ClamAV fork. It must become a complete Mac product with a native console, background scanning, safe quarantine/restore, scheduled scans, signed definition updates, Finder actions, and Endpoint Security real-time enforcement.

## Decisions
- Swift 6.4.2, Swift 6 language mode, SwiftUI/Observation, macOS 15 or newer.
- GPL-2.0 frontend/service and GPL-compliant ClamAV fork, preserving upstream notices and third-party licenses. Talos signature distribution is an external service, not a forked backend.
- Separate Swift service/UI from the ClamAV parser process. Keep engine updates easy to merge. Prefer a small macOS integration patch set over replacing engine internals.
- Native navigation, responsive tables, accessible light/dark appearance, paths and actionable detection context. No webview dashboard or claims of protection based solely on a running process.
- Malware, PUA, heuristics, and test signatures have distinct types. Reports preserve scan errors and partial coverage. Full access and approval requirements are visible.
- Exclusions match a precise file or directory boundary, persisted and reviewable. Do not disable broad signature families to silence one test corpus.
- Quarantine uses private, non-executable storage, hashes and durable metadata; refuses symlinks, restore collisions, altered items, and paths outside its vault. A scan result cannot authorize arbitrary file deletion.
- Real-time enforcement requires a separately signed Endpoint Security extension and Apple's grant. FSEvents monitoring is useful but cannot be called execution prevention.
- Shipping uses a signed, notarized installer with bundled engine/runtime, helper authorization, migration and rollback. Homebrew is permitted only as a development engine source.

## Approaches
Direct libclamav linkage simplifies calls but embeds complex parsers inside the Swift service. A supervised ClamAV process provides failure isolation and follows upstream releases. We choose the supervised process, authenticated local IPC for privileged actions, and a dedicated ES extension for real-time interception.

## Completion requirements
An EICAR scan and clean control, cancellation, inaccessible paths, progress/history, definition-update failure, quarantine/restore integrity and collisions, exclusion boundaries, scheduled execution, Finder integration, signed installation, and real-time activation/enforcement/rollback must be demonstrated. Unimplemented capabilities must show unavailable rather than healthy. No production-ready claim until these checks pass.
