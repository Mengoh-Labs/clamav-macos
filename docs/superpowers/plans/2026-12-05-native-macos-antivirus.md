# Native macOS Antivirus Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a complete, native Mac antivirus around the ClamAV fork.

**Architecture:** An isolated scanner process feeds typed durable state to a Swift service and SwiftUI console. A separately granted ES extension handles real-time policy.

**Tech Stack:** Swift 6.4.2, SwiftUI, Foundation, CryptoKit, ClamAV, Endpoint Security, launchd, ServiceManagement.

**Spec:** docs/superpowers/specs/2026-12-05-native-macos-antivirus-design.md

## Global Constraints
- Source/builds stay on the NAS; use GitButler for change management.
- GPL-2.0; preserve notices. No credentials, telemetry, or local fixture contents in the public repository.
- Accurate coverage and availability; no fake healthy status.
- macOS 15+, strict Swift 6 concurrency.

## Review Focus
Untrusted file paths and symlinks; restore collisions and quarantine races; scanner failures/cancellation; daemon or database absence; inaccessible scan roots and stale definitions. Every owning backend test group must exercise these cases.

### Task 1 — Scanning and durable state
- [x] Implement AntivirusService actor consuming Models.swift with snapshot(), scan(paths:kind:), cancelScan(), updateDefinitions(), saveSettings(_:), quarantine(_:), restore(_:), deleteQuarantine(_:).
- [x] Add parser and boundary tests, then process lifecycle and persistence tests.
- [x] Execute real clean/EICAR controls without deleting user data.

### Task 2 — Native console
- [x] Implement SwiftUI navigation for Overview, Scan, Detections, Quarantine, History, Settings; a menu-bar control and file picker.
- [x] Consume typed AVSnapshot through authenticated service IPC only; keep work off MainActor, show errors and explicit real-time-unavailable status.
- [ ] Build and inspect several window widths and both appearances.

### Task 3 — OS integration and distribution
- [x] Add CLI, app bundle and Finder scan entry point; validate engine trust, private daemon and scheduler controls. Runtime repeatability was checked for one recorded ARM64 build environment.
- [x] Bundle and relocate the private ARM64 engine, Developer ID sign the app/helpers and run local clean/EICAR/quarantine/restore/update controls.
- [x] Build authenticated per-user service IPC with peer audit-token code identity and managed daemon PID pinning.
- [ ] Finish the root-owned privileged helper and installer authorization boundaries.
- [ ] Add ES extension, signing profiles and real-time tests after grants are available.
- [ ] Bundle the engine and dependencies, sign/notarize, install, verify activation, update and rollback.

### Task 4 — Review and publish
- [ ] Run full Swift tests, audit license/notices and public contents; obtain independent review.
- [ ] Commit/push reviewed source to Mengoh-Labs/clamav-macos and keep upstream engine provenance in Mengoh-Labs/clamav.

## Current development milestone

Functional review fixes passed 74 integrated tests, including the optional 61-second update response regression. The native console follows Omniflow layout with official ClamAV identity; see docs/design-reference.md. Final visual/runtime checks and source publication are recorded separately in docs/pilot-validation.md. Full production completion remains gated by the unchecked privileged helper, Endpoint Security and installer work above.
