# Local data contracts

`av-snapshot-v1.schema.json` defines the public JSON emitted by `clamav-mac status`. UUIDs are stable record identifiers; timestamps use ISO8601 in CLI JSON. Paths are host-local and must not be uploaded without explicit user direction. Private on-disk state additionally carries integrity evidence and restoration metadata; it is not a telemetry or public API.

A completed scan is an execution outcome, not a claim that unsupported formats or inaccessible folders were inspected. Failed/cancelled scans retain findings and errors. `scannedFiles` counts successfully inspected regular files, not every enumerated entry. Heuristic/PUA/test findings remain distinct. Unknown real-time status must not imply prevention.

Breaking changes require a new contract version. Additive optional fields require matching consumer updates and compatibility tests. Authenticated service IPC uses a separately versioned envelope and validates method, payload and peer before dispatch.

`scan.skippedEntries` is optional and additive. It counts encountered exclusions, symbolic links, special files, duplicate directory aliases and skipped subtree roots; it does not estimate files beneath a skipped directory. An absent field means the count was not recorded (legacy), rather than zero. A scan with skipped entries has partial scope even when its inspected files complete. Archive/file size limits are coverage errors, never malware findings.
