# Local data contracts

`av-snapshot-v1.schema.json` defines the public JSON emitted by `clamav-mac status`. UUIDs are stable record identifiers; timestamps use ISO8601 in CLI JSON. Paths are host-local and must not be uploaded without explicit user direction. Private on-disk state additionally carries integrity evidence and restoration metadata; it is not a telemetry or public API.

A completed scan is an execution outcome, not a claim that unsupported formats or inaccessible folders were inspected. Failed/cancelled scans retain findings and errors. `scannedFiles` counts successfully inspected regular files, not every enumerated entry. Heuristic/PUA/test findings remain distinct. Unknown real-time status must not imply prevention.

Breaking changes require a new contract version. Additive optional fields require matching consumer updates and compatibility tests. Authenticated service IPC uses a separately versioned envelope and validates method, payload and peer before dispatch.

`scan.skippedEntries` is optional and additive. It counts encountered exclusions, symbolic links, special files, duplicate directory aliases and skipped subtree roots; it does not estimate files beneath a skipped directory. An absent field means the count was not recorded (legacy), rather than zero. A scan with skipped entries has partial scope even when its inspected files complete. Archive/file size limits are coverage errors, never malware findings.

Signature exceptions are an additive optional settings field, signatureExceptions.
An absent field decodes as no exceptions for legacy state/snapshots. Each entry
has version: 1, a stable UUID id and one exact, case-sensitive canonical
database signature. Unsupported entry versions, duplicate names/IDs, more
than 1000 entries and unsafe signature syntax are rejected. The display-only
.UNOFFICIAL suffix is removed before storing/applying a name. Runtime
Heuristics.* alerts are not database entries and cannot be ignored this way.
No wildcard, family, path or hash-based ignores are accepted.

Only the owned engine applies these entries, via its private
mengoh-signature-exceptions.ign2 database. Signature changes restart the owned
child; failed changes restore the previous database/policy before settings are
reported saved. External-engine changes are rejected. Ignore-list files alone
never count as installed detection databases. This adds no IPC operation or
breaking envelope change; the settings model and snapshot v1 schema evolve
together under the existing additive-field compatibility rule.

The signed CLI accepts `respond -- /absolute/file` for one local file. On successful processing it emits `malware-response-v1.schema.json` as JSON on stdout. Use the outcome to distinguish a clean inspection, review-only finding, verified quarantine, incomplete coverage, and failed response. A transport or validation failure exits nonzero and must never be interpreted as a clean inspection. Scan and vault UUIDs correlate the receipt with retained history. Each request scans the current file; retries after quarantine may report incomplete because the original file has moved.

Standalone Downloads monitoring is off by default. Enable it in Settings → Detection and save. The per-user service samples the directory every five seconds and queues new or modified regular files after two matching observations. Existing files at enable or service restart are the baseline. Subdirectories and symlinks are outside this mode. It is asynchronous post-write inspection, and requires access to Downloads.
