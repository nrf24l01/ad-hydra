# Decisions and contract audit

## 001 — Implement in the supplied workspace
The handoff files are all untracked and there is no existing executable code or commit to isolate. Work stays in the supplied directory so the original specification remains available. No existing documents are removed or committed without instruction.

## 002 — Contracts describe implemented features
The original REST draft advertises the complete future product. Preserve it verbatim as `contracts/openapi.future-draft.yaml`; `contracts/openapi.yaml` is now generated from Core's actual annotated handlers. This intentionally removes unimplemented paths from the active snapshot before public adoption. The draft's login/logout, filter and farm schemas remain reference material, not functionality claims. The legacy notes incorrectly mention roles in JWT validation; SPEC.md's equal account rights wins. REST arbitrary JSON values and protobuf typed values will need explicit numeric/bytes mapping in Phase 2/3.

The canonical protobuf compiles without changes to existing field numbers. Additive status fields 9/10 report rejected flows and dropped UDP datagrams. Diagnostics is not registered; rule/plugin/critical-stream RPCs in the draft return explicit UNIMPLEMENTED until their phases. They are not completed features. Keep the package v1 and preserve existing fields for subsequent phases.

## 003 — Bounded raw relay first
Phase 1 accepts numeric IP:port endpoints and the `raw` profile only. Unknown bytes (including encrypted streams) pass unchanged; no false parsed-message claims. Domain validation rejects duplicate IDs/listeners, zero ports, unspecified/multicast upstreams, and direct relay loops. Bootstrap config is operator-controlled; the authenticated local Core is the service configuration authority. There is no probe or arbitrary packet injection API.

Services <=128, global TCP+UDP flows 1..8192 (default 1024), config/state/gRPC control payload <=256 KiB, TCP buffers 16 KiB per direction, UDP datagrams <=65535 bytes with no per-client send queue, telemetry ring 1024 events, four subscribers with 16 queued batches each, 32 local gRPC connections and 16 streams per connection. UDP overload is lossy and counted; mappings expire on bidirectional inactivity. TCP read/write idle timeout is per direction, including after half-close. Connection rejection and all telemetry/datagram losses are observable through status. Normal flow events are lossy metadata, with no payload capture.

## 004 — Last-good snapshots and local authorization
Prepare every added listener before persistence or live mutation. Reuse existing bound endpoints when upstream changes; accepted TCP connections retain their old upstream. UDP mappings reset when that listener's config changes. Persist a bounded snapshot plus actor/request provenance via 0600 create-new temporary file, fsync, rename, and directory fsync before ACK. Exact same-revision replay is idempotent; older or conflicting same-revision snapshots fail. A restart prefers persisted state over bootstrap configuration. Corrupt state fails startup, never silently resets. Local config directories must be provisioned by the operator.

Unix socket mode is 0600 and peer UID is checked (default Proxy effective UID). Same service UID is supported initially; separate service UIDs require an explicit operator-managed socket ACL plus `allowed_core_uid`. Only an owned stale socket is replaced; an active socket, non-socket or foreign socket is refused. Phase 1 provenance is stored for the last snapshot and logged; it is not the append-only SQLite audit trail required in Phase 2. Management REST is loopback-only until authentication exists.

## 005 — Build and resource evidence
Use tested Rust 1.99.0, edition 2024; Cargo.lock pins dependency resolution. Two build jobs and two runtime worker threads per binary. Swagger assets are embedded from the vendored crate, without a deployment-time Node runtime or CDN. Host measurements are reported with conditions; they are not validation of a 2-vCPU/2-GiB target unless run on that target. SQLite/WASM/filter/frontend crates are added only with their real phase implementations.

## 006 — Implemented control plane supersedes initial phase notes
The Phase 1-only statements above describe that milestone. Core now owns Argon2id/Ed25519 authentication, 60-second access tokens and rotating absolute10-hour refresh sessions; append-only SQLite audit; services/filter CRUD; traffic indexing/SSE; protocol upload/activation; Farm and Flag Manager APIs. The SPA is small native ES modules embedded in Core, with generated OpenAPI endpoint helpers and TypeScript declarations. No deployment Node runtime is needed. Native rustls HTTPS avoids requiring a third always-running process. REST numeric parsed fields represent int64/uint64 as strings to preserve browser precision.

Only Core owns SQLite. The service/filter desired snapshot is one transactional aggregate in the service repository to preserve cross-feature references. Filter HTTP handling remains a separate vertical module. Core serves only loopback, with explicit HTTPS origin and secure refresh cookies. UDS actor metadata is attribution; Unix peer UID is the credential.

## 007 — Contract compatibility and bounded payloads
Active OpenAPI is generated from annotated handlers and diff-checked; the original future draft stays preserved. Canonical protobuf adds atomic `ApplyConfigSnapshot` (service and rule revision/provenance agree), status counters9..13 (connection/datagram/rule/critical/sample losses), explicit `CaptureSample`, and saved-sample `TestProtocol`. Existing field numbers and methods remain. ProxyDiagnostics, plugins and critical streams are now implemented. No generated source is checked in. Saved service/rule state is capped2MiB; bootstrap JSON256KiB; module uploads4MiB, decoded messages64KiB, admission limits and per-method message bounds apply separately.

## 008 — Parsing and enforcement
Raw remains transparent. Native HTTP supports complete strict HTTP/1.1 requests, not responses, chunked, upgrade, HTTP2 or TLS decryption. Buffers cap64KiB, headers16KiB, bodies49152bytes, pending request deadline5seconds. Complete valid prefixes are evaluated before fallback for malformed suffixes. Unsupported framing falls back unchanged, with diagnostic metadata; Expect is passed through to avoid100-continue deadlock. Blocking a later pipelined request closes the connection rather than injecting an out-of-order response.

WASM is import-free, interpreter-hosted, checksum-validated, fuel/memory/output bounded. Existing sessions retain versions; eight guest sessions and sixteen installed versions cap memory. SDK is independent of binaries. ABI1 exchanges bounded JSON in guest memory; internal gRPC transfers typed parsed events. Unknown original message size is0. Native generic declarative framing profiles beyond raw/HTTP are not yet exposed; the real Rust WASM example implements u16 big-endian length framing.

## 009 — Critical replay and explicit samples
Normal metadata is lossy; cumulative rule hits reconcile separately. Defensive flags use a2MiB live durable spool with another2MiB atomic-write budget and bounded64-command admission, separate from normal events. The spool keeps its own persisted epoch across process restarts; status process epoch still identifies restarts. ACK follows durable flag/loss persistence plus Core epoch/sequence highwater. Sixteen historical spool epochs are bounded and fail closed on exhaustion. Admission is not fsync: a crash can lose unflushed queued observations. Exhaustion/loss is visible, never unlimited guaranteed delivery.

Raw samples record the next chunk only after an authenticated audited request for a live flow. Sixteen pending captures, sixteen queued writes,256 disk slots of16KiB and30-second expiry cap storage4MiB. UUID generations expire across restart. REST410 represents pending, expired, evicted or absent samples. Samples are separate on-demand diagnostics, never a raw stream. Configured-service probes cap request/reply4096bytes, concurrency1 and5seconds; no destination address is accepted from HTTP.

## 010 — Farm and submission adapters
Immutable exploit uploads are bounded2MiB; one transient worker executes numeric allowlisted targets. Linux bubblewrap namespaces plus delegated cgroup v2 CPU/memory/PID controls are required; missing setup fails without unsandboxed fallback. Current networking adapter supports IPv4 TCP and per-target execution; multi-target batch and UDP jobs are explicitly rejected. The supervisor owns a fixed-destination Unix bridge; workers have no host network route or submission credentials. Scheduled transitions use system actor with the initiating user preserved.

Flag matching is operator-configured, at most256bytes per flag. Defensive findings are own_exposed and never eligible for submission. Captured/manual findings require an enabled explicit target. Hash/category deduplication, durable queue, stable external idempotency IDs, at most 10 attempts with backoff are real. HTTP JSON and TCP JSON-lines adapters are bounded plaintext protocols for trusted local endpoints/tunnels. Custom/batch/native HTTPS checkers remain unimplemented. Raw checker replies are replaced with redacted outcome summaries to avoid echoing flags/credentials; this is an intentional privacy tradeoff from preserving arbitrary raw response bodies.

## 011 — Fixed-window rate limits
`rate_limit` is implemented with key, requests, window_ms and transport-valid on_exceed. Snapshot-wide cardinality is1024, key values scalar and<=256bytes, window50ms..1hour. Missing keys do not match. Capacity exhaustion follows on_exceed and emits explicit loss metadata. Shadow evaluations update counters without enforcement. A rule snapshot replacement resets rate windows. Units are inspection decisions: complete supported HTTP messages, UDP datagrams and raw TCP connection/read decisions; this is not byte shaping or a bandwidth guarantee. Prefer safe HTTP message predicates for request-rate limits.

## 012 — Offline maintenance audit
The `hydra-core apply` recovery command is a Core-owned CLI mutation, so it opens the configured private Core SQLite database and writes intent before the Proxy call plus result afterward, with matching local_cli UID/request identity. It cannot bypass audit merely because the HTTP daemon is stopped. It remains an offline recovery tool: a direct Proxy snapshot can diverge from Core's desired revision and needs an operator reconciliation through Core; ordinary service changes belong to REST/UI. Read-only CLI status does not require SQLite.

## 013 — Completion of previously deferred surfaces
The earlier phase limitations record historical delivery boundaries. Generic raw/delimiter/fixed-size/length-prefix profiles are now immutable uploaded versions using the same tested activation mechanism as WASM. Additive protobuf InstallProtocol fields7/6 carry framing JSON/schema metadata; optional WASM hydra_metadata exports preserve ABI1 compatibility. Additive DeactivateProtocol restores the configured service parser for new flows while existing sessions retain their decoder. Completed idempotency keys cannot remove a later activation. Native and WASM schema metadata stays bounded and is validated once at install.

Farm now implements per-target/batch IPv4 TCP/UDP fixed endpoints, aggregate deadlines, explicit batch target provenance and immutable retry attempts. Duplicate endpoint aliases in batch are rejected. Runtime directory guards clean up on cancellation after worker group termination. These new worker paths were not executed after the user's restriction on exploit-execution tests; pure framing/validation and SQLite checks are separate evidence from kernel enforcement.

Checker adapters now include verified HTTPS with an operator-pinned DER CA and declarative CustomTcp atomic batches. Endpoint and credentials remain operator-only; no adapter executes code. Bounded redacted response bodies/status preserve outcome evidence. Unknown triage requires explicit authorized target provenance. A defensive observation quarantines pending matching-digest submissions; an already-sent external request cannot be recalled. External idempotency remains a checker responsibility.

## 014 — HTTP provenance, typed values and operator controls
All mutating API dispatches retain a correlated durable intent/result audit, including rejected operations, in addition to transactional feature audit. Unauthenticated attempts use a service observer identity. Timeout/overload errors retain JSON error shape and request IDs. Results cannot turn multi-process operations into atomic transactions; callers must check persisted operation state after timeout. Sensitive settings/configuration export reads are audited and contain no signing/checker secrets.

Users can edit/reset/deactivate/reactivate any account with optimistic revisions; creation initially remained CLI-only (superseded by the authenticated creation amendment below). Password changes and deactivation revoke sessions. Bulk filter changes validate the entire bounded selection and commit one snapshot revision; each selected rule retains before/after audit. Saved-field creation reads the exact typed value from Core storage, creates a shadow rule, and still requires testing before enforcement.

Parsed int64/uint64 REST values now serialize as decimal strings, including rule snapshots; readers accept previous numeric JSON for stored-state compatibility. Protobuf still uses native signed/unsigned64. Existing rule edits may require repeating the saved-traffic test because canonical fingerprint representation changed. No protobuf fields were removed or renumbered. Migrations10–14 are ordered and checksum-verified by Core only.

## 015 — Separate deployment identities and measurements
Production units now use separate hydra-core/hydra-proxy identities with a shared control group, explicit mode0660 UDS and exact configured Core peer UID. Core state remains private to its UID; Proxy does not gain database/key access. Development retains mode0600/same-UID defaults. No host account or systemd installation was performed.

A reproducible loopback benchmark records actual cgroup limits, app CPU affinity, RSS/CPU, verified payloads and telemetry loss. A two-CPU/2GiB scope on a larger machine is documented as constrained-host evidence, not a physical target-machine claim. Short runs cannot establish long-term memory growth guarantees. See docs/PERFORMANCE.md.

## 016 — Vue bundle embedded by Core
The requested Vue 3/TypeScript console replaces the hand-maintained browser JavaScript while retaining the existing HTTP contracts and two-process deployment. Bun/Vite are build tools only. A frontend build produces ignored `frontend/dist`; Core's Cargo build embeds its document and hashed assets through a generated `OUT_DIR` map. Cargo deliberately does not install dependencies or run Vite. Missing or older bundles fail with an explicit frontend build command. Freshness compares input/output modification times rather than introducing an additional hashing dependency; preserved timestamps require the documented clean frontend rebuild discipline.

The asset tree rejects symlinks/nonregular files and enforces 256-file/32-MiB build limits. Runtime serving performs exact embedded URL lookup with MIME/nosniff headers, immutable asset caching and a revalidated root document. Hash routing preserves refresh/navigation without a catch-all HTML response for unknown paths. No Rust application dependency direction, public API field or protobuf method changes for this migration. The opt-in browser smoke hides the dist directory while exercising the actual binary, proving frontend deployment files are unnecessary.

## 018 — Session-first traffic workspace
The requested primary view is now a service dropdown above a left-hand TCP session list, with selection opening a Wireshark-style stream pane on the right. Decoded directional messages and explicit ASCII/hex byte samples use authenticated endpoints. No continuous raw packet telemetry or fabricated wire reconstruction was added. The old table/JSON-first presentation is replaced while field inspection, comparison, capture and saved-field filter creation remain available.

The existing traffic query gains optional `newest_first`, default false. True sorts by descending ingestion sequence and treats `after` as an exclusive older-than sequence. Existing default ordering/cursors remain compatible; callers must preserve query order between pages. The sidebar opts in so current sessions appear first and older pages remain stable when new connections arrive. This is an additive OpenAPI change, with no protobuf or database migration. UI request generations, bounded previews and cleanup prevent stale service responses or polling tasks from crossing session/navigation boundaries.

## 019 — Passive native HTTP responses in the conversation

Native HTTP request filtering previously bypassed server-direction decoding entirely. Add independent bounded response state to the native decoder and explicitly feed it from the TCP return path, including EOF for close-delimited replies. Failure disables only response inspection, preserving pending client bytes and request enforcement. Support HTTP/1.0 and 1.1 response status, Content-Length, chunked transfer, HEAD, informational/no-body statuses and connection-close framing. Response inspection holds at most 64 KiB per flow, with at most 128 outstanding request methods; unsupported/oversize responses keep forwarding unchanged and emit a decoder error. Plain UTF-8 text/JSON/XML bodies expose at most 4096 bytes as a decoded `http.body_text` field, with body length, content type and explicit preview truncation; compressed/binary entities are not rendered as text. No arbitrary headers (especially cookies/auth) or raw packet streams are exported. This is passive inspection, not safe response-block enforcement. Existing parsed-event wire/API contracts need no schema change; the native field registry gains additive typed response fields. Historical unindexed responses cannot be reconstructed.

## 020 — Live parsed traffic, complete bounded HTTP headers, and app port mapping

The Traffic page consumes authenticated Server-Sent Events from Core for committed parsed flow/message/loss events. Core publishes only after durable SQLite commit; the stream carries parsed events, never raw packet bytes. On reconnect, the UI reconciles from the REST message API and keeps the newest 500 conversation messages; events remain bounded by existing parser, queue, and SQLite limits. A `ready` frame flushes the HTTP response immediately. Live flow arrivals appear in the session list without polling.

For supported HTTP/1.x messages, initial headers and chunked trailers are now retained as ordered typed name/value pairs, preserving duplicate fields, original casing, and whitespace, and displayed in Traffic. Each initial header/trailer section remains capped at 16 KiB/128 fields, text preview at 4096 bytes, and a stored event row at 64 KiB to match existing SQLite constraints. This supersedes ADR019's decision to omit headers: full parsed headers are available to every authenticated user because Hydra grants equal full privileges. Headers can contain credentials/cookies and inherit that access policy. Unsupported/malformed messages and HTTP/2/TLS remain outside this parser.

Service forms separate the client-facing proxy listener (default `0.0.0.0:9000`) from the application backend (default `127.0.0.1:19000`); operators move the application first, and Hydra does not reconfigure it. Python exploit manifests may contain up to 32 exact `name==version` package pins. `uv` prepares wheels-only, bounded, cached offline environments before the worker is started; package preparation and exploit execution both remain behind the configured fail-closed Linux sandbox. No exploit was run as part of implementation verification.

## 021 — Bounded gzip history for completed TCP flows

The operator requested inspection after a TCP stream has closed. Extend the previous on-demand-only byte sample into per-service automatic retention, enabled by default and switchable live. Proxy keeps the latest 64 KiB per direction for at most 256 active histories, submits completed records through a 64-entry nonblocking queue, and stores gzip payloads in its private state directory. Records expire after 24 hours; oldest records are evicted above a 100 MiB compressed-payload quota. Decompression is capped at 128 KiB. Queue or storage loss does not delay forwarding and increments the history loss counter; tail truncation and byte totals are returned with each completed history.

Core continues to receive parsed telemetry only. It fetches bytes on demand through `ProxyDiagnostics.GetFlowHistory` and exposes an authenticated, audited flow-ID-only REST route; the response contains two directional segments and cannot select a network destination. Existing saved parser messages provide decoded conversations after closure. Raw views default to hex, with explicit UTF-8/ASCII choices. Existing one-shot next-chunk samples remain for live sessions. Service snapshots are JSON, so the default-on field is serde-compatible without a SQL migration. History and parsed-message retention are separate: Proxy history lasts at most 24 hours while Core's existing message retention policy remains authoritative.

## 2026-10-17 — Farm service/team catalog, explicit host runtime and gzip logs

The user explicitly changed the Farm requirement to ordinary host child processes, with Binary/Python/Bash uploads or pasted code, Python dependencies via uv, separately configured service ports and team IPs, direct-team selection, and gzip logs. This supersedes the earlier requirement that every exploit run must be isolated. Host execution is operator-selected in private operations configuration; the prior sandbox remains the default for other deployments and never silently falls back to host execution. Both modes retain configured-target selection, attribution, timeout/cancellation and bounded output. Host jobs inherit Core's OS privileges, not per-job sandbox resource or network restrictions. See `docs/farm.md` for interfaces and deployment semantics.

Farm catalog/run additions are additive migration0016. Legacy target/exploit/run records remain available, with old plaintext logs converted incrementally. Run pagination changes to newest-first row cursors; callers should restart pagination after upgrading. Gzip streams retain at most1MiB each; retention is7days/1,000completed runs/64MiB compressed output. No new permanent process, external database or public arbitrary-host run endpoint is introduced.

## 2026-10-17 — Durable Farm flag queue and editable Python batch submission

The user requested automatic regex extraction from Farm output, a persistent flag queue, and a Python submit script configured like Python exploits, with flags supplied as command-line arguments every 30 seconds. Migration 0017 adds a singleton revisioned config, durable collection clock and bounded gzip batch log history. Farm captures enqueue regardless of the legacy auto-submit switch; own-exposed digest quarantine and selected-run target provenance remain enforced. The editable Farm regex is independent of Proxy's defensive scanner pattern. No raw flags enter audit or submitter diagnostic output.

A configured uv host child receives up to 240 flags/60 KiB payload, no target arguments, and runs at most 120 seconds. One child runs per submitter, and one Farm worker may execute concurrently. Exit 0 acknowledges the whole batch; failures retry no sooner than 30 seconds, at most 10 attempts. Larger windows split into bounded calls. Config edits/pauses stop later chunks from claiming the old revision; active claims complete. Restart/persistence-error recovery preserves pending attempts. External success before a crash is necessarily at-least-once; script/checker idempotency handles duplicates. Existing operator checker adapters remain compatible when no Python config exists. No daemon, external database, protobuf change, or arbitrary-host run API was added. Details and reproducible acceptance commands are in docs/farm.md.

## 2026-10-17 — Live byte limits independent of decoding

The operator clarified that byte rules must stop a transfer while it is still arriving. Add host-owned `body.size` and `transfer.bytes` unsigned counters and evaluate size-dependent rules before forwarding each read. HTTP/1.x body counts reset per request and exclude headers/chunk framing; an independent bounded framing counter never stores body content and survives native content-decoder fallback. Other TCP profiles count received stream bytes per direction because arbitrary protocol request boundaries are unknown; UDP body size is each datagram and transfer size is cumulative per direction. Malformed HTTP framing becomes opaque stream accounting. A matching TCP limit closes the connection before forwarding the offending read; HTTP status injection remains limited to completely buffered HTTP requests.

Size metadata is carried in existing typed event fields, with closure-only metadata summaries for flows without decoded messages so raw rules can be tested against retained evidence. There is no protobuf/REST shape change, SQLite migration, raw packet stream or extra process. New filters default to transport blocking so selecting a live size field does not accidentally require complete HTTP buffering. Byte input uses exact unsigned 64-bit decimal/unit conversion, independent of text decoding and preview limits. See docs/rules-integration.md for field semantics and limitations.

### Nested group removal and explicit enforcement state

### Captured-traffic picker for filter rehearsal

The required exact-rule saved-traffic test was exposed as a JSON message-ID
prompt; enforcement shortcuts consequently failed for new or edited rules with
an opaque policy error. Keep SPEC's rehearsal requirement, but provide a session
and parsed-message picker scoped to the rule's service. Test and enforce reads
the current saved revision, tests that message, and submits a writable-fields-only
Enforce update when it matches. Revision conflicts and test failures prevent the
update; a no-match leaves the existing mode unchanged. Saving in Enforce mode
first saves Shadow and opens this dialog, with an explicit warning that the rule
will observe without blocking until enforcement is applied. Session choices are
bounded (25/page, 100 retained) and messages are bounded to 100 per session.
Existing REST handlers/contracts and the proxy data path are unchanged.

### Immediate filter activation — user product amendment, 2026-10-17

The user explicitly superseded the original shadow-first/test-before-enforce
policy: adding a rule should make it work directly. SPEC now reflects this.
Remove rehearsal prerequisites from create, update, single enable and bulk enable;
keep validation, optimistic revisions, audit attribution and Proxy ACK unchanged.
New UI rules default to enabled/Enforce; saving never demotes an enforced rule or
opens a required test dialog. Shadow and saved-message evaluation remain optional.
Existing modes are preserved; no mass promotion of existing Shadow rules. Keep
historical rule_tests records and the optional test API without a DB migration.
This supersedes earlier decisions making captured-traffic rehearsal mandatory.
The from-message creation endpoint also defaults to Enforce instead of Shadow;
this changes activation behavior while preserving request/response fields and
status codes. Its Explorer button and confirmation text now reflect activation.

### Traffic visibility, flag markers and service colors

The user requested blocked traffic hidden by default, flagged connections
highlighted, and a service-color line on stream cards. Console Show blocked is
opt-in; API include_blocked defaults to previous include-all behavior and filters
before pagination when false. A connection with any actual enforced block/drop is
classified as blocked, not a Shadow hit or an ordinary backend error. Metadata is
computed from retained events/indexes; no new unbounded state or storage migration.
Add compatible RuleHit.blocked field 5 and a domain hit indicator to distinguish
actual exceeded-rate-limit enforcement from allowed rate-limit matches. Legacy
normal block/drop hits remain recognizable; older rate-limit hits are ambiguous.
After durable critical commit, publish only redacted flag_detected SSE metadata,
never flag values. Lifecycle events hydrate indexes to cover cross-stream ordering.
Service stripes use a stable hashed HSL color, with text labels for service, Flag
and Blocked so color is supplementary. See docs/traffic-view.md for limits.

### Exact captured flags, operator batches and defensive vault removal

The user's flag workflow amendment supersedes the former mandatory 30-second
collection window and own_exposed vault retention. Preserve full UTF-8 regex
matches byte for byte and queue captured values while paused. Dispatch due
captures within about one second when enabled and idle, with configurable
1–240 flags per Python call. Manual durable requests select 1–5,000 queued/retry
flags while paused; the existing single worker splits them into bounded calls.
Retain retry backoff, redacted gzip logs, revision checks and actor auditing.

Migration 18 purges legacy defensive vault/triage/submission records, preserves
value-free detection metadata for Traffic highlights, and prevents reinsertion of
own_exposed vault rows. Move metadata incrementally to avoid duplicating its whole
SQLite table. Proxy omits defensive flag values in new critical spool records;
traffic bytes/history and rollback backups remain governed by their own retention.
Captured values and existing submitter configuration are preserved. Add optional
batch_size with default240, paginated /flags/page alongside legacy /flags, atomic
regex text import, and /submitter/run. Generated OpenAPI/frontend types reflect
these compatible additions. See docs/flags.md for limits and restart behavior.

### Flag text in the authenticated manager

The user explicitly requested original flag text instead of Digest in the table.
Expose optional value on the audited authenticated /flags/page response and render
it as escaped text with preserved whitespace in Vue. Keep SHA-256 digest for
deduplication/API compatibility, legacy /flags arrays redacted, and submission
logs redacted. This supersedes the earlier redacted-manager UI decision.

Explicit Submit on a failed captured flag requeues the same submission with
attempts0, a due-now timestamp and the requesting user. Only explicit actions reset
failed attempts; automatic duplicate captures do not. Accepted/inflight/queued
entries remain idempotent; a full pending queue rejects the retry atomically.

### Original submission diagnostics and streaming Farm logs

The user requested removal of [redacted flag] from Python submission diagnostics,
exact per-attempt input/output, Farm output beyond1 MiB, and new/existing flag
counts. New attempts persist the exact argv array and original stdout/stderr as
gzip; historical redaction cannot be reversed. Authenticated batch list returns
metadata summaries, detail returns bounded diagnostics; audit never copies raw
flags/output. Retention counts inputs as well as outputs (1,000/7days/64MiB).

Host Farm logs use32KiB gzip chunks and absolute byte offsets,64KiB compatibility
previews, and64KiB UI pages. Shared64MiB compressed/512MiB raw chunk quotas rotate
oldest history explicitly, avoiding a per-process1MiB cutoff or unbounded RAM.
Sandbox worker bounds remain, with all captured target output archived. Distinct
run/target/digest observations classify first-committed new flags versus already
captured values; repeats in one process do not inflate counts. Legacy counts are
partial and labeled. Observations contain no extra plaintext, cap at1million,
and cascade with run deletion. Migrations19–21 preserve existing configuration.

### Farm run table and modal logs

The user requested run time, actual teams, exploit/service names, duplicate/new
counts, state and actions in that order, with Logs opening a modal. Show the
start timestamp (creation time while queued) plus duration from start to finish;
running durations advance without counting queue time. Resolve catalog names in
Core so run history is independent of the currently loaded exploit editor page.
Team IPs come from the persisted run target snapshot, retaining the address used
even if its catalog IP changes; legacy targets/catalog removals fall back to
available names or IDs. Existing run list/detail responses gain optional display
metadata without a migration or removed fields. The shadcn dialog keeps existing
live paged logs/counters and restores keyboard focus to the invoking button.

### User identity, account creation and persisted settings (2026-10-18)

The user explicitly requested account creation in the console, superseding the original CLI-only rule. Authenticated same-origin creation shares CLI validation/hashing and quotas, audits the initiating account, and gives the new account identical full privileges. CLI bootstrap/recovery remains. Human provenance labels resolve UUIDs against the authenticated user directory; technical resource/request identifiers and captured values remain unchanged. Deleted/unavailable user references display Unknown user.

The Settings form validates and atomically replaces the actual bounded private operations file, with revision conflict detection, fsync, redacted intent/result audit and write-only credential keep/replace/clear semantics. Existing runtime state stays immutable until Core restarts; saved and running settings are shown separately. A dedicated Core-owned configuration directory allows rename without granting broad `/etc/hydra` writes. API users cannot select a file path. Farm table counters now share one New / duplicate column.

### Uploaded decoders in service configuration (2026-10-18)

WASM upload on Protocols registers an installed immutable version, which appears alongside built-ins and framing profiles in the service's searchable decoder field. Saving uses the existing service and protocol activation APIs; service snapshots retain a raw native fallback while the explicit versioned override determines parsing. The service table/editor resolve that override rather than falsely displaying raw. Rejected or not-yet-installed versions are excluded. Switching to a built-in removes the override after the listener snapshot applies. These API calls are individually audited and are not an atomic combined transaction: a partial failure says the listener was saved, preserves its assigned ID/revision, and permits retry without creating a duplicate service. New flows use the selected version; established streams retain their parser. Service creation adds an explicit `id` to its existing snapshot response, so transport-sharing listeners and canonicalized addresses cannot select an older service. Existing fields remain compatible. Activation state is refreshed before retry decisions to handle a lost acknowledgement.

### Normal gRPC response decoding budget (2026-10-18)

### Indexed gzip history eviction (2026-10-18)

Live Proxy profiling identified repeated whole-directory metadata scans on every completed TCP history as the CPU hot spot (about23,600 retained streams). The single history worker now rebuilds an ordered index once at startup, updates compressed-byte accounting on successful writes, and touches only expired/evicted records thereafter. No relay/filter/parser behavior or disk format changes; gzip,24-hour TTL,100MiB compressed-payload quota, bounded64-entry queue and64KiB tails per direction remain. A65,536-record oldest-first ceiling bounds index memory and small-file growth independently of compression ratio. Sidecars/filesystem allocation are additional to the compressed-payload quota. The private directory is worker-owned; external edits require restart to rebuild accounting. Startup still validates/reconciles files, while reads independently validate/decompress only the requested record.

Proxy-only redeployment uses a checksum-verified atomic binary replacement, binary backup, real gRPC readiness check and rollback. Core/SQLite/configuration/modules are preserved; existing TCP sessions reconnect across the Proxy restart.

### Shared relay and decoder contracts; retained-stream filter preview (2026-10-18)

TCP and UDP relay contexts compose the same `RelayBase` and implement `RelayTransport`, which owns common configured service, client endpoint, telemetry and decoder state while leaving async socket behavior transport-specific. Rust uses a trait plus composition for a shared parent contract. Built-in raw, UTF-8, HTTP, framing and WASM decoders implement the protocol runtime's common `ProtocolDecoder` interface and expose the same typed field-schema shape. Raw byte rules are evaluated inside Proxy; raw payload samples are never sent in parsed telemetry.

Traffic selection is bounded to 50 streams from one service. The visual filter editor loads fields from the selected service's applied decoder and sends an unsaved candidate plus flow IDs to Core. Core forwards only candidate/context metadata over the existing Unix gRPC channel. Proxy replays locally retained closed histories through its decoder and filter engine, returning match/block metadata only. Active, unavailable, decoder-error and partial-history states are explicit. This is a diagnostic preview, not enforcement; saving still applies the rule through the existing snapshot path. Each preview attempt is audited. OpenAPI and generated frontend types are checked against the handler.

### CPU-aware Proxy runtime pools (2026-10-18)

Replace the hardcoded two-thread Tokio runtime with one async worker per CPU reported by Rust available_parallelism at startup. Bound blocking pool growth explicitly to min(available CPUs,4). Connections stay async tasks; no thread is created per connection/task. Record actual pool sizes in the startup log. Shared catalog serialization and per-connection parser order remain; independent connections can execute across workers. Existing two-vCPU deployment keeps two async workers and at most two blocking workers. No API, wire, settings or history-format changes.

### Service appearance and traffic workspace (2026-10-18)

Service colors are Core-owned presentation data in SQLite migration 0022, keyed to service attribution with cascading deletion. Authenticated `PUT /api/v1/services/{id}/color` accepts a hex color or null to reset and records actor/before/after audit metadata. This changes neither relay revisions nor the internal Protobuf/service snapshot. Existing clients remain compatible; service list items gain an optional color. Database backups preserve colors; the relay configuration export remains concerned with networking/filter settings.

Twelve named presets plus a custom picker identify services. Unconfigured services receive deterministic, distinct presets within the loaded catalog until all twelve are used; configured duplicate/custom colors are allowed. A shared resolver keeps Services and Traffic consistent. The desktop workspace uses Reka/shadcn resizable panels with a pixel-sized stream column: expanding to the viewport grows the conversation while retaining that column width. Below 768px the panes stack. Conversation blocks align client-left/server-right when the viewer itself is at least768px wide, maintaining session order rather than regrouping events. Flag records, submissions, submission attempts and Farm run history start collapsed; closed histories suspend their polling. Initiating a Farm run opens its history for immediate feedback.

### Per-service traffic history and connection status (2026-10-18)

Replace the shared 100 MiB gzip budget with a default 128 MiB budget for each service, accounting for payload and sidecar bytes. Settings exposes `traffic_history_per_service_mib` (integer 1..1024); API saves persist to the private Core operations file and publish a bounded watch update. Additive `ProxyControl.ConfigureHistory` and `ProxyStatus.history_per_service_bytes` report/apply the policy over UDS with provenance. Upgrade Core and Proxy together; older Core remains compatible with the new Proxy default. Other operator settings retain their restart requirement; restart detection ignores history-only edits. Saved-versus-applied state remains explicit while disconnected, and reconnection replays the latest desired limit.

The history worker owns quota persistence, gzip writes and both time/service indexes. It imports existing flat gzip/JSON files once at startup, retaining their disk format. Append/rotation does not enumerate directories. Rotation for byte/index pressure touches only the writing service; TTL expiration still affects all expired records. Keep the global 65,536-record bound for memory/inode safety; reject/report a new service's capture when the index is full and that service has no record to rotate. The private history policy file preserves a custom limit if Proxy restarts while Core is absent. Existing 64 KiB directional tails, 24-hour expiry and bounded 64-record write queue remain. Filesystem block allocation is additional to the accounted file bytes.

The console header uses an explicit Proxy connection boolean, turns red on disconnect/status errors, and clears on recovery. Remove the SSE callback that replaced status with a generic connected label; event delivery from Core is not proof of Proxy connectivity. Poll the cached status every five seconds.

### UDP visibility and standalone installation (2026-10-19)

Remove the console's implicit TCP-only flow query and live-event guard; display transport on cards and label UDP conversations explicitly. The existing shared rule/decoder implementation is unchanged. UDP supports datagram dropping, per-datagram byte limits, cumulative directional transfer limits, parsed messages, live samples and flag classification. TCP-only gzip byte history and its replay preview are not extended in this change; show that limitation rather than offering a misleading closed-UDP history request. No wire, API or database change is required.

Provide a standalone Bash/Python installer with an editable download URL at its top, supporting verified CI tarballs and Actions ZIP/index downloads. Default to the latest unexpired main artifact, preserve existing users/configuration/units and use a consistent stopped-Core SQLite backup for rollback. Generate initial credentials through the real hidden CLI prompt only when no users exist. Pin optional uv installation; keep execution mode sandbox until an operator explicitly configures execution. Target x86_64 Linux/systemd, leaving competition applications separate. Downloads are bounded HTTPS, bearer tokens are sent only to GitHub's API and stripped across redirects, archive members are allowlisted and binary checksums are mandatory. Existing installations with custom database/key/operations paths are rejected before mutation instead of backing up the wrong database.

### Latest-only S3 publication (2026-10-19)

Add a final main-only CI job after verification, consuming the exact run's existing static artifact. Serialize publication without canceling active uploads and skip superseded main SHAs. Write only fixed `hydra-core`/`hydra-proxy` keys in the configured Garage S3 bucket, replacing previous objects and retaining commit/SHA-256 metadata. Credentials are repository Actions secrets scoped to the upload step. The supplied key allows writes but denies HEAD/GET/list; verify each single-part PutObject through Content-MD5 and its matching ETag instead of requiring additional read privileges. Preserve downloadable Actions artifacts and avoid changing bucket policy or unrelated keys. Two-object replacement is not atomic; a partial failure fails CI and is recovered by rerunning publication.

### CI dependency and toolchain caches (2026-10-19)

Cache Cargo archives/git dependencies and dependency build artifacts for the root workspace and standalone WASM sample, including native debug/release and musl targets. Use the maintained Rust cache action's dependency cleanup and environment/manifest keys rather than archiving all target files or duplicating them in sccache. Disable incremental output through that action and permit main-only cache saves after later check failures. Cache pinned Rust toolchain/target libraries separately from dependency keys, and cache Bun/pip package downloads by lock/requirements inputs. Keep the runner on Ubuntu24.04 and install protobuf/musl tools together. Rebuild embedded Vue and execute all checks every run. Runtime state/private uv caches stay isolated; a global setup-uv package cache would not receive those downloads. First-run cache population and later cache-hit measurements must be distinguished from measured speedup.

### Standalone stdin-configured S3 installer (2026-10-19)

Default installer downloads now use curl's built-in Signature V4 rather than requiring an Actions artifact, Git checkout or AWS CLI. Read endpoint, region, bucket, access ID, secret and optional session token only from the original stdin, preserved on a separate descriptor while Python reads the embedded installer code. Hide credential prompts on terminals and pass curl configuration through its own stdin; never put S3 credentials in arguments/files/logs or propagate that descriptor to bootstrap children. Install missing curl/Python/system tools using the supported package manager. Keep offline archive and explicitly configured legacy HTTPS modes.

Validate each latest object against SHA-256/commit/target metadata, reject mismatched release pairs and redirects, and verify ELF architecture before touching installed state. This consumes the two existing S3 keys without adding a manifest object or requiring bucket listing. Bound downloads with curl time/size limits plus a child file-size limit, including curl versions predating streamed size enforcement. Existing installation backup/rollback and CLI bootstrap remain. A read-capable key is required; publisher write-only access is not broadened.

### UDP saved-history parity, farm effectiveness and filter controls (2026-10-19)

Extend the existing private Proxy gzip history store to UDP. Retain complete datagrams in capture order (direction, millisecond capture time, monotonic flow sequence), including empty datagrams. Preserve the shared 64KiB per-direction bound, 256 active captures, 64 queued writes, 24-hour TTL, configurable per-service quota and global 65,536-record index. Add a 1,024-datagram per-flow ceiling; evict whole oldest datagrams and report partial history. Capture before inspection as TCP does; captured counts include blocked datagrams while forwarded byte totals exclude them. Replay uses the same datagram decoder/body-size path as live UDP and never joins raw bytes across datagrams. HTTP stream parsing remains TCP-specific.

Protobuf and HTTP history responses gain additive transport/datagram fields; Proxy status gains history_dropped for admission, queue and persistence failures, separate from tail truncation. Old TCP sidecars default to TCP and their gzip layout is unchanged. UDP gzip adds bounded binary framing; upgrade both binaries together. Rolling back to an older reader requires removing or restoring its pre-upgrade UDP history directory, since it cannot decode new UDP framing. History is diagnostic data; failures never block forwarding. The console exposes writer loss independently from telemetry loss.

Add an authenticated/audited paged farm effectiveness projection: up to20 exploit/service rows by10 team columns, service and run-creation-window filters, latest run/log access, distinct new/duplicate flags and accepted counts credited only to the original capture run and target. Migration0023 records actual child attempt boundaries and exit states independently from aggregate run state. Host attempts record spawn-to-exit timing; sandbox timing includes setup. Shared batch processes and old runs have unknown individual outcomes; do not copy an aggregate success/failure into each team cell. Existing run/log retention bounds the projection; partial legacy flag statistics are marked. No process, external database or network dependency is added.

Replace the filter table with service-striped cards sharing Traffic's color resolver. Each rule has a controlled accessible switch sending the explicit desired boolean through the existing revision-checked audited update path. Desired enablement is green/red, independently labeled from Proxy application state. Pending/error states cannot masquerade as an applied rule. Reconcile pending snapshots with bounded non-overlapping reads, stale-response invalidation, backoff and cleanup; editing/selection is preserved. Switching requires no optional preview or shadow test. Public mutation contracts remain unchanged.

## 024 — Configurable zstd for retained traffic and logs

New traffic archives, Farm output chunks/previews, and submitter input/output diagnostics use checksummed zstd through the shared `hydra-compression` crate. Settings exposes level 1–19, default 1, and Core applies it to new Core writes while Proxy receives it through the provenance-bearing history policy RPC. Proxy persists the applied level alongside its history quota so it remains effective across restart without Core. Old gzip traffic files and gzip blobs in existing SQLite columns continue to decode; new traffic files use `.zst`. Existing database column names are retained to avoid a data migration; the blob codec is detected from its magic bytes. Lower levels favor speed, higher levels can trade CPU for smaller files. Level changes do not recompress old records.

## 025 — Aggregate service overload budgets and live metrics

Traffic can share one gateway IP, so bound work by configured service rather than banning that source. Extend Service with optional protection (legacy default disabled): active sessions, new TCP connections, UDP datagrams, aggregate bytes and inactivity. Share monotonic token buckets between live sessions and retain them across configuration changes. Reject before decoding/capture/upstream creation, close complete TCP connections on excess reads, and drop complete UDP datagrams. No packet wait queue or per-denial persisted event. Retain the global flow semaphore and bounded service registry. Service metrics are additive protobuf/status fields, and Vue computes recent rates from bounded visible-page polls with epoch/gap handling. No externally deployed monitoring system or unmeasured throughput promise.

## 026 — Explicitly saved traffic survives ordinary rotation

Favourites protect retained Core flow/message metadata and a separate checksummed zstd archive on Proxy. A fixed 128-slot archive bounds retained state without deleting another favourite automatically. Core excludes saved records from normal retention and separately accounts their finite decoded budgets. Reject oversized snapshots on admission; surface incompleteness if later live decoded capture reaches its bound. Pin active flow snapshots before completion, update them on completion, preserve interrupted snapshots as partial, and reconcile durable pending/unpin intent after reconnect. All users share these archives under existing authentication/audit; no raw packet streaming is added to gRPC. Upgrade the binary pair together; old services remain valid and existing gzip history stays readable.

## 027 — Remove the shared SQLite file ceiling; audit actual acknowledgement changes

Explicit user amendment 2026-10-22: remove the 256 MiB database limit. The live database reached 65,536 pages and SQLite rejected session/audit writes, causing valid logins to return the generic authentication failure. Clear the old ceiling to SQLite's native maximum on connection startup; retain existing per-feature traffic/log/queue quotas and memory bounds. Do not erase audit history or favourites to recover login. Acknowledging an unchanged service/rule revision or identical error is not a state change: skip its SQL update and duplicate `control.apply` audit row. Ignore stale/future acknowledgements rather than auditing a state transition that never happened. Audit actual applied-revision/error transitions and recovery as before.

## 028 — Explicit framed forwarding with reversible flag substitutions (2026-10-22)

The user approved forwarding to a configured competition team, generated matching substitutes, persistence across connections/restarts and restoration of original flags in replies. This is an explicit opt-in exception to byte-transparent relay and value-free defensive flag detection: a separate protected Proxy mapping journal necessarily retains both values, but never inserts them into Core's Flag Manager/submission queue or parsed gRPC telemetry. Equal-length substitutions avoid rewriting protocol lengths; unknown, encrypted, signed or unsupported framing does not acquire an unsupported transparency promise.

Add the justified pure `hydra-rewrite` crate (depends only on domain and lightweight parsing/generation libraries), shared by Core for configuration validation and Proxy for framing/rewriting. Core does not import the WASM host or Proxy; Proxy does not import SQLite. Typed optional protobuf fields preserve legacy disabled behavior. Proxy resolves no client-supplied per-request addresses: Core resolves an enabled Farm team to a fixed endpoint when saving service configuration. Proxy detects local-interface listener loops, including IPv4-mapped addresses.

A bounded private mapping journal is durable before substitution is forwarded, exclusively locked and never automatically evicted. Limits8192 entries/16MiB are global; exhaustion rejects new mappings. A fixed-width printable ASCII generator avoids pretending arbitrary regexes are generatable. HTTP chunk entity spans preserve original chunk framing and headers; generic TCP requires explicit delimiter/length framing. Existing UDP bindings reset on configuration changes as before; TCP connections retain their chosen target/policy. This is a documented refinement to the approved design's general existing-session statement.

See docs/flag-forwarding.md and docs/superpowers/specs/2026-10-22-flag-substitution-proxy-design.md. No new permanent process or per-session thread is introduced.

## 029 — Read-only terminal playback and ordered TCP history (2026-10-22)

The user requested a normal nc-style view for ports7117/13345 alongside captured bytes and decoded fields. Both services already use UTF-8. Add a lazy-loaded xterm.js renderer to the existing shared conversation component and make it the default for UTF-8 profiles; keep Raw's hexadecimal default. Capture replay has no interactive backend or clipboard/link-opening integrations.

A terminal requires direction interleaving, which the previous TCP archive's two direction buffers could not reconstruct. Reuse the existing bounded frame codec for new ordered TCP chunks, with backward-readable `ordered_tcp` metadata. Preserve64KiB per direction and1024 chunks globally, keeping bytes/timestamps/sequence together; UDP remains datagram-based. A message-table insertion sequence makes saved queries and live parsed events consistent when timestamps tie. Older captures without interleaving use saved parsed text or single-direction playback. No new public route, migration or protobuf field is needed; existing JSON message objects gain `stream_sequence` and existing history segment metadata carries order. A Proxy downgrade has a documented ordered-history compatibility limit.

## 030 — Terminal direction colors and invalid-byte annotations (2026-10-22)

Use fixed red/client, blue/server and yellow/invalid-byte terminal colors, overriding payload SGR foreground requests. Consume payload SGR and string controls while retaining complete cursor escape sequences across read boundaries. Preserve invalid bytes as typed parsed `utf8.spans` annotations alongside compatible `utf8.text`; bound each text event to4096 bytes and64 spans. This avoids trying to reconstruct invalid values from U+FFFD, which can also be genuine valid text. Saved byte playback uses independent streaming UTF-8 validators per direction. No raw live packet gRPC API or schema migration is introduced.

## 031 — Decoder field paths are not a static engine whitelist (2026-10-22)

The pure rule engine accepts bounded nonempty dot-separated field paths, including native UTF-8, framing and hot-loaded WASM fields. Decoder catalogs populate UI choices; they cannot be represented by a compile-time engine allowlist. Removed the obsolete whitelist that rejected fields already offered by the configurator. Existing path/value/expression limits and three-valued missing-field semantics remain; absent fields never cause a match, including under negation. Unknown-but-well-formed paths now compile and remain nonmatching until supplied by parsed events. No contract or storage migration.

## 032 — Whole-filter direction selector (2026-10-22)

Represent client/server selection as an outer `all` containing the existing typed direction predicate and the user's original expression. Both directions leaves the original expression unchanged. Editor recognizes only that canonical wrapper, never extracts a predicate from OR/NOT, and uses the same serialization for live rules and saved-stream previews. Backend already supplies direction for TCP/UDP; contracts, migrations and Proxy are unchanged. Filter cards show direction explicitly; TCP close semantics are explained in the editor.

## 033 — Compressed per-service decoded traffic (2026-10-23)

User requires256MiB per service and zstd3 for decoded retention. Store complete bounded JSON records as checksummed zstd frames in SQLite backing tables; expose bounded decoded JSON views to existing feature queries and indexes. Register deterministic/innocuous compression functions on Core's sole database connection. Fixed decoded level3 is independent of configurable farm/raw history compression. Budget triggers count actual compressed payload bytes per service and globally for diagnostics; SQLite index/page overhead is excluded. Direct backing-table ingestion preserves affected-row dedup and insertion sequence.

Replace destructive independent-table/global cleanup with coherent service-local session rotation. Active tails are trimmed only as needed, including raw rule-hit-only sessions, and marked partial; favourites stay protected under existing finite admission limits. SQL migration compresses all retained rows, restores message indexes from complete retained events in original event order, and reconstructs orphaned session cards where opening and message data survive. Core-only rolling upgrade keeps Proxy forwarding. Old binaries require a pre-migration database restore. Public API/protobuf remain unchanged.

## 034 — Per-condition direction scopes (2026-10-23)

User clarified that direction belongs on each condition row. Add typed `Expression::Scoped {direction, scoped}` and Protobuf `RuleExpression.direction_scoped` field5. The engine returns Unknown outside the chosen side; ordinary boolean direction guards would incorrectly turn true under group negation. Scopes participate in existing depth/node budgets and streaming-byte reference detection; evaluation adds no allocation or session state.

Visual rows serialize independent scopes, including condition negation inside each scope. Both means no wrapper. Existing whole-filter canonical guards migrate to equivalent per-condition selections on edit; unsupported contradictory nested scopes remain protected from lossy visual editing. Cards summarize single versus varying row directions. API expressions remain Object-shaped with an additive node documented in generated OpenAPI. Upgrade Proxy before Core; old readers reject new scoped nodes, so downgrades require removing scopes or restoring configuration. No SQLite migration is required.

## 035 — HTTP inspection layout and service metadata (2026-10-23)

User clarified that HTTP work is the viewer layout, not new decoder support. Render existing parsed HTTP fields as structured messages with headers, query parameters and body formatting, preserving chronology/direction layout and generic field inspection. Format valid JSON by changing whitespace in original tokens; parse-and-stringify would round large integers and drop duplicate keys. Bound input/depth/output/header/query previews and render captured text only through escaped Vue interpolation.

Service names live in Core-only `service_names` metadata (migration26), with optional `ServiceInput.name` for API compatibility. Write name and service snapshot in one audited transaction; omit name on update to preserve it. Stable IDs remain transport/history keys. The Services table exposes the exact requested columns; enable/application status stays in the Name cell. A visible TCP mirroring button opens the existing framing/flag-substitution configuration. Copy framing into its draft to preserve Cancel semantics. No gRPC or protocol decoder changes; deploy Core only.

### Shared filter service scope

A filter keeps its UUID, author, switch, priority, and aggregate hit count when it is attached to more than one service. Its existing `service_id` is the first service. The optional OpenAPI `additional_service_ids` and repeated Protobuf field 13 add the other services to the same rule. Old records and single-service clients can omit the new field. No database migration is needed because rules are stored as JSON.

The editor intersects field paths and types across its selected decoders. The compiler rejects duplicate or unknown services and validates transport-specific actions against every selected service. Rate windows stay separate by service. A saved-message test uses the actual service associated with that message. Upgrade Core and Proxy together before applying shared rules because an older Proxy does not recognize field 13.


### Networkless Python and WASI request checkers

Proxy can optionally launch a persistent Python or WASI sandbox for configured services. It evaluates client input before forwarding and uses a configured fallback on errors. One worker processes one framed input at a time, and concurrent requests use the fallback instead of entering a queue. Each worker gets a private writable directory mounted at `/state`. The host directory is keyed by checker ID under the Proxy state directory. Stateful scripts retain files independently of worker or Proxy restarts. The protobuf status additions expose an error count and the latest safe diagnostic string. Proxy persists console policy edits atomically with a separate revision. The host administrator registers the actual Python or WASI program in Proxy JSON. See [Request checkers](docs/REQUEST_CHECKERS.md).

### Live rule evaluation of large decoder fields

Rule input stays bounded at 16 KiB per value, but live evaluation now uses a separate 68 KiB cap (`MAX_EVALUATED_FIELD_BYTES`). A 16 KiB TCP read plus the raw decoder's 1023-byte overlap tail, or a 64 KiB UDP datagram, legitimately exceeds the input cap; treating those values as unknown silently disabled the rule, so `raw.bytes contains` forwarded a 20 KiB request unchanged while the same 2-byte marker was blocked in a small request. Values above the runtime cap remain unknown and are never matched on a truncated prefix, which preserves the existing guarantee that a truncated window cannot produce a match. Built-in decoders cannot reach the runtime cap, so no rule sees different bytes than before.

### Host network metadata wins over decoder fields

Field merging in the TCP path now inserts decoder output first and host-owned `network.src_ip`, `network.src_port`, `network.dst_ip`, `network.dst_port`, `transport.kind` and `packet.size` last. A native or WASM decoder could previously return those keys and shadow the real connection, so a source-based rule or a size limit could be bypassed by the plugin that is supposed to describe the protocol. `body.size`, `transfer.bytes` and `direction` were already protected by host-side annotation.

### TLS termination and upstream TLS per service

The operator asked for HTTPS support next to the HTTP decoder. A decoder cannot
decrypt TLS, so this is a transport feature: an optional `tls` block on a TCP
service lets the Proxy terminate client TLS with an operator-supplied PEM chain
and key, connect to the backend over TLS, or do both. Termination happens inside
the connection task, so a slow or hostile handshake cannot stall the accept loop,
and the handshake shares the existing connect timeout. Upstream TLS is negotiated
before flag substitution so the forwarding pump still sees plaintext, and
`insecure` accepts self-signed competition backends while a configured
`server_name` supplies SNI and verification. ALPN offers HTTP/1.1 only: the native
decoder cannot parse HTTP/2, and a mis-decoded h2 stream would be worse than an
unparsed one. The private key travels to the Proxy over the local socket and is
never returned by the API; reads report `private_key_configured` instead, and an
update that omits the key keeps the stored one. Nothing is decrypted passively:
traffic without a terminating service stays opaque, as before.

### Certificate prompt for undecoded TLS streams

Opening a stream that starts with a TLS record header used to show hex with no
hint that a certificate would make it readable. The traffic view now detects the
handshake from the first client chunk (a record content type 0x14-0x17 with major
version 0x03 and a minor version up to 0x04, in text or hex spans) and, when the
service has no TLS configuration, shows a prompt with a button that opens that
service's TLS section. A certificate cannot decrypt a session that was already
negotiated, so the prompt states that only connections opened after saving are
read as HTTP; captured history stays opaque and is not rewritten. Detection is
client-side on bytes the console already receives, so no new API field, protobuf
message or migration is added.

## 036 — Normal telemetry batches only already-ready events (2026-11-23)

Under sustained UTF-8 traffic the Proxy forwarded one `EventBatch` per event, so
Core indexing and the telemetry stream paid per-event framing even though
`StreamTelemetryRequest.max_events_per_batch` already existed. The stream now
awaits exactly one broadcast event as before, then drains only events already
queued with `try_recv`, never with a timer or delay. Batching therefore adds no
latency at low rates, and the data path, broadcast ring and `mpsc(16)` queue are
unchanged; only the payload of each already-queued message grows.

Bounds are `max_events_per_batch` (validated `> 128` before subscribing) and
256 KiB of encoded batch bytes, measured with prost `encoded_len`. `0` keeps the
legacy one-event-per-batch behaviour rather than meaning "server default", so a
client that omits the field sees no behaviour change. A candidate that would
cross the byte cap is carried into the next batch as its first event, preserving
FIFO order without splitting or dropping it; a single event larger than the cap
is still sent alone. `Lagged(n)` increments the dropped counter exactly once at
the point the gap is observed and contributes one `subscriber_lag` loss marker,
including while draining or when that marker has to be carried. A closed
broadcast still flushes the batch already assembled.

One event whose protobuf encoding exceeds Core's 49,152-byte field budget is
forced to travel alone. That constant mirrors Core's *field budget* only
(`traffic::repository::field`); it is not Core's 64 KiB JSON-row limit. Core
converts a whole batch before its transaction and rejects the entire batch on
one error, so a single event over the field budget would otherwise discard up to
127 healthy neighbours: for that class, keeping the existing one-event blast
radius is the compatibility requirement, not a new Core limit. Core's separate
`data.len() > 65536` JSON-row rejection is **not** bounded by `encoded_len`
(bytes fields become JSON number arrays, control characters escape to `\u00XX`,
and many small bytes fields can compound), so an event under the guard can still
fail the whole mixed batch. That residual per-event isolation gap is documented
here and needs a separate follow-up (Core per-event skip/reject accounting or a
tested proxy guard); this change does not claim batch poisoning is eliminated
for all cases. If Core's acceptance policy changes, this constant must follow.

Queue memory is bounded in *encoded* bytes, not heap bytes: the retained
`mpsc(16)` holds up to 256 KiB per multi-event batch (≈4 MiB per subscriber,
≈16 MiB across the four permits) plus one carried event, and an oversized solo
event adds its own size as an exception. Those are upper bounds on encoded
payload, not measured RSS; prost container overhead can be a multiple of them.

The batching loop lives in `grpc/telemetry.rs` because the pre-existing
`ProxyTelemetry` handler already built and sent one `EventBatch` there; this
change extends that delivery loop in place rather than moving ownership to
`telemetry/`. No new crate, process or Core dependency is introduced, and a
future extraction into `telemetry/` is optional, not required by this fix.
`first_sequence`, `critical`, the epoch format, the critical spool and
proto/OpenAPI are untouched.

## 037 — Page-scoped WebSocket for the Streams workspace (2026-11-23)

User amendment (explicit, 2026-11-23): live Streams-page updates, initial snapshot, messages, global
retained search and byte history (active and closed) travel over one authenticated page-scoped
WebSocket; flag highlight spans are computed for selected messages and search results. This amends
SPEC line 84 ("frontend live traffic via SSE") for `TrafficPage` only. Design:
`docs/superpowers/specs/2026-11-23-streams-workspace-design.md`.

- SSE endpoint `/api/v1/traffic/events/stream` is unchanged and remains the transport for
  `ConsoleLayout`, `FilterStreamWorkspace` and external consumers; no OpenAPI change (a WS upgrade is
  not expressible in OpenAPI 3.1 and is not annotated).
- One socket per page, in-band `auth` frame; token never in URL, query string or logs. Access JWT
  remains 60 s: client re-auth ≤50 s, server re-verify every 5 s, close 4401 on expiry/revocation.
- Caps unchanged in count: 2 sockets/actor, 128 actors, 16 total shared with SSE, one search and one
  history stream per socket. Inbound frames are capped at 32 KiB; outbound frames may exceed it with
  bytes and are bounded by 1 MiB per frame / 4 MiB queued per socket.
- Byte history is an **on-demand** Proxy diagnostic read: `GetActiveFlowHistory` (additive proto,
  fields 1–16 frozen, reusing the existing `HistorySegment` message) for the active 64 KiB/direction
  tail, and the existing `GetFlowHistory` for closed flows. Both arrive as `active_bytes` frames with
  `snapshot.active` reflecting the source. No continuous raw packet broadcast, no data-plane Core
  dependency, no raw history files searched, no HTTP fallback on the Streams page. Legacy HTTP
  `GET .../history` keeps its 409 for active flows for non-Streams consumers.
- The new RPC validates actor (from the verified JWT, never a WS frame) and request id, writes one
  audit row, and never broadcasts; a head drop forces a snapshot `reset`, never a splice.
- Global search is a resumable bounded Rust-side scan over decoded zstd backing rows: no FTS, no
  migration, no backfill, no 4 KiB projection. Literal case-insensitive input (not user regex), full
  retained decoded text, per request ≤5 000 rows / 750 ms / 32 MiB, cursor = last scanned position
  (globally stable `seq`). Responses carry `coverage {scanned,truncated,continuation,undecodable,
  decoded_only,raw_history_searched:false}`; the client auto-continues up to 3 units then shows an
  explicit partial/More state. Proxy raw capture and rotated-out bytes are not searched.
- Flag highlight spans are server-computed from the visible configured Core `flag_pattern`, returned
  as **UTF-16 code units**, and rendered as text nodes (no `v-html`, no `new RegExp` on untrusted
  text). `has_flag` remains the canonical flow-level finding predicate; highlighting never changes
  finding truth.
- No new process, crate, or data-plane path; `axum` gains the `ws` feature and `tokio-tungstenite` is a
  dev-dependency only.

## 038 — UTF-8 text events grouped by original input bytes (2026-11-27)

Amends the "bound each text event to4096 bytes and64 spans" rule of ADR 030. `Utf8Decoder` now
bounds each emitted message by **original input bytes** (`SOURCE_BUDGET` = 4096), not by lossy display
text length or annotation count. Invalid-dense payloads previously flushed at 64 spans, producing ~41
messages per 16 KiB read (one span per invalid byte) and driving Proxy subscriber lag; the byte bound
now yields the same ~4 messages/read as valid text while keeping every byte. Span cardinality stays
capped at 64; the cap no longer decides event boundaries.

- Grouping/annotation only: `protocol`/`message_type` names and the `utf8.text` / `utf8.spans` fields
  are unchanged, and the public protobuf/OpenAPI schema is untouched. Existing valid-text behavior,
  direction-isolated ≤3-byte partial tails, and `original_size`/`packet.size` read-size metadata are
  unchanged; EOF tail omission is out of scope here.
- `utf8.text` keeps its exact lossy semantics: one U+FFFD per invalid run (`error_len` chunk), so it
  may reach `3 * 4096` = 12288 bytes per message (3 bytes per U+FFFD, at most one replacement per
  source byte). Valid-only text stays ≤4096 bytes. `utf8.text` is display/rule-evaluation input and is
  not the lossless representation.
- Adjacent invalid runs are coalesced into one `Value::Bytes` span. If a message would need a 65th
  span, the accumulated spans are compacted (losslessly, in order) into a single raw `Value::Bytes`
  span, and all following source bytes are appended to that segment until the 4096-source-byte cap
  (one compaction per message, not one per 64 spans). **Compatibility note:** a
  `Value::Bytes` span is now defined as a raw segment of original bytes, not as "an invalid run"; it
  may contain valid bytes after coalescing/compaction. `Value::String` spans remain valid UTF-8 text.
- Reconstruction rule is unchanged and still exact: for a message with `utf8.spans`, concatenate
  `String` spans (their UTF-8 bytes) and `Bytes` spans (verbatim) in order; use `utf8.text` only when
  `utf8.spans` is absent. Never add `utf8.text` to the spans, and never sum `original_size` per
  message.
- Budget rationale: per message Core counts raw field bytes (ADR 033 ingest, `field()` budget) and
  enforces 49152 bytes of field data and a 65536-byte serialized JSON row. Worst case here is 4096
  source bytes: text ≤12288 B and span bytes ≤4096 B, i.e. ≤~16.4 KiB counted field data (plus ≤64
  span slots and two keys) and ≤~28.7 KiB serialized when invalid (3 B text + 4-char JSON byte
  arrays per byte); the valid-control-character worst case is ≤4096 B text +4096 B span text →
  ≤~49.2 KiB serialized. Both stay under 49152/65536.
- Cost bound: compaction is a one-way transition per message. When the 64-span budget is reached the
  accumulated spans are flattened once into one raw `Value::Bytes` segment (≤4096 source bytes
  copied), and every later source byte — valid or invalid — is appended to that same segment until
  the 4096-source-byte flush, so a message pays one compaction instead of ~65 re-flattens of a
  growing prefix (previously ~266 KiB copied per message). Compaction mode is reset by `flush`, so it
  never leaks across messages, and small pre-compaction outputs are unchanged. The decoded
  `Vec<ParsedMessage>` per feed is bounded by `MAX_INPUT` (≤17 messages). No queue,
  gRPC batch, transport or Core validation limit was raised and no data is truncated.

## 039 — Visible traffic capture rework (ADR-C1..C9)

Index entry only. The accepted decisions, adopted §13 bounds, contract deviations and limits live
in [`docs/adr/ADR-C-capture-rework.md`](docs/adr/ADR-C-capture-rework.md); operator usage is in
[`docs/visible-traffic.md`](docs/visible-traffic.md). ADR 038 above is unchanged.

- **ADR-C1** hybrid live broadcast plus bounded durable capture spool (best-effort live; durable
  path with writer-assigned sequence and Core ACK; loss counted, never hidden).
- **ADR-C2** incremental boundary framing plus scheduled full-message reparse **from byte 0** at
  geometric milestones (`B0 = 4 KiB`, doubling) and mandatorily at EOF; the 250 ms gate coalesces
  but never creates a pass; total reparse `< 3n`.
- **ADR-C3** stable message ids, generation = prefix length, monotonic revisions, stale results
  discarded.
- **ADR-C4** bounded spool with writer-assigned sequence, `synchronous=FULL` verified ACK after
  Core commit, and explicit gaps (a gap means recovery/truncation, not ordinary overflow).
- **ADR-C5** Core receive/writer decoupling, per-event isolation, bounded epoch/ACK-scoped floors
  and tombstones.
- **ADR-C6** additive capability-gated contracts (`capture_protocol_version`); capture rollout is
  **Core first, then Proxy**. This is a capture-specific exception to the general Proxy-first rule
  in `docs/HANDOFF.md`.
- **ADR-C7** capture is observational: no blocking, delay or rewrite of forwarding; large/streamed
  body *prevention* (PD-1) is not implemented and existing enforcement is unchanged.
- **ADR-C8** capture store (raw prefixes; 256 KiB RAM threshold, 256 MiB quota, 1 h retention) is
  separate from the event spool (parsed events; 64 MiB, ACK-trimmed). No redundant full-body copy.
- **ADR-C9** entire-message reparse is native-first; WASM ABI v1 (64 KiB) is explicitly limited and
  its parsed fields are marked incomplete above that, while raw bytes stay visible.

Contract deviations, recorded with ADR-C: `CaptureMessage.opaque_offset` is `optional uint64 = 22`
so a failure at byte 0 is distinguishable from an absent offset; `durable_prefix = 33` and
`parsed_through = 34` are `optional` where absent means unknown, not zero; `CaptureState` keeps
`UNSPECIFIED = 0` and `opaque = 6` with no renumbering; `AckCapture` and `GetCaptureBody` are
additive RPCs.

Capture is **off by the compiled default** (`capture.enabled=false`) so an existing config and an
unprivileged instance keep their behaviour. A **fresh install enables it explicitly** through the
installer's `capture` block (`enabled=true`, `path=/var/lib/hydra-proxy/capture-store`, inside the
unit's `ReadWritePaths`); the spool root is not written by the installer and falls back to the
compiled default `/var/lib/hydra-proxy/capture-spool`, which is inside the same writable path. The
feature is usable on deployment without a manual edit. An **upgrade preserves the operator's config**
and enabling capture there is one documented edit; nothing is silently activated on a host. When
capture is enabled but its root is unusable, the Proxy logs a warning, falls back to the state
directory, and reports the truth through `ProxyStatus` rather than pretending to capture.

- **ADR-C10** capture delivery is the durable spool, not the live broadcast, once the spool is open:
  `Telemetry::capture` admits into `CaptureSpool` (`capture_sequence` assigned by the writer) and the
  live `events` broadcast carries only legacy, live-only events. Without a spool the live path is
  used and the event stays explicitly live-only (`capture_sequence = 0`). A capture-capable
  subscriber is one that declares `capture_protocol_version >= 1`; the capability is counted per
  subscriber so one non-capturing Core cannot disable capture for another.
- **ADR-C11** the relay capture pipeline is one `FlowCapture` per flow (one `CapturePipeline` per
  direction) with a bounded cross-direction `CaptureLink` for request methods and tunnel signals.
  Request methods are recorded at request header completion, before the header block is forwarded;
  an unknown method makes the response `opaque` (`method_unknown`) and HEAD is never guessed. Raw
  bytes are the primary artifact: a framing failure keeps every following byte in an unframed
  accumulator up to the 8 MiB message cap, so an `opaque` message reports the whole observed prefix.

No RSS/CPU/load guarantee is claimed before measurement. Implementation status and open release
gates are tracked in `docs/HANDOFF.md`; nothing here asserts that the rework is deployed.

## 040 — Build reproducibility, opt-in API docs, installer port and sandbox layout

Index entries only, added after 039. Each item is an accepted decision already implemented at the
referenced commit; the detail lives in [`docs/VERIFICATION.md`](docs/VERIFICATION.md),
[`docs/visible-traffic.md`](docs/visible-traffic.md) and
[`docs/sandbox-integration.md`](docs/sandbox-integration.md).

- **Installer `--core-port`** (`301c11e`). The Core console port was hardcoded to `8080` in the unit
  `ExecStart`, the health probe and the printed console URL, so a host where another process
  publishes `8080` failed with `EADDRINUSE` and rolled back. `--core-port PORT` (default `8080`,
  validated `1..65535`, loopback only) now feeds the unit `--listen`/`--origin`, the probe and the
  console URL. The address never changes, so this is not a remote-exposure switch. A privileged port
  requires root, and the preflight refuses a port held by a process that is not the running
  `hydra-core`. Units are create-only, so re-running the installer with a different port warns and
  prints the exact manual edit instead of silently ignoring the flag.
- **Sandbox `/lib` and `/lib64` layout** (`29bdc0b`). Hardcoding `/lib64 -> usr/lib` broke hosts
  whose loader lives in `/usr/lib64` (merged-`/usr` Debian/Ubuntu): `/lib64/ld-linux-x86-64.so.2`
  was absent inside the namespace and every dynamically linked payload died with `execvp ENOENT`.
  The layout is resolved once at sandbox construction — host symlinks mirrored into `/usr` on
  merged-`/usr`, real directories bound read-only on split-`/usr` — reused by the outer/inner
  bubblewrap arguments, and revalidated by the bridge inside the outer namespace. An unresolvable
  loader fails closed with a clear error instead of starting a worker that cannot exec.
- **Generated protobuf location** (`bd51b13`). The canonical module is generated into
  `<repository>/target/generated/hydra-wire` and exported as `OUT_DIR` through `cargo:rustc-env`, so
  the only path string it contributes to `.rodata` is a relative one and no checkout or
  `CARGO_TARGET_DIR` path reaches the binary. Release builds are byte-reproducible with no build
  flags, which removes the earlier `--remap-path-prefix` requirement. The path is shared by every
  build of one checkout, so concurrent builds of *different revisions* of the same checkout must not
  run; `cargo:rerun-if-changed` on the published module keeps a deleted `target/generated` from
  leaving a fresh fingerprint pointing at a missing include.
- **`docs-ui` is an opt-in feature, not a release artifact** (`81f3b93`, `4ae7b62`, `c35b688`).
  Swagger UI at `/docs` is behind a default-off `docs-ui` feature; `/openapi.yaml` and
  `/api-docs/openapi.json` are always served. Plain release builds are byte-reproducible, but a
  `docs-ui` build still embeds `<target>/release/build/utoipa-swagger-ui-<hash>/out/embed.rs` from
  that dependency's own build script, so it differs by one string (a `--remap-path-prefix` restores
  equality). `rust-embed`'s `deterministic-timestamps` feature pins the embedded asset timestamps.
  The feature is never enabled for shipped binaries, so it does not affect the reproducibility
  claim for releases.

## 041 — Multi-backend network plane: optional Guard, Aya-first eBPF and independent mirroring (2026-12-01)

Explicit user product amendment, 2026-12-01. The normative decision record is
[`docs/adr/ADR-041-multi-backend-network-plane.md`](docs/adr/ADR-041-multi-backend-network-plane.md);
the approved design input is [`docs/HYDRA_MULTI_BACKEND_SPEC.md`](docs/HYDRA_MULTI_BACKEND_SPEC.md);
live delivery status and gates are in [`docs/multi-backend-progress.md`](docs/multi-backend-progress.md).
This entry changes documentation only; it makes no build, test or runtime claim.

- **Topology.** Core always runs. The default is exactly one data plane: `hydra-proxy` or
  `hydra-guard`. A mixed three-process installation is allowed only with an explicit,
  non-overlapping enforcement owner per service. Proxy and Guard never depend on each other as
  Cargo packages and neither imports Core. An absent optional data plane is a reported degraded
  state, not a control-plane failure. This supersedes earlier two-process-only topology wording
  (for example the historical note in DECISIONS016) **only as to topology**; the rest of those
  decisions stands.
- **Guard.** Independent optional Linux data plane using Aya-first eBPF in `ebpf/hydra-ebpf` with
  a versioned ABI in `crates/hydra-ebpf-common`. No Python, WASM, general regex, filesystem or
  application parser in the kernel. Runtime rule updates do not require rebuilding. Kernel
  decisions apply only to packets processed after the decision; asynchronous capture is never
  labelled strict.
- **Proxy.** Preserved and now optional. Existing buffered/TLS/decoder/checker behavior, contracts
  and last-known-good configuration remain compatible.
- **Modes.** Guard OBSERVE, SHADOW, FAST and STRICT_RESPONSE are distinct from Proxy buffered
  enforcement. STRICT_RESPONSE stays unavailable in UI/API until the documented first-response,
  persistent-session, multiple-outstanding-request, incomplete-scope and fault gates pass.
  Unsupported framing remains unavailable; the existing Proxy remains the supported option for
  strict request prevention.
- **Mirroring.** An independent diagnostic `MirrorPolicy` to approved collectors or a bounded
  local archive only. It is not forwarding, not flag substitution, not a response selector and not
  a filtering mode. It defaults off, has independent queue/worker/retention budgets, cannot apply
  backpressure to the service, deduplicates observations, prevents recursive self-capture, never
  fans out to arbitrary/opposing hosts, never automatically replays observed production requests or
  submits observed secrets, and never uses a mirror response as the service response. Ownership is
  a design proposal, not implemented: the queue, worker and bounded archive live in the active data
  plane that owns the capture source (Proxy-side for the proxy-backed default, Guard-side for
  guard-backed services); Core holds policy, revisions, stats and audit only.
- **Rules and completeness.** One canonical rule model with capability validation per
  service/backend/action tuple. Capture completeness (`complete_for_scope`, `partial`, `gap`,
  `opaque`, `unknown`) is separate from verdict and enforcement outcome. Unsupported combinations
  are rejected rather than silently reordered or downgraded.
- **Contracts and storage.** Preserve `contracts/hydra/proxy/v1/proxy.proto` descriptors and field
  numbers; add `contracts/hydra/guard/v1/guard.proto` only for genuinely new Guard operations.
  Core remains the only SQLite owner; Guard keeps bounded local state and last-known-good config.
  Desired and applied revisions remain separate; migrations backfill existing rows as
  proxy-backed.
- **Safety boundary.** Workspace `unsafe_code = "forbid"` remains. Only the isolated kernel
  crate/boundary may carry a narrow documented exception and review. Core/UI get no permanent
  kernel capabilities. Attachments are limited to configured services/interfaces; no wildcard
  interception, arbitrary-host execution, packet injection or third-party fan-out.
- **Evidence.** The baseline is owned by `docs/multi-backend-baseline.md` (concurrent pass) and is
  not duplicated here. Historical milestone statements are not current evidence. Privileged
  network tests that cannot run are reported **NOT RUN**, never PASS.
- **Generated protobuf location — resolved (Option A, 2026-12-01).** Manager decision: the
  repository-relative `<repository>/target/generated/hydra-wire`, exported through
  `cargo:rustc-env=OUT_DIR`, is the accepted implementation of the design spec's "generated Rust
  stays in Cargo `OUT_DIR`" intent, recorded as a documented deviation from the literal wording.
  DECISIONS040's reproducibility rationale stands unchanged: the path is repository-relative, so no
  checkout/target path reaches the binary; moving to Cargo's own `OUT_DIR` would embed absolute
  paths in `prost` panic locations and needs a remap/`trim-paths` proof that does not exist.
  Conditions: a future `guard.proto` is compiled by the **same** `hydra-wire` build into the **same**
  directory with the same staging-rename publishing and exported `OUT_DIR`; `proxy.proto` keeps its
  canonical path, package, field numbers and generated output; no codegen rewrite; no hand-edited
  generated code; and the existing caveat that two builds of **different revisions** of one checkout
  must not run concurrently stays in force. When `guard.proto` lands, `check-contracts.sh` must
  compile both protos with `--include_imports` and `check-architecture.py` must assert both canonical
  paths plus the absence of an app-local copy. No Guard codegen is implemented by this decision and
  no code changed; see ADR-041 §11.
- **Socket convention (documentation decision, 2026-12-01).** The deployed UDS path is
  `/run/hydra-proxy/proxy.sock` (installer, systemd units, `config/proxy.example.json`); Guard follows
  the same per-service-directory pattern as `/run/hydra-guard/guard.sock`. The `hydra-core` CLI
  compiled default `/run/hydra/proxy.sock` remains a standalone/developer default and is not the
  deployment convention. No code changed.

## 042 — r14 live committed-ID coalescer: prepare-first validation and bounded known-ID suppression (2026-12-03)

Manager ruling on the r14 live coalescer, recorded before implementation. Design:
[`docs/multi-backend-r14-live-coalescer-design.md`](docs/multi-backend-r14-live-coalescer-design.md);
independent review: [`docs/multi-backend-r14-live-coalescer-design-review.md`](docs/multi-backend-r14-live-coalescer-design-review.md);
plan: `docs/superpowers/plans/2026-12-03-r14-live-coalescer.md` (`2026-12-03-r14-live-coalescer.md`, deleted in 06ca67d).
This is a **performance-mechanism** decision, not an SLO/gate claim. It adds no config, API, proto,
schema, queue, worker or durable-storage feature. Gate 3 remains **FAILED at r12's 39.058 s**; r13
is **UNMEASURED**; r14 is **NOT RUN**.

- **Purpose.** Core's v0 reconcile subscriber and v1 capture subscriber receive the same live
  non-capture event with the same `event_id`. Today both call `Traffic::ingest`; the second copy
  pays a projection, one FULL-sync SQL transaction and one retention pass before the DB `UNIQUE`
  constraint reports `duplicates`. The r14 cache removes that second transaction/retention (not the
  projection) for a known committed ID.
- **D1 — prepare-first, poison signal preserved.** Validation/projection (`prepare`) runs for every
  capped input event **before** any cache filter, exactly as today. The cache filters prepared
  `Prepared::Legacy` live rows only. Therefore a malformed reuse of a committed ID remains
  `rejected`, keeps the existing poison warning and `indexing_dropped` accounting, writes no row
  and drops no valid neighbour. The accepted cost is that projection is not eliminated on cache
  hits; no projection-cost claim is made. No cheap incomplete validator is introduced.
- **M1 — mixed-batch accounting.** The outer front-filter `duplicates` count is carried into the
  actual `db.run` `IngestResult` initializer and added to authoritative drops, so a mixed
  `[cached A, new B]` batch reports the cached hit. All-cached, empty and all-rejected batches skip
  `db.run`/retention because no new row is proposed; the next non-cached ingest runs retention.
- **D2 — intentional bounded known-ID suppression.** The cache is capacity-only FIFO, 32 768
  entries, no TTL or global clock. A committed ID remains known until FIFO eviction even if
  retention later deletes its row. A re-delivery of that known ID is suppressed during the window,
  so it cannot resurrect a pruned row. This is an **intentional bounded ID-idempotency extension
  of the performance cache**, not a restatement of existing live semantics: today a live
  re-delivery after retention deletion can re-insert. Retention's right to delete is unchanged,
  new unique IDs are never suppressed, and after FIFO eviction the existing DB uniqueness/dedup
  behavior applies. The only cost if the trade-off is judged wrong is that a known-ID re-delivery
  is suppressed for at most the 32 768-entry window; first-seen events are unaffected. No
  invalidation hook is added (it would require extra retention queries).
- **Scope and safety.** Only `Traffic::ingest` uses the cache; `commit_durable`, ACK/cursor,
  capture/reparse revisions, the Proxy wire, auth/audit, the 256-event cap, retention budgets,
  queue/worker sizes, fsync/WAL settings and the 8 s/15 s/60 s/90 s gates are untouched. The cache
  is per `Traffic` via `Arc<Runtime>`; `with_runtime` preserves it; two independently opened
  `Traffic` instances are isolated. Cache insertion happens only after a successful `tx.commit()`
  while the connection lock is held; rejected/refused/stale/pinned/uncommitted IDs are never
  cached. The DB remains authoritative.
- **Verification.** Pure SQLite/temp-dir unit tests only: RED duplicate transaction count 2 -> GREEN
  1, mixed M1 accounting, D1 malformed-reuse rejection, D2 retention-delete/eviction window,
  concurrent barrier one transaction, failed/busy/rollback no cache entry, capture/durable bypass,
  clone/instance isolation, full-key byte bounds and both 36-byte/128-byte memory estimates. No
  Hydra, fixture, e2e, network or runtime was run by the implementer.

## 043 — Guard-first delivery: Core+Guard default, shared capture crate, Guard/mirror contracts (2026-12-04)

User-priority override recorded before/with implementation. The latest user direction makes
Guard-first the delivery: Proxy is deprecated for *this* delivery, eBPF capture plus independent
diagnostic mirroring are the focus, and the historical Proxy Gate 3 / throughput / visibility
acceptance **no longer blocks Guard**. Those historical failures stay recorded and their
thresholds are **not** relaxed; they are simply no longer a gate on Guard. Product truth is still
`SPEC.md` §15, `docs/HYDRA_MULTI_BACKEND_SPEC.md`, ADR-041 and `REPOSITORY_STRUCTURE.md`. Plan:
[`docs/guard-first-work-plan.md`](docs/guard-first-work-plan.md). Peer implementation notes:
[`docs/guard-mirroring-implementation.md`](docs/guard-mirroring-implementation.md) (mirror domain +
Guard engine), [`docs/guard-kernel-implementation.md`](docs/guard-kernel-implementation.md)
(kernel ABI + object), [`docs/guard-ui-implementation.md`](docs/guard-ui-implementation.md)
(frontend). No runtime, eBPF attach, capture fixture or e2e test was run locally; all privileged
checks are **NOT RUN** until executed on the team1 VM under operator authorization. *(Dated
2026-12-04 statement, preserved as written. For runtime placement the newer record applies: the
2026-12-05 narrow authorization also covers Team2 for Guard-only lab tests — see DECISIONS046 D7
and `docs/multi-backend-progress.md` §1.)*

- **D1 — Core+Guard is a real default pair.** Core connects to the Guard's protected UDS, applies a
  validated guard-scoped service snapshot, and reports the Guard's *own* applied revision. An absent
  Guard is `installed: false`, never a fabricated connected backend, and never fails the control
  plane. The Proxy path is unchanged and still compiled; no new Proxy feature/perf work is in scope.
- **D2 — Shared capture crate (`crates/hydra-capture`).** The Proxy's approved bounded durable spool
  (design §9) is extracted verbatim into `hydra-capture` and consumed by both data planes. The Proxy
  re-exports the same types through its existing module path, so no Proxy call site or test changed
  meaning. All 76 spool behavioural tests moved with import-only edits and pass unchanged under
  `cargo test -p hydra-capture`. `hydra-capture` depends only on `hydra-wire` + serialization; it has
  no networking, database, UI or app dependency (enforced by `check-architecture.py`). A
  `test-support` feature exposes the deterministic spool helpers to another crate's test build; it is
  never enabled in a production build. Core never spools and never depends on this crate.
- **D3 — Guard contracts reuse canonical Proxy types.** `contracts/hydra/guard/v1/guard.proto`
  (package `hydra.guard.v1`) imports `hydra/proxy/v1/proxy.proto` and **reuses** its common types
  (`ServiceConfig`, `ApplyResult`, `EventBatch`, `AckCapture*`, `GetFlowHistory*`,
  `GetCaptureBody*`, `InspectionMode`, `Transport`, `Direction`). Only genuinely new Guard
  operations and Guard-only messages live in it (status/apply/capture-ACK + mirror apply/status).
  `CaptureMessage` gains one additive `optional CaptureCoverage coverage = 35` (fields ended at 34);
  no existing proxy field number is changed. Generated Rust is produced by the **same**
  `hydra-wire` build into the **same** repository-relative `target/generated/hydra-wire` with the
  same staging-rename publishing and exported `OUT_DIR` (DECISIONS040, ADR-041 §11 Option A). No
  codegen rewrite, no hand-edited generated code, and the proxy module's output is unchanged by the
  addition. `scripts/check-contracts.sh` now descriptor-checks both protos (guard with
  `--include_imports`) and `check-architecture.py` asserts both canonical paths.
- **D4 — Coverage is independent of parse state and verdict.** `CaptureCoverageState`
  (`complete_for_scope`/`partial`/`gap`/`opaque`/`unknown`) is a separate domain type and wire field;
  absence means `unspecified`, never `complete_for_scope`. A partial observation never supports a
  definitive negative. The Proxy leaves coverage absent (it does not measure scope completeness);
  only a Guard producer sets it.
- **D5 — Source-aware durable storage.** `DurableBatch` carries a `CaptureSource {kind, instance_id}`;
  the durable commit writes `capture_source(epoch, backend_kind, instance_id, …)` in the **same**
  transaction as the rows and cursor, and `Traffic::capture_epoch_for(kind)` selects a producer's own
  epoch. A mixed Proxy+Guard installation keeps two independent cursors; `capture_epoch()` keeps its
  proxy meaning. Migrations: `0031_capture_source.sql` (traffic feature, depends on `capture_ack`),
  `0032_mirroring.sql` (mirror policy/destination/status, config only, no payload),
  `0033_backend_instance_identity.sql` (adds `backend_instances.last_instance_id`). Existing epochs
  backfill as `proxy`. Core remains the only SQLite owner; Guard owns only bounded local state.
- **D6 — Mirror control is Core policy only.** Core owns `MirrorPolicy`, destinations, desired/applied
  revisions, actor attribution and audit (`modules/mirroring`, real authenticated CRUD under
  `/api/v1/mirroring/*`). It never consumes the packet-rate mirror stream and never stores payload.
  The Guard applies a validated `MirrorSnapshot` and owns queues/workers/collector connections/archive
  bytes. Defaults are `enabled=false` and `metadata_only`; raw capture needs a separate, audited,
  Core-owned `raw_content_approved` flag that a request body cannot set. A failed Guard apply is a
  bounded status-history row and never advances `applied_revision`. `created_by`/`updated_by` come
  from the authenticated actor, never from input.
- **D7 — Honest status.** `/api/v1/system/guard` and the Guard `GuardStatus` separate applied
  revision from capture health and from verdict; `supported_inspection_modes` never advertises
  `STRICT_RESPONSE` (the domain `InspectionMode::is_available` and the capability matrix are the
  source of truth). `tcx_probe`, `cleanup_verified`, ABI version and object SHA are reported only as
  actually measured; `cleanup_verified` stays false until a real SIGKILL-detachment measurement.
- **D8 — Verification scope of this change.** Static + non-network unit verification only:
  `cargo check --workspace --all-targets`; `cargo test -p hydra-capture` (76), `-p hydra-wire` (44,
  incl. coverage + mirror conversions), `-p hydra-guard` (185, peer-owned), `-p hydra-core --lib`
  mirroring (8) / guard_client (7) / traffic (209) / proxy_client::capture (53);
  `python3 scripts/check-architecture.py`; OpenAPI snapshot regenerated from the real handlers and
  deterministic. **NOT RUN:** any Hydra runtime, eBPF load/attach/TCX probe, capture fixture, network
  or e2e test, mirror collector/archive, SIGKILL cleanup, frontend browser, workspace-wide
  `fmt`/`clippy -D warnings`/full test sweep (reserved for the integration pass after peer freeze).
  `STRICT_RESPONSE`, FAST and SHADOW are not advertised as working beyond the domain capability
  matrix; the first slice is OBSERVE only.

## 044 — Core capture-session seam: injected data-plane transport for the shared durable consumer (2026-12-05)

**Context.** The run-5 diagnosis
(`/tmp/opencode/guard-core-ingest-diagnosis-20261204/report.md`) proved that the shared Core
`CaptureConsumer` hard-wired the Proxy transport: on the Guard socket its first RPC was
`hydra.proxy.v1.ProxyControl/GetStatus` and its stream would have been
`hydra.proxy.v1.ProxyTelemetry/StreamTelemetry`, while `hydra-guard` serves only
`hydra.guard.v1.*`. Every Guard capture session therefore ended `UNIMPLEMENTED` before a stream
existed; the failure was logged at `debug`, so Core wrote no rows, no `capture_source`, no
`capture_ack` and no WARN. The design already specified the missing piece
(`docs/multi-backend-guard-capture-design.md` §7: a `CaptureSession` seam); only the `CaptureAck`
half existed.

**Decision.** Implement the designed seam by dependency injection, exactly like `CaptureAck`, in
Core only:

- `infrastructure/capture_session.rs` defines the backend-neutral `CaptureSession` trait
  (`source() -> CaptureSource`, `readiness() -> CaptureReadiness`, `open(epoch, after,
  max_batch_events) -> CaptureStream`) and the shared `CAPTURE_PROTOCOL_VERSION = 1`.
  *(Superseded by the review-round-2 addendum below: `source()` is removed and readiness
  carries the resolved source.)*
- `infrastructure/proxy_client/session.rs` (`ProxyCaptureSession`) reproduces the pre-fix
  behavior: Proxy UDS connect, `ProxyControl/GetStatus`, ready iff
  `capture_protocol_version >= 1`, then `ProxyTelemetry/StreamTelemetry` with the same
  version/epoch/cursor request.
- `infrastructure/guard_client/session.rs` (`GuardCaptureSession`) uses `GuardControl/GetStatus`
  and `GuardTelemetry/StreamTelemetry`. Readiness follows the Guard's own wire contract:
  `capture.spool_epoch_id` non-empty **and** `!capture.halted`. The Guard has no
  `capture_protocol_version` field and none is invented.
- `CaptureConsumer` now takes `Arc<dyn CaptureSession>` and no longer names any generated gRPC
  client. Epoch selection (`capture_epoch_for(session.source().kind)`), cursor resume, reorder
  window, definitive gap proof, coalescing, commit-then-ACK and resync are unchanged. The writer
  stamps the session's `CaptureSource`; both adapters report an empty `instance_id`, so committed
  bytes are identical to before. *(Superseded for Guard by the review-round-2 addendum below: the
  Guard stamps the advertised `instance_id`; the Proxy remains empty.)*
- Both spawn sites construct their own session (`ProxyCaptureSession` / `GuardCaptureSession`);
  `app.rs` is unchanged. `new_for_source` is removed with the enum branch it existed for.

**Tradeoffs and limits (explicit).**

- *Two connections per session instead of one.* `readiness()` connects + `GetStatus`, `open()`
  connects + `StreamTelemetry`; the pre-fix code reused one channel for status and stream. The
  adapters are stateless (no cached channel), which keeps them testable and avoids a
  readiness/open ordering invariant. This changes connection count, not wire semantics, requests,
  bounds or durability; each channel is dropped with the session. Accepted deliberately.
- *`open()` returns a boxed `Stream`, not `tonic::Streaming`.* `tonic::Streaming` cannot be
  constructed without a live HTTP/2 body, which would force every consumer test to bind a socket.
  The adapters still return the generated client stream (`into_inner()` boxed); the consumer
  already read a generic `Stream`.
- *Failure visibility.* The session-failure log was `debug` only, which is why run 5 was silent.
  The supervisor now logs **one** WARN per consecutive failure streak (first failure), then
  `debug`; a successful session resets the streak. The WARN carries the same bounded tonic/io
  error text already emitted at debug — no payload, no secret, no request body. This hunk is
  small and independently revertible if review prefers to defer observability.
- *Stale-epoch asymmetry was NOT fixed in this transport/identity slice (historical).*
  `apps/hydra-guard/src/grpc/telemetry.rs` then rejected a non-empty `spool_epoch_id` that
  differs from the current Guard epoch with `FAILED_PRECONDITION`, while the Proxy resets
  `after = 0` and records a `spool_epoch_change` loss. After a Guard restart with a new epoch,
  Core would have held the old committed epoch and every stream open would have been refused.
  That was a Guard-side behavioral change plus its own tests and a **separate follow-up**; this
  slice made no restart-recovery claim. The follow-up is now implemented and independently
  reviewed (source-level only) — see the review-round-3 addendum below. This bullet is retained
  as the truthful historical state of this slice, not erased.
- *No scope expansion.* No proto, Guard, kernel, migration, contract or frontend change; no mode
  enabled; no gate weakened; Core remains the only SQLite owner and the data path still never
  blocks on Core/gRPC/SQLite.

**Dependency direction.** The seam is a leaf in `infrastructure`: it depends on the shared
`hydra-domain`/`hydra-wire` types and the existing `modules::traffic::CaptureSource` data type, and
on no generated client, no SQLite and no other adapter. Both adapters depend on the seam; the
adapters do not depend on each other for the session. This is the same infrastructure→modules
import direction that `proxy_client` already uses (it imports `modules::services`,
`modules::traffic`, `modules::flags`); no crate boundary or data-plane→Core import is added. The
pre-existing `GuardCaptureAck` reuses `proxy_client::capture::CaptureAck` and the shared
`CaptureConsumer` by design ("reuse the real consumer, no fork"), unchanged by this decision.

**Verification (static + non-network only).** `cargo check -p hydra-core --all-targets`,
`cargo clippy -p hydra-core --all-targets -- -D warnings`, `cargo fmt -p hydra-core -- --check`,
`python3 scripts/check-architecture.py`; the new socket-free tests (injected session selection,
per-source resume, readiness gate, rate-bounded WARN helper, typed Proxy/Guard readiness) run
green; the temp-UDS Guard/Proxy wire tests are compiled (`--no-run`) but **NOT RUN** under the
local-runtime restriction. RED is proven by compiling the same tests against the pre-fix files
(`E0432 unresolved import crate::infrastructure::capture_session`). Runtime acceptance is a
separate team1 task and is **NOT RUN** here. `scripts/check-contracts.sh` is **NOT RUN** because
it executes the Core binary and no proto/OpenAPI surface changed.

### 044 addendum — review round 1 (2026-12-05): evidence fixes only, no product change

Independent review `/tmp/opencode/core-guard-ingest-review-20261205/report.md` returned
conditional APPROVE with I1–I5. Disposition:

- **I1 is rejected on byte evidence, not accepted.** `repository.rs:1843` already reads
  `LEFT JOIN capture_source s ON s.epoch=a.spool_epoch_id` (no spaces around `=`); the reported
  `s.epo.spool_epoch_id` is the `s.epoch` + `=a.` sequence with `=a` lost in text rendering
  (hex `73 2e 65 70 6f 63 68 3d 61 2e …`). No product SQL was changed. The valid part of I1 —
  a non-discriminating fixture — is fixed by a Proxy-newest mixed fixture that asserts both
  source epochs/cursors, a companion test that proves a kind-agnostic query fails on it, and a
  test that executes the exact product query literal extracted from source.
- **I2** is closed by a fresh, empty `CARGO_TARGET_DIR` build with the kache wrapper explicitly
  disabled (`RUSTC_WRAPPER=`, `CC/CXX/HOST_CC/HOST_CXX` unwrapped), offline and sequential, with
  the test-binary path taken from `cargo --message-format=json`.
- **I3** is closed by recording and asserting the Guard `StreamTelemetry` request
  (`capture_protocol_version`, `spool_epoch_id`, `after_sequence`, `max_events_per_batch`) for
  both a fresh and a resumed source, and by making the not-ready test prove no stream was sent.
- **I4** stays VM-pending; **I5** removes the VM-rebuild instruction in favour of copy + hash
  verification with a GLIBC ≥ 2.39 preflight.
- **M3 accepted as a documented limitation:** the failure-streak counter resets on any `Ok(())`,
  so alternating open-then-EOF/open-failure can log one WARN per retry interval. Bounded per
  interval, no payload or secret; a stricter limiter would be its own change.
- Connection accounting corrected: three concurrent channels per capture session (ACK,
  readiness, stream) versus two before, not two versus one.

Because no product source changed, the release artifact `0ab8fcb2…` and the active pins stand;
only the test binary is rebuilt for clean provenance.

### 044 addendum — review round 2 (2026-12-05): advertised Guard source identity carried by readiness

**Context.** Independent review `/tmp/opencode/core-source-identity-review-20261205/report.md`
(F-4) found the 044 text above stale for Guard after the F-A fix
(`/tmp/opencode/core-source-identity-fix-20261205/report.md`): the durable
`capture_source.instance_id` was empty even though the Guard advertises an identity. This
addendum records the accepted implementation and supersedes only those identity sentences for
Guard; the rest of 044 stands.

**Decision (Guard only).**

- `CaptureReadiness { ready, source: Option<CaptureSource> }` is produced by the **same**
  `GuardControl/GetStatus` observation that proves readiness. `CaptureSession::source()` is
  removed, so there is no accessor that could stamp an identity never observed and no
  `readiness()`→`source()` call-order invariant.
- Guard ready + non-empty `instance_id` → `CaptureReadiness::ready(CaptureSource::guard(id))`;
  the shared consumer stamps that source onto every committed batch of the session. Guard not
  ready → `not_ready()` with no source (existing wait behavior).
- Guard ready + **empty** `instance_id` → bounded error, no stream, no commit, no ACK; the
  supervisor logs one WARN per failure streak. No placeholder is invented. The Guard always
  advertises an id (config → persisted state → generated UUID), so this only affects an
  older/nonconforming producer; it is fail-closed by design, not an ingest failure.
- Proxy is unchanged: `CaptureReadiness::ready(CaptureSource::proxy())` with its current empty
  `instance_id`. `ProxyStatus.proxy_instance_id` is still the epoch alias, not a distinct
  instance identity.
- No proto, schema, OpenAPI, migration, frontend or contract change. `capture_source` keeps
  `epoch` as primary key; `(backend_kind, epoch)` remains the selection identity and
  `instance_id` remains descriptive metadata, not a key.

**Identity bound and its limit (F-2 deferred).** Core truncates the advertised id to 128
**Unicode scalar values** (`chars().take(128)`), matching
`backend_instances.last_instance_id`; it does **not** enforce or validate a byte length. The
Guard's config and persisted-state validators bound the configured id to ≤128 **bytes**, so a
conforming producer's id is preserved exactly and cannot be truncated. For a nonconforming
producer the stored value is a truncated identity, not a byte-validated one; this asymmetry is
recorded and deferred (minor, unreachable for conforming producers), not claimed as Core byte
validation.

**Storage semantics (F-1 accepted, no schema change).** `capture_source` is one row per epoch
and the durable upsert keeps the **latest non-empty** `instance_id` for that epoch. If the same
spool epoch is later served by a different instance (for example state-file loss with the spool
retained), the row describes the most recent serving instance. It is **not** immutable
per-batch history and there is no per-instance provenance guarantee beyond what is actually
stored; multi-instance support is not claimed. The epoch primary key bounds this.

**Verification actually performed (static only).** `cargo fmt -p hydra-core -- --check`,
`cargo check -p hydra-core --all-targets`, `cargo clippy -p hydra-core --all-targets -- -D
warnings`, `cargo test -p hydra-core --lib --no-run` and
`python3 scripts/check-architecture.py` pass. The affected pure/SQLite/mock runs report **78
distinct tests green across 5 filtered runs (82 executions)**, not 82 distinct tests (F-5
corrected). The Guard/Proxy temp-UDS wire tests are **compiled only, NOT RUN** under the
local-runtime restriction. `scripts/check-contracts.sh` is **NOT RUN** (no proto/OpenAPI
surface changed; it executes the Core binary).

**Runtime and artifacts.** Runtime acceptance is **NOT RUN / not claimed**. The previously
approved Core `0ab8fcb2…` **does not include** this identity change; a new Core/test build is
required before the team1 Phase A/B re-run. No Guard/kernel/helper/config pin was refreshed and
no binary or FINAL tarball was rebuilt for this change. The F-A gate
(`guard_capture_source_present`, non-empty producer `instance_id`) remains red until that run.

**Deferred minors (accepted, no source/test change in this docs pass).** F-1 latest-serving
storage semantics (above); F-2 char-vs-byte bound (above); F-3 missing multibyte bound test;
F-5 test-total wording. None is blocking and none changes the contract.

### 044 addendum — review round 3 (2026-12-05): Guard stale-epoch source fix reviewed; docs prerequisite only

**Context.** The stale-epoch follow-up promised above was implemented as a two-file Guard change
(`apps/hydra-guard/src/grpc/telemetry.rs`, `apps/hydra-guard/src/grpc/tests.rs`) and independently
reviewed: `/tmp/opencode/guard-stale-epoch-fix-20261205/report.md` (implementer) and
`/tmp/opencode/guard-stale-epoch-review-20261205/report.md` (**APPROVE — source-level**, for a
future Guard build and TB-02b team1 validation only). This addendum records the reviewed contract
and closes review finding **P1** (the stale documentation); it is a documentation change only.

**Reviewed Guard source contract (matches the Proxy data plane).** A non-empty request
`spool_epoch_id` that differs from the current spool epoch is a capture-epoch change, not a client
error: the stream is served from the **current** epoch at sequence 0, every batch is stamped with
the current epoch, and the stale cursor is never resumed. Matching and empty epochs keep their
exact previous cursor semantics (`after_sequence` is used unchanged, including the empty-epoch
case, which is not forced to 0). ACK remains strict and epoch-scoped
(`request.proxy_epoch_id == spool.epoch()`), so old-epoch data can never be acknowledged against
the new epoch. There is no silent epoch merge or renumber; the epoch change is explicit on the
wire and in Core. Protocol-version rejection, the single-consumer permit, batching/chunking,
bounds, cancellation and `halted` handling are unchanged.

**Core side (existing behavior, cited not executed).** Core opens with its **committed** epoch and
cursor. On the first delivered batch whose epoch differs from the committed one, the shared
consumer resets the reorder window, commits an empty durable reset with the
`spool_epoch_change` loss, then processes the new epoch's events; ACK happens after that commit.
The reset row's `count` is the reorder-window drop count at reset time and its range is the fixed
marker `first_seq = last_seq = 1`; it is **not** a quantified count of the discarded old-epoch
tail (that tail is gone with the old spool and is not knowable). `capture_source` remains one row
per `(backend_kind, epoch)` and keeps the latest non-empty serving `instance_id`, per the
round-2 addendum; no schema, proto or migration changed.

**Empty new spool.** With a stale non-empty epoch and a new spool that has zero durable events,
`StreamTelemetry` succeeds and stays idle (no error, no invented epoch-announcement batch, no
premature ACK). `GetStatus` already reports the current epoch, but Core learns the new epoch from
the first **delivered batch**, not proactively from `GetStatus`, so the `spool_epoch_change` row
is written when the first new-epoch batch is delivered. No data is lost because none exists; no
new-epoch row is written before the reset row.

**Evidence boundary (explicit).** The change is **source-reviewed only**. It is **not** in the
run-7 Guard `4438e6f0…` or the current pin; no Guard/kernel/Core artifact was rebuilt or
refreshed, no binary hash exists for the next Guard, and none is invented here. No runtime,
restart, upgrade, capture, eBPF or e2e case was run for this fix. The normative artifacts remain
Core `89f41a8c…` and kernel object `013e95e4…`; the next Guard hash is **unknown until a future
reviewed build**. Run-7's bounded facts are unchanged: TCP `62/62` PASS, UDP `61 PASS / 1 FAIL`
(`decoded_preview_and_coverage`), acceptance `ok: false` — this fix is not credited with either.
The review's **P2** (no unit test for the empty-new-spool edge) is deferred to a focused
test/runtime case; **P3/P6/P7** are accepted minors with no code change in this docs pass.

**Gate effect.** This closes the **documentation** prerequisite (P1) for a future release/pin. It
does **not** unblock release or pinning: the TB-02b runtime cases (same-epoch resume, new-epoch
reset with one explicit loss row, empty-new-spool idle/first-batch, Core restart, upgrade in
place, host hygiene) are all **NOT RUN**. `DECISIONS044` continues to claim no restart recovery
until TB-02b executes on team1 and is reviewed.

**Test-artifact clarification (2026-12-05, build/static only).** The "release/pin not unblocked"
statement above refers to **production release** approval, which remains blocked on TB-02b. It does
**not** prevent staging an approved **bounded-validation test** artifact: one new Guard
(`6f835ffa…`, built from this reviewed stale-epoch source plus the reviewed UDP datagram-boundary
fix) is pinned only for the Team1 TCP/UDP crash validation, not as a production release. TCP/UDP on
the new Guard and TB-02b remain **NOT RUN**.

## 045 — Guard egress payload nonlinearity: one bounded helper-39 pull and one retry (2026-12-05)

**Decision.** Keep `bpf_skb_load_bytes_relative` (helper 68) as the primary egress
payload read. On a **failed egress read only**, call `bpf_skb_pull_data`
(helper 39) once with `min(skb->len, 320)` and retry helper 68 exactly once. The
code is implemented in `ebpf/hydra-ebpf/src/{classify,kernel,capture}.rs` and
approved for a bounded load test by independent kernel delta review #5
(`docs/guard-kernel-review.md`); the exact object is
`013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410`
(182 368 B).

**Why.** Run 6 proved egress TCP payloads sit in page frags while helper 68 is
linear-only, so `kernel_payload_read_failed` rose 0 → 5 → 10 and no
ServerToClient payload record was emitted. Reading egress with helper 26 at an
assumed `L2 + payload_offset` was rejected: it reintroduces the L2 assumption the
design avoids. The chosen repair is lazy (only after a failed read), egress-only,
bounded and fail-closed.

**Bound and exact guarantee.** The pull request is `min(skb->len, 320)`, never an
unbounded packet. `MAX_PULL_BYTES = 320` is a compile-time constant with a
compile-time assert; it must not grow silently. The exact coverage inequality is

```
captured iff  L2 + payload_offset + min(payload_len,128) <= min(skb->len, 320)
```

If `skb->len <= 320` the whole packet is pulled, so the retry cannot fail for a
packet the classifier already accepted. If `skb->len > 320`, a full 128-byte
preview is still guaranteed for `L2 <= 72` at maximum headers. Payload ends
beyond the pulled prefix, `L2 > 72` layouts, failed pulls and `ENOMEM` remain
explicit, counted `payload_read_failed` gaps. No universal nonlinear-coverage or
performance claim is made.

**Invariants preserved.** Ingress never pulls; zero-length payloads never read or
pull; a linear egress payload never pulls. The fixed 128-byte preview copy is
unchanged; `classifier` and `maps` sections are byte-identical to the prior
object; there is no ABI, map, event, wire, proto, OpenAPI, migration, config,
Guard, Core or harness change in the kernel delta. Both failure edges use the
existing counter slot 7, so no consumer change is required. The helper is called
through Aya's safe wrapper; no new `unsafe` block.

**Publication and pins.** The reviewed bytes were promoted to
`target/generated/hydra-ebpf/guard-ebpf.o` and its sidecar by the existing
same-directory temp + `sync` + `rename` publication procedure (no rebuild, no
flag change). The kernel-enabled Guard was rebuilt from those bytes
(`4438e6f0…`), the embedded object extracted and `cmp`-identical to the
candidate. The probe pin, driver/README/test fixtures and example
`expected_object_sha256` were refreshed together; the superseded `ff02c40c…`
object is refused as "not the current pin" and is **not** labelled
verifier-rejected.

**Deferred.** No object-level predicate for the helper-39 length was added
(review P3-1/N10); a future edit that bypassed the compile-time constant and the
review could cause a bounded linearisation/`ENOMEM` regression, not a safety or
byte-integrity defect. Add such a predicate before the pattern is reused. The
`.rel.text` bytes differ from the prior object only because offsets moved; the
relocation target sequence is identical.

**Runtime status.** Verifier load of `013e95e4…`, TCX attach/chain, capture, byte
integrity, UDP, `SIGKILL`, saturation, mirroring and production readiness are
**NOT RUN**. The run-6 expectations are predictions from the emitted code, not
measurements.

## 046 — Guard-only delivery scope: Proxy is out of delivery gates, code and history preserved (2026-12-05)

**Context.** Explicit user delivery amendment, quoted exactly: *"Proxy is deprecated, no proxy, we
capture via ebpf"*. This is narrower than DECISIONS043 (Guard-first, with the Proxy still compiled
and unchanged) and narrower than `docs/guard-first-work-plan.md`'s "Core + Guard, with no Proxy
process": it removes the Proxy from the **delivery** — no Proxy delivery artifact, build, deploy,
acceptance or release gate — while leaving the Proxy code, contracts and history in the tree and in
the product record. It also supersedes, for this delivery only, every older "default pair = Core+Proxy" assumption, including the two-process-smoke wording in
`AGENTS.md` and the Core+Proxy release route in `docs/operator-ready-release-checklist.md`.
`SPEC.md` §12 item 9 still requires that a proxy-only deployment works; that remains product truth
for the product and is **out of delivery scope** here, recorded by a narrow dated clarification in
§15 rather than by rewriting §12.

**Decision.**

- **D1 — The supported pair is Core + Guard only.** For this delivery the only supported default
  pair is `hydra-core` + `hydra-guard`, and the only required two-process smoke is Core+Guard; that
  smoke is **CLOSED by run-8 evidence** (D9). Proxy **delivery** artifacts, acceptance and release
  gates leave the checklist. This is a scope change, not a capability claim: no Guard gate is
  promoted by the scope change itself. "No Proxy build" means no Proxy delivery artifact, deploy,
  acceptance or release gate: workspace compilation and the existing static/contract compatibility
  checks of the preserved Proxy code remain **allowed, not required**, where the host already permits
  builds and checks (for example `cargo check --workspace`, `scripts/check-contracts.sh`), and
  they are preservation checks, not Proxy delivery gates. This creates **no new dedicated Proxy
  build or test requirement**, and no local runtime, deployment or SSH is authorised by it.
- **D2 — Proxy code, contracts and history are preserved, not deleted or rewritten.**
  `apps/hydra-proxy`, `contracts/hydra/proxy/v1/proxy.proto` with its field numbers, Proxy tests,
  Proxy docs, Proxy artifacts and every historical Core+Proxy result stay exactly as they are. No
  Proxy source file, contract, generated output, pin or evidence is removed by this amendment. A
  future Proxy delivery would need its own explicit user direction and its own gates; nothing here
  is a permanent product removal.
- **D3 — Historical Core+Proxy results are labelled out of delivery, not re-scored.** The recorded
  Proxy Gate 3 latency failures (last measured r12 39.058 s against the unchanged 15 s median
  bound; r13/r14 UNMEASURED), the unrebuilt Proxy release repack and the absent Core+Proxy smoke are
  **out of delivery scope**. They are **not** a new PASS, **not** blockers, and their absence must
  not be read as success. Their thresholds are not relaxed.
- **D4 — Mixed Proxy+Guard is out of delivery and is not claimed validated.** The mixed
  three-process topology remains permitted by `SPEC.md` §15 and ADR-041 for any future delivery, but
  no mixed run, ownership proof or smoke test is claimed here. Under "no proxy" it is not a gate.
- **D5 — Architecture and mode gates are unchanged.** Core remains the only SQLite owner; Guard
  stays independent, bounded and last-known-good only; kernel observations stay bounded and cheap;
  OBSERVE plus diagnostic mirroring remain the available scope; SHADOW/FAST/STRICT_RESPONSE stay
  unavailable and unadvertised until their documented gates pass; mirroring stays diagnostics-only,
  default-off and independently bounded. No new feature is introduced by this scope change and no
  migration to another feature is authorised.
- **D6 — Existing production processes and services are not to be disrupted.** On **Team1** the
  pre-existing production `hydra-core`/`hydra-proxy` processes (run-8 baseline PIDs 684/683, no
  `hydra-guard`) must not be killed, restarted, reconfigured or attached to by this delivery-scope
  change; those PIDs are the **Team1 run-8 observation only** and are not claimed to be the current
  or future production state on any host. On **Team2** the 2026-12-05 preflight found **no Hydra
  state at all** — `systemctl list-unit-files 'hydra*'` → 0, `ps` for `hydra-core|hydra-proxy|
  hydra-guard` → 0, 0 netns, no Hydra BPF objects, qdisc, iptables/nft rules, pins or stage
  (`/tmp/opencode/team2-parallel-validation-20261205-132500-7f3c/report.md` §2.2–§2.3) — while
  eight existing Docker CTF containers and their ~20 published listeners are Team2's live operator
  services and must be preserved untouched. The rule is therefore: do not disturb any production
  process or service actually found; a scope change is **not** authorization to do so, and
  Guard-only runs keep the existing host-invariance checks and must not target those listeners.
- **D7 — Runtime authorization for this session (narrow).** Local runtime stays forbidden under the
  2026-12-01 restriction (`docs/multi-backend-progress.md` §1); nothing here lifts it. The user's
  exact words for the second VM, as quoted in the Team2 preflight report §1, are: *"You can also use
  team2 vm to parallel test"*. Applied narrowly for **this session only**, that authorization plus
  the existing Team1 authorization covers **Team1 and Team2 as target VMs** for **Guard-only** lab
  runtime work inside this delivery's target scope. It does not cover the gateway or ForcAD, does
  not authorize any other host, and does not cover Proxy or mixed runtime gates. It is recorded as
  the user's quote plus the applied scope, not as a paraphrase of authorization text.
- **D8 — Guard gates that remain open are unchanged.** Restart/upgrade TB-02b
  (`guard_restart_same_epoch`, `guard_restart_new_epoch`, `guard_restart_new_epoch_empty_spool`,
  `core_restart`, `upgrade_in_place`), live mirroring (collector/archive/slow/full/disable, dedupe,
  no self-capture, plus the `SPEC.md` §15 secret/replay/credential/audit obligations), saturation/
  loss, the distinct-UID socket path, resource measurements and the release bundle rebuild/repack
  are all still **NOT RUN / NOT DONE**. The Core+Guard two-process smoke is **not** in this open
  list: it is closed by run-8 evidence (D9). Currently true and unchanged: Guard `6f835ffa…` TCP
  62/62 PASS and UDP 62/62 PASS with acceptance `ok:true` on Team1 run 8. These are bounded
  two-process and crash-validation results, not production readiness.
- **D9 — The required Core+Guard two-process smoke is CLOSED by run-8 evidence (bounded).** Parent
  ruling applied: run-8's Core+Guard slice *is* the delivery's two-process smoke, because it ran a
  real `hydra-core` control plane (startup with a validated one-service config/snapshot, real
  capture ingest, commit and ACK against SQLite) together with a real `hydra-guard` data plane (TCX
  attach, capture, preview/byte integrity, `SIGKILL` detach) for **TCP 62/62** and **UDP 62/62**
  with acceptance `ok:true` — evidence `docs/team1-guard-runtime-run8.md` and `PROCCESS.md` §28.
  No Core→Guard snapshot **apply** (applied-revision assertion) is claimed: the configs were
  validated and both processes started, and run 8 asserts no apply path. The Core+Guard smoke is
  therefore the run-8 crash slice itself; **R5/TB-06 is the separate Core+Proxy smoke task** (class
  C, required only if the Proxy pair is advertised, and it is not advertised in this delivery) and
  remains out of delivery (D3). **Scope of this closure, explicit:** it closes the *smoke
  obligation* only. It is **not** a whole-product acceptance, not an authentication or security
  review result, not release readiness, not production readiness, and it does not cover TB-02b
  restart/upgrade, mirroring, saturation, distinct-UID, resource measurements or any other smoke
  variant. The R5/TB-06 Core+Proxy attempt stays BLOCKED on artifact provenance and out of delivery
  — not re-scored here.

**Fix round 1 (2026-12-05, documentation only — review P1–P6).** Independent review
`/tmp/opencode/guard-only-scope-review-20261205/report.md` returned **Spec: APPROVE / Quality:
REQUEST CHANGES**; the six fixes are applied in this entry and the linked docs, without touching
source, artifacts, pins, generated contracts, codegen, builds, runtime, network or Git:

- **P1 (required smoke unowned).** Parent ruling applied as D9 above: the run-8 Core+Guard slice
  **is** the delivery's bounded two-process smoke and is marked **CLOSED** in D1/D8/D9,
  `PROCCESS.md` §29 G0 and `docs/multi-backend-progress.md` §4. No duplicate or unowned gate was
  added and no other smoke variant is claimed.
- **P2a (Team2 host state wrong).** D6, `PROCCESS.md` §29 and the progress update now scope the
  `hydra-core` 684 / `hydra-proxy` 683 PIDs to **Team1 run 8 only**, state that Team2's preflight
  found no Hydra state, and record Team2's eight Docker CTF containers / ~20 listeners as services
  to preserve. The PIDs are explicitly not a permanent current-state claim.
- **P2b (`HANDOFF.md` stale).** A dated run-8 current-baseline pointer is prepended; the older
  Guard notice stays verbatim and is explicitly marked pre-run-8.
- **P2c/P4 ("no Proxy build" ambiguous).** D1, `PROCCESS.md` §29, the progress update, `SPEC.md`
  §15 and `AGENTS.md` now say: no Proxy **delivery** artifact/build/deploy/acceptance/release gate,
  while workspace compilation and static/contract compatibility checks of the preserved Proxy code
  stay allowed where the host permits builds, as preservation checks and not as a new dedicated
  Proxy testing requirement.
- **P2d/P5 (Team1-only leftovers).** `PROCCESS.md` §1's runtime row, `SPEC.md` §15's execution
  restriction and `docs/multi-backend-progress.md` §1/§4 now carry the narrow 2026-12-05
  Team1+Team2 Guard-only session authorization, keep local runtime forbidden, exclude
  gateway/ForcAD/other hosts, and mark the formal Team1 gate row as not excluding the Team2
  parallel validation.
- **P6 (`AGENTS.md`).** A dated delivery-scope pointer note is added at the top of `AGENTS.md`
  naming `SPEC.md` §15 and DECISIONS046 as superseding the Core+Proxy smoke obligation **for this
  delivery only**; no architecture, contract, history or `unsafe`-scope section is modified or
  removed.
- **Minors applied cheaply in the same hunks:** the exact Team2 quote *"You can also use team2 vm to
  parallel test"* replaces the "relayed, text unavailable" wording; G1 now reads "33/33 load-only
  (run 7)" instead of "cumulative"; G4 states 27 durable/ACK records = 3 `flow_opened` + 24 message
  observations, stored as 24 message rows and 19 event rows (16 `capture_terminal`), not 27 event
  rows; G7 lists the `SPEC.md` §15 secret/replay/credential/audit obligations required before any
  future PASS. G8–G10 keep **NOT RUN** with no invented pass criteria, and the remaining minors
  (G8–G10 case definitions, top-line "verified on the team1 VM" wording) are **deferred** as
  recorded.

**Verification of this change (docs only).** No product source, artifact, pin, generated contract,
codegen, build, runtime, network, SSH, BPF or Git write was performed. Files touched: `DECISIONS.md`,
`PROCCESS.md` (new §29 plus a top scope notice; the run-8 entry is untouched),
`docs/multi-backend-progress.md`, `docs/HANDOFF.md`,
`docs/operator-ready-release-checklist.md` (out-of-delivery banner), a narrow dated
delivery-scope paragraph in `SPEC.md` §15 and the dated delivery-scope pointer in `AGENTS.md`.
The pre-existing dirty tree is preserved. Because nothing executable changed, no build or test
gate is claimed by this entry.

## 047 — Guard kernel attachment requires CAP_BPF + CAP_NET_ADMIN + CAP_PERFMON (2026-12-08)

**Context.** Explicit user decision, 2026-12-08: the Guard runs with
`CAP_BPF` + `CAP_NET_ADMIN` + `CAP_PERFMON`. This is the documented attachment
requirement, chosen over rewriting the kernel object or running Guard as root.
It is a **formal contract change**, recorded here, not a silent relaxation.

**Measured basis (Team2 run 8, 2026-12-08).** With Guard holding exactly
`CAP_BPF` + `CAP_NET_ADMIN` (`0x0000008000001000`), the embedded object's
`BPF_PROG_LOAD` returned `EACCES` and the verifier output ended

```
R5 tried to add from different maps, paths or scalars, pointer arithmetic with it prohibited for !root
```

Guard then logged `startup capture did not attach; Guard serves control only`
and capture never became durable. The kernel verifier permits pointer arithmetic
on map/stack pointers only when `allow_ptr_leaks` is true, which requires
`CAP_PERFMON` (or root). The reviewed object indexes a slice over a map value
(`TcReader`, the `SCOPES`/`COUNTERS` paths in the verifier dump), so the older
pair is insufficient **by construction** on this kernel, not by misconfiguration:
`kernel.unprivileged_bpf_disabled` was `2` and the run's preflight was 16/16.
Earlier capture runs passed only because Guard ran as **root**; this is the first
run that reached the case phase with a genuinely non-root, capability-bounded
Guard. Evidence:
`/tmp/opencode/team2-identity-run8-20261208-lep32ocn/` and
`docs/team2-guard-identity-run8.md`.

**Decision.**

- **D1 — The Guard attachment capability set is exactly
  `CAP_BPF` + `CAP_NET_ADMIN` + `CAP_PERFMON`.** All five capability vectors
  (`CapInh`, `CapPrm`, `CapEff`, `CapAmb`, `CapBnd`) must equal that exact mask
  for the Guard process. The comparison stays **exact, not a subset**: a missing
  `CAP_PERFMON`, a missing `CAP_BPF`, a missing `CAP_NET_ADMIN`, or any extra
  capability (`CAP_SYS_ADMIN`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`,
  `CAP_SYS_PTRACE`, `CAP_SETUID`, `CAP_SETGID`, `CAP_SETPCAP`, `CAP_NET_RAW`, …)
  still fails the gate.
- **D2 — Guard remains the only privileged role, and gains nothing else.**
  `CAP_PERFMON` is the sole addition. `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE` and
  `CAP_DAC_READ_SEARCH` remain forbidden on Guard. The bounding set, inheritable
  set and ambient set are each exactly the same three capabilities; no ambient
  capability outside the bounding set exists.
- **D3 — This does not change the Core or fixture contracts, and no other role
  gains anything.** Core stays at zero capabilities in every vector, the fixture
  stays at zero, and the untrusted child, the negative peers and the preflight
  exec-stage probe keep their all-zero expectations. The uid-0 `root` row keeps
  its recorded-not-stripped rule and does not gain `CAP_PERFMON` (it already has
  the full root set and is not judged on `CapInh`/`CapPrm`/`CapEff`).
- **D4 — The privilege-drop mechanism is unchanged.** The shim still empties the
  bounding set, clears the ambient set, sets `PR_SET_NO_NEW_PRIVS`, performs the
  uid transition, re-reads `/proc/self/status` and fails closed with exit 125 if
  the measurement does not match. Only the *expected* Guard mask widened, by one
  capability, in all five vectors.
- **D5 — The 16-row preflight contract is unchanged.** No row is added, removed,
  reordered or relaxed; `exec_stage_permitted` still requires the uid-0 root row
  to declare `--allow-uid-zero` and every non-root row to be capless at the
  execve.

**Options considered and rejected by explicit user direction.**

1. **Rewrite the kernel object** so it performs no map-value pointer arithmetic
   (index with explicit `bpf_map_lookup_elem` on separate keys, or restructure
   `TcReader` to avoid slice indexing). Rejected: it changes reviewed kernel
   source and the pinned object, and would need a new kernel review, new artifact
   pins and a new load-test round for a deployment requirement that the
   capability model can express directly.
2. **Run Guard as root.** Rejected: it abandons the non-root data-plane
   boundary the whole distinct-UID contract exists to prove, and would make
   `uid_guard_caps_exact` and every boundary gate meaningless.

The user chose the third option — record the requirement — and that is this
entry.

**Consistency with `AGENTS.md`.** `AGENTS.md` states *"Guard installation/
attachment is narrowly privileged"* and forbids wildcard attachment, arbitrary
host execution and packet injection. `CAP_PERFMON` is a narrowly scoped
performance/BPF-inspection capability that is required for the verifier's
`allow_ptr_leaks` behaviour on a program that only reads its own attached traffic
scope; it does not widen Guard's attachment scope, its reachable traffic, or its
ability to run anything. Guard is still the single privileged role, still
non-root, and still bounded to exactly three capabilities. No `unsafe` scope, no
Core privilege and no permanent kernel capability for Core/UI is introduced.

**Verification of this change.** Harness and docs only. Files touched:
`DECISIONS.md` (this entry), and in `tests/operator/guard-identity/`
`uid_config.py`, `uid_probe.py`, `uid_exec.py`, `verify_uid.py`, `driver.sh`,
`evidence/host-snapshot.sh`, `README.md`, `test_uid.py`, `test_shell.sh`.
No product/Core/Guard/kernel/config/probe/contracts file, no build, no
runtime, no network/SSH/BPF/Hydra/mount/UID operation and no Git write was
performed. Static evidence is the pure test suites (`test_uid.py` and
`test_shell.sh`), which fail closed on any capability drift and on a real host
mutation. Runtime remains **NOT RUN**; nothing here is an acceptance claim.

## 048 — Team2 CTF lab quiesce authorized for M3 windows (2026-12-09)

**Decision (operator, 2026-12-09).** Team2 (`10.58.57.3`) is the operator's own
A/D VM. For M3 (Guard mirror saturation) runtime windows the standing CTF lab —
eight Docker containers under `/srv/ctf-services/{auto,bazaar,invoice,minerfarm,vault,wow}`
(started 2026-11-22 by `ctf-services.service` running
`/usr/local/sbin/ctf-start-services.sh`, i.e. `docker compose -p ctf-<name> up -d --build`
per project) — may be quiesced for the duration of a run and must be restored
afterwards.

**Procedure recorded for run windows:**
1. Before the run: inventory and record the container list (`docker ps`),
   then `docker stop $(docker ps -q)`. The Docker daemon stays up;
   `docker ps -q` returns empty, so the M3 `host_no_docker_conflict` gate
   observes a genuinely clean host rather than an asserted one.
2. After the run and owned teardown: restore with
   `systemctl restart ctf-services.service` (re-runs the boot-path start
   script for all six compose projects) and verify all eight containers are
   up again.
3. The quiesce window, the observed container list and the restoration
   verification are recorded in the run's evidence and run doc.

**Boundaries unchanged.** This authorization covers Team2's CTF lab only and
only for M3 runtime windows. It does not authorize stopping anything during
capture, does not touch Team1, does not change the M3 gate semantics (the gate
still fails closed on any running container it observes), and does not relax
any other host precondition. Without this authorization the standing rule —
preserve unrelated services, do not stop another standing lab — applies.

## 049 — M3 baseline gate is delta-based; Guard counter findings to be fixed (2026-12-09)

**Decision (operator, 2026-12-09).** Two operator decisions from the run-5
diagnosis (`docs/team2-guard-m3-run5.md` §7):

1. **M3 baseline eligibility gate becomes delta-based.** The zero-loss gate
   (`loss_entries == 0 && healthy`) is unsatisfiable on any live veth because
   ambient ARP/IPv6 frames always bump `kernel_unsupported_shape` → capture
   `degraded` → `eligible_for_baseline: false`. The gate is changed to baseline
   the ambient loss at a pre-traffic sample and disqualify only when loss
   **grows** during the measurement window. This measures what the baseline
   actually claims (no new loss), and matches the Team1 lifecycle precedent
   that small `kernel_unsupported_shape` counts are expected non-IP frames. It
   is a gate-semantics change authorized by the operator; it does not relax the
   overflow verdict conjunction (queue at bound + positive drop delta + no
   `last_error` + flat emitted), which is unchanged.

2. **Guard product counter findings are fixed in this delivery**, not deferred:
   (a) `admission_queue_full` must not label account-mutex contention
   (`try_lock` failure → `AdmissionBusy`) as a queue overflow — surface the
   spool's `AdmissionBusy` outcome distinctly in `GuardCaptureStatus.loss`;
   (b) the `kernel_unsupported_shape` severity path must not treat out-of-scope
   non-IP frames as capture loss (scope-filter or split the counter so ambient
   frames do not force `degraded`), while preserving fail-closed behavior for
   real in-scope loss. Kernel-side semantics stay within the Aya-first boundary:
   counter changes are bounded counters in `ebpf/hydra-ebpf` with the versioned
   ABI in `hydra-ebpf-common`; no rule/parser/regex in the kernel.

**Evidence discipline unchanged.** Both changes go through the same
implement → RED/GREEN → independent review → VM run pipeline as everything
else. A kernel-object counter change re-pins `guard-ebpf.o`; the new pin
replaces `013e95e4…` only after build and review, recorded in the run
evidence. Prior runs are not retroactively re-judged; run-5 remains a
truthful BLOCKED/FAIL record.

## 050 — Round-17: pin-coupled ambient tolerated set and scoped baseline provenance (2026-12-09)

The round-16 review (`.review-20261208/m3-round16/review.md`, `be414902…142f0`)
returned **CHANGES_REQUIRED** with one blocking finding: the delta gate's
tolerated set was written as the literal code `kernel_unsupported_shape`, but
DECISIONS 049 item 2 (the same delivery) turns that code into in-scope loss and
introduces `kernel_ambient_non_ip` — so the gate as delivered would tolerate
nothing the product actually emits ambient-side and would still fail the
baseline case. Resolved as follows.

- **Pin-coupled tolerance, not a constant.** `AMBIENT_TOLERATED_LOSS` is
  replaced by `AMBIENT_LOSS_BY_KERNEL_OBJECT` keyed by the kernel object sha256
  the sample itself reports: run-5 object `013e95e4…` →
  `kernel_unsupported_shape`; DECISIONS 049 item 2 object `e0e1ccc3…` →
  `kernel_ambient_non_ip`; any other object → empty set (fail closed). The map
  is data, not a redesign of the gate; growth/reset semantics are unchanged.
- **Scoped provenance.** Only the `saturation-baseline` case's provenance gate
  passes `ambient_degraded_ok=True` (suppresses exactly one problem — the
  degraded flag); every saturation path keeps the strict default. Gate detail
  records the scoping decision explicitly.
- **Counter reset is not tolerance.** A decreasing loss counter
  (`loss_counter_reset`) disqualifies: the series changed, nothing was proven.
- **Pins re-cut for the 049.2 product** (guard, kernel object, probe
  recognition set; store `/var/tmp/hydra-pinned-20261209`); superseded pins
  recorded, prior store untouched.
- Suite after the change: 453 tests OK (438 prior + 15 new round-17 cases).

No gate is relaxed beyond the pin-coupled set: growth, reset, in-scope codes,
halted/partial captures and pin mismatches still disqualify, and the overflow
conjunction is untouched.

## 051 — Baseline delta gate: ambient growth and bounded-preview truncation are recorded, not severity-driving (2026-12-09, operator)

Run 6 (`docs/team2-guard-m3-run6.md`) produced the first kernel-attached
end-to-end baseline measurement and disqualified it on three loss codes. The
operator reviewed the attribution and decided the gate semantics for two of
them. This entry extends DECISIONS 049; it does not relax record loss.

- **Ambient growth is tolerated, not disqualified.** Under DECISIONS 049 the
  ambient code was tolerated only while it did not grow. Run 6 measured
  `kernel_ambient_non_ip: 9 → 11` — and run 5 measured the identical shape
  under the superseded object's code. The growth is generated by the fixture's
  own first packets (ARP / IPv6 ND on the lab link), i.e. by the very traffic
  the case exists to measure, so a no-growth rule is unsatisfiable for
  `saturation-baseline`. The ambient code of the sample's own pinned kernel
  object (`AMBIENT_LOSS_BY_KERNEL_OBJECT`, unchanged, still fail-closed for an
  unknown object) is now recorded in `loss_delta` and never disqualifying.
- **`kernel_preview_truncated` is a non-severity code.** The kernel counts it
  for records that **reached** the ring with the bounded 128-byte preview
  shorter than the packet (`ebpf/hydra-ebpf/src/capture.rs:116-124`); a record
  lost to a failed reserve is `kernel_reserve_failed`. The product itself
  excludes it from `KernelCounters::indicates_loss()` and `capture_degraded`
  (`apps/hydra-guard/src/capture/mod.rs:258-268`,
  `apps/hydra-guard/src/grpc/control.rs:366-370` — "reported, never
  severity-driving"). Run 6 measured `0 → 400` for a 200-byte-payload burst
  against the pinned `preview_bytes = 128`. The harness now has the same
  reading via `NON_SEVERITY_LOSS_CODES`, which contains exactly this code.
- **Record loss still disqualifies.** `mirror_dropped` (and every other code
  outside the two classes) still disqualifies on any growth, any count, or a
  new appearance. Run 6's `mirror_dropped: 0 → 35` therefore remains a real
  finding: the baseline burst is unpaced while the baseline mirror policy queue
  is pinned to 64 records, so the fixture momentarily overflows its own queue
  budget. Fixture calibration (pacing or a wider baseline queue pin) is a
  separate decision and is **not** taken here.
- **Counter reset is unchanged.** A decreasing counter disqualifies for
  **every** code, including the two non-severity classes: the series changed
  (epoch change / re-attach), so nothing was proven. This is an integrity check,
  independent of severity.
- **Unchanged:** the overflow verdict conjunction, every absolute-mode strict
  check, all pins, the caps, and every provenance rule.

Gate detail now records `non_severity_codes` and `non_severity_decision:
"DECISIONS-051"` next to the existing `decision: "DECISIONS-049"`. Suite after
the change: **456 tests OK** (453 prior + 3 new DECISIONS-051 cases; 3 prior
round-16/round-17 cases updated to the new semantics with their intent
preserved — the "a new code disqualifies" case now uses `mirror_dropped`, a
real record-loss code, instead of `kernel_preview_truncated`).

## 052 — Baseline burst pacing: satisfy the zero-queue/zero-drop baseline at the pinned 64-record queue (2026-12-09, operator)

DECISIONS 051 left one run-6 finding open: `mirror_dropped: 0 → 35` in the
baseline window. Attribution (run-6 doc §4.3): the baseline burst was
unpaced (`interval_ms = 0`; 400 events in under a second) while the baseline
mirror policy queue is pinned to `65536 B / 64 records`, so the queue
transiently overflowed on arrival rate alone (peak 64 queued + 35 dropped = 99
outstanding; the single worker emitted 300 records by the first post-burst
sample). Product defaults are 8 MiB / 65 536 records, so this was fixture
calibration, not a product queue-capacity defect.

- **Decision:** pace the baseline burst at `BASELINE_CLIENT_INTERVAL_MS = 10`
  ms/request (`m3_contract.py`), passed by the baseline traffic path
  (`m3_runtime.ProductionRuntime._traffic`). 200 requests take ~2 s — well
  inside the 25 s burst budget — and the continuously reading metadata-only
  collector plus the measured >300 records/s worker keep the queue near zero.
- **What is NOT changed:** the queue pin (`65536/64` for the baseline, `16`
  records for the queue-full case), the burst plan (200 × 200 B), every cap
  (12 MiB / 9000 messages / 25 s / 45 s / 65 536 / 16), the product artifacts
  and their pins, and the overflow verdict conjunction. The queue-full case
  keeps its own `QUEUE_FULL_CLIENT_INTERVAL_MS = 20` pacing.
- **New coverage:** `test_round18_production.py` (6 cases) drives the real
  `run_case` chain and asserts the baseline client argv carries exactly the
  paced interval, that the interval is bounded and fits the burst budget, that
  queue-full keeps its own interval, and that the exact run-6 loss window now
  disqualifies on `mirror_dropped` alone (the two DECISIONS 051 classes are
  recorded, and a reset of either still disqualifies).
- Suite after the change: **462 tests OK** (456 after DECISIONS 051 + 6 new
  round-18 cases).

## 053 — Forwarding failure policy is explicit and configurable (`on_unavailable`): additive, Proxy-only (2026-12-10, operator)

The operator asked for reversible flag forwarding between the two lab VMs
(DECISIONS-less deployment, see [`docs/team2-flag-forwarding-lab.md`](team2-flag-forwarding-lab.md))
and for the behaviour when the target is unreachable to be configurable. The
product had no such setting: `hydra_domain::Forwarding` carried only the team,
target, pattern and framing, and an unreachable target simply failed the
connection. `UnavailablePolicy` exists, but only for Guard backends, where it
means *observe vs enforce* in a scope — a different question that must not be
reused.

- **Decision:** add `on_unavailable: ForwardUnavailable` to
  `hydra_domain::Forwarding` with `Deny` as the serde default and
  `FallbackLocal` as the only alternative.
  - `deny` keeps the historical behaviour exactly: the client is refused and
    never reaches the local backend.
  - `fallback_local` relays to the service's own `upstream_address` **without
    substitution**, because the local application must see real values; the
    fallback is a plain relay, not the rewrite bridge.
- **Contract:** additive only. `ForwardingConfig` gains field `8`
  (`ForwardUnavailable`), and the enum's zero value is
  `FORWARD_UNAVAILABLE_DENY`, so an older peer and every stored document keep the
  fail-closed meaning. Any value this build does not implement is refused by the
  wire conversion instead of being guessed. `proxy.proto` field numbers 1–7 and
  the framing oneof are unchanged; `contracts/openapi.yaml` is regenerated and
  the contract check passes.
- **Surface:** Core accepts `on_unavailable` on the `forwarding` object
  (`deny` | `fallback_local`), defaulting to `deny` when omitted; the Proxy
  applies the policy on connect failure and logs one `warn` with the service,
  target and fallback address. No Guard file or migration changed. The forwarding form has an **If the target
  team is unreachable** control; it always sends the field, and an older saved
  service loads as `deny`.
- **What is NOT claimed:** there is no per-request fallback, no active health
  probe, and no counter for fallback events (the Proxy statistics contract is
  unchanged). Fallback triggers only when the target connection fails; a target
  that accepts and then misbehaves is treated as normal traffic.
- **Evidence:** unit tests in `hydra-wire` (round-trip, fallback value, unknown
  value refused), `hydra-core` (omitted means deny; explicit value carried), and
  `hydra-proxy` (deny refuses a closed target; `fallback_local` yields a plain
  `Direct` upstream to the local listener). Live on Team2 with Core
  `1d7bcdcd…` and Proxy `003999e5…`: a closed target gave connection refused
  under `deny` and `200` from the local Bazaar under `fallback_local`, then the
  real target was restored and the substituted/restored path re-verified with the
  real flag absent from the wire. `cargo fmt --check` clean and workspace clippy
  shows only the pre-existing unused-dependency warning. The Core library suite
  passes 508/508 in most runs but `modules::traffic::ws_tests::
  pause_stops_pushes_and_resume_resnapshots_with_new_generation` fails
  intermittently under full-suite load: **2 of 5** full-library runs at clean HEAD
  `942d7c6` in a detached worktree (same test, same assertion) versus **1 of 4**
  with this change. It is a pre-existing timing flake in WebSocket pause/resume,
  not a regression from forwarding, and it is not fixed here.

## 054 — Guard defensive capture + content filtering delivery: INLINE semantics, checker-store deviation, NOT RUN disclosures (2026-12-10)

Delivers the approved plan
`docs/superpowers/plans/2026-12-10-guard-capture-filtering.md` (`2026-12-10-guard-capture-filtering.md`, deleted in 06ca67d)
(Tasks 1–10) for authorized A/D CTF use. Commits in order: `42d8216` (domain
inspection model + guard ABI v2 capture), `85ef935`, `1d8a31d` (stream-window
accumulation), `b1a0190` (per-direction stream window), `cff638c` (NFQUEUE
INLINE enforcement, Task 6), `5ca283d` (shared `hydra-request-checkers` crate +
guard python continuation, Task 7), `606d673` (Core Traffic Explorer
integration, Task 8), `7b619fd` (frontend, Task 9), `1de0288` (operator lab,
Task 10). SPEC §15 gains the INLINE wording; the audit doc gains a delivery
status note; REPOSITORY_STRUCTURE.md names the inline module.

- **NFQUEUE approval (user, 2026-12-09/10):** "NFQUEUE explicitly in scope;
  no additional backends" means no new standalone data-plane
  architectures/processes — INLINE stays inside `hydra-guard`. Implementation:
  `apps/hydra-guard/src/enforcement/inline/` behind the `inline` cargo feature,
  an owned `hydra_inline_<instance>` nft table, lease-counter installation with
  a 3 s TTL/500 ms refresh and a read-tolerant steal check, single blocking
  verdict worker, GSO on, non-blocking queue, idempotent teardown, honest
  `kernel_overflow` counting (fail-open-on-full deliberately left off).
  Kernel decisions apply only to later packets; split TCP messages may pass;
  previously delivered bytes are never recalled. The UI shows the
  packet-vs-message guarantee beside INLINE rules, and `drop_packet` is
  offered only for guard-inline services.
- **Deviation — guard-local python program store:** plan Task 7 anticipated
  distributing checker programs to Guard over RPC. Implemented instead: Guard
  resolves `filter_type: python` rules to `<program_root>/<rule_id>.py` from a
  guard-local store (`[capture.python] program_root`), because no Core→Guard
  program distribution RPC exists and adding one was out of this delivery's
  scope. The `hydra-request-checkers` crate reuses the exact proxy
  `worker.py` (verbatim `include_str!`), the exact bwrap sandbox invocation
  and length-prefixed IPC, so the checker contract is one implementation used
  by both planes. Distribution stays a future change, not silently promised.
- **Local-test authorization (dated, narrow):** the operator authorized a
  local synthetic fixture *lab harness* (`tests/operator/guard-filtering/`)
  to be *written and committed*, not executed: the dated restriction in
  `docs/multi-backend-progress.md` §1 still forbids starting Hydra or capture
  fixtures on the dev host, so the harness runs team1-only and every scenario
  is recorded NOT RUN in `docs/guard-live-lab-check.md`. Pure config-render
  and parser smoke checks of the harness were run locally and involve no
  Hydra process.
- **Contracts:** `proxy.proto` gains additive `CaptureMessage.inspection_hits`
  (field 36) + `InspectionHit`; `guard.proto` keeps reusing the canonical
  shapes; `openapi.yaml` regenerated (inspection-mode enum gains `inline`);
  frontend generated types refreshed. Proxy protobuf descriptors and field
  numbers 1–35 unchanged.
- **What is NOT claimed:** no live NFQUEUE scenario has passed anywhere yet
  (root-required; team1-only). The `kernel_overflow` counter is implemented
  and counted but not observable via `GET /system/guard` (GuardStatus carries
  rule counters only) — a known wire-contract gap for a future change, stated
  in the harness report rather than faked. `measure.py` results do not exist
  yet; no p50/p99/RSS/CPU number may be quoted from this delivery.
- **Verification:** workspace `cargo test` 1605 passed / 0 failed (Task 8),
  bun 355 tests pass (Task 9), `scripts/check-contracts.sh` OK,
  `scripts/check-architecture.py` OK with the `hydra-request-checkers` edges,
  harness python compiles + `sh -n` clean. Pre-existing clippy baseline
  unchanged (`missing [lints]` in hydra-protocol-sdk/runtime, clamp warning in
  hydra-ebpf-common). Live privileged verification: **NOT RUN** — never PASS.

## 055 — Live-lab verifier fix + operator-pipeline validation on team1 (2026-12-11)

Follow-up to 054's NOT RUN table: the operator authorized live lab work on
team1 for this session (Core+Guard scope; Proxy deprecated for this delivery).
Evidence first, conclusions after.

- **Kernel BPF_PROG_LOAD rejection — root cause and fix.** Guard apply failed
  with `kernel_program_load: … Permission denied`; the (now-visible) verifier
  log ended `invalid access to memory, mem_size=592 off=80 size=65535 / R3 min
  value is outside of the allowed memory range`. Root cause chain: the
  record-tail zero-fill (a bpf2bpf call after the `inline(never)` capture-length
  read) makes the verifier forget a spilled scalar's refined range, so the
  size argument of `bpf_skb_load_bytes`/`_relative` arrived unbounded
  (`0..0xffff`) even though source-level clamps existed. LLVM had also proved
  the explicit jump guard in `TcReader::read` dead (plain-load range
  propagation), so guard removal + verifier forgetting combined into rejection.
  Fix (kernel 6.8, team1-verified load+attach): `#[inline(never)]` on
  `capture_len()` (keeps LLVM from proving the guard dead; LLVM then lowers the
  constant-size record fill into `bpf_loop`, helper 238, now on the approved
  helper list in `scripts/build-ebpf.sh` with rationale), an explicit jump
  bound `size > MAX_CAPTURE_BYTES → Err` in `TcReader::read`, and a
  guard-last branch clamp in `read_payload` mirroring `clamp_capture_bytes`
  exactly (MIN..MAX window instead of the old `clamp(1, MAX)`; host test
  updated to the ABI contract). `check-ebpf-b3/b5` gates still pass.
- **Fat-error bounding.** `State::set_error` truncates to a 4 KiB prefix with
  an explicit `[truncated N of M bytes]` marker and logs the full text
  (previously the status reply itself exceeded Guard's 256 KiB control encode
  budget and Core saw `OutOfRange`); `ApplyResult.error_message` (supervisor
  error, inline activation, rule rejection) is bounded to 64 KiB via the new
  shared `bounded_error_text` — a verifier log can no longer make the apply
  reply undecodable. Unit tests for both.
- **Operator pipeline proven live on team1** (fresh `install-hydra.sh` run,
  Core+Guard active, UI at :8080): login → create guard service (`bazaar`,
  ens18 observe, HTTP 202) → external ingress traffic visible in
  `/traffic/flows` with byte counts → regex filter on `raw.bytes` applied
  (HTTP 202) → `GET /system/guard` shows `applied_rules_revision` matching and
  `rule_hits` incrementing with real traffic. Not proven this session: INLINE
  enforcement/NFQUEUE and the harness scenario table (below); those stay NOT
  RUN.
- **Field finding (`raw.bytes`, not `stream.text`).** Packet-scope rules
  evaluate `raw.bytes`; the Guard observe/inline evaluation paths populate
  only `raw.bytes`/`raw.truncated`/`direction`. A `stream.text` regex rule
  silently evaluates Unknown (no hit, no error) — confirmed live (no hits with
  `stream.text`, hits with `raw.bytes`). The harness `apply_filter` now uses
  `raw.bytes` with a comment; a UI/doc note that packet-scope rules must name
  `raw.bytes` belongs to a future change.
- **Capture-source finding.** Traffic from a host to its own interface IP
  routes via loopback and never traverses ens18 TCX — local curls on team1 do
  not produce captures; peer/laptop-side requests do. Documented in
  `docs/guard-live-lab-check.md`.
- **Installer.** `scripts/install-hydra.sh` gains optional `GUARD` support
  (unit, config writer, restart/rollback paths) — exercised by the fresh team1
  install. Probe examples (`apps/hydra-guard/examples/`) stay out of shipped
  binaries (dev-deps only, commented).
- **Verification:** `cargo test -p hydra-guard --features kernel,inline` 308
  passed (one timing flake in the mirroring engine queue test observed twice,
  passes consistently in isolation — same class as the 053 flake note); eBPF
  host tests 48 passed; `build-ebpf.sh` clean incl. helper allow-list;
  final object load+attach verified on team1 (kernel 6.8); pre-existing clippy
  baseline unchanged. Harness scenario table: still NOT RUN this session
  (harness fixes committed untested-at-runtime; re-run on team1 required).
### 056 — INLINE enforcement was silently fail-open: rule wiring, restart reactivation, visible counters (2026-12-11)

Live UDP/INLINE verification on team1 exposed a defect chain behind an
apparently healthy shadow-mode picture. All three fixes are in this session's
commits and live-verified.

- **Rule wiring (the real bug).** `InlineLifecycle::update()` constructed the
  decision engine with `rules: None` — the engine's `decide` reads
  `self.rules.compiled()` per packet, so *every* packet took the
  `unavailable_allow` fail-open path. INLINE enforcement had never worked in
  any deployment; nothing surfaced because shadow-mode hits came from the
  observe path and looked healthy. Fix: `InlineLifecycle` carries a
  `OnceLock<Arc<RuleCoordinator>>`, attached once in `app.rs` (the coordinator
  exists from `Rpc::new`), and `update()` passes it into every engine. An
  engine built before attachment still fail-opens, now measurably.
- **Restart reactivation.** Guard's last-good restore re-applies the capture
  snapshot with the *stored* `applied_revision`, so Core's `needs_apply` gate
  sees nothing to do after a Guard restart and the INLINE queue was never
  re-bound — enforcement silently dead until the next revision change, with a
  stale nft table still visible. Fix: `app.rs` startup re-activates INLINE
  from the last-good plan right after the capture apply (`inline re-activated
  from last-good plan`). The rule snapshot is deliberately not restored from
  disk: a fresh process reports `applied_rules_revision = 0`, Core's existing
  reconcile pushes the rules, and until then packets fail open, counted.
- **Counters on the wire.** `guard.proto` gains additive
  `InlineCounters inline_counters = 18` on `GuardStatus` (field numbers after
  the existing 17, no reuse), projected through Core `GuardView` →
  `/system/guard` → regenerated `contracts/openapi.yaml`. Every accept reason
  is counted separately so a fail-open is never silent again; this counter
  line is what exposed the wiring bug during the live run.
- **Installer completeness (operator requirement: the install finishes with a
  working system).** `scripts/install-hydra.sh` now installs `nftables`
  (required by the INLINE NFQUEUE selectors), writes `[inline] enabled=true`
  into the generated `guard.toml`, and verifies the shipped guard bundle
  before enabling it: `hydra-guard --check` (new) prints
  `kernel_capture=<bool> inline_enforcement=<bool>` from build features before
  any config validation, and the installer `require`s kernel capture plus a
  successful config check, refusing an install whose guard binary cannot
  observe or enforce. `hydra-guard` default features are unchanged.
- **Deployment finding (documented, not fixed here):** a DNAT'd service
  (docker-proxy port publish) is invisible to the INLINE input-hook selectors
  — prerouting rewrites the destination before the input hook, so the queue
  rule never matches. Kernel capture still observes; no verdict applies. The
  verified UDP drop used a host-bound listener. Lifting this needs a
  prerouting-hook design change; operators must bind inline-enforced services
  on the host address. Recorded in `docs/guard-live-lab-check.md`.
- **Live results (team1, kernel 6.8.0-155):** TCP capture PASS, UDP capture
  PASS (flows API `transport=2`), TCP INLINE drop PASS (`dropped: 7`, fixture
  never received the marker), UDP INLINE drop PASS (`dropped: 1`, listener
  never received the datagram), restart reactivation PASS. Kernel 7.x and
  team2 remain NOT RUN (no accessible host). Lab restored to the
  operator-pipeline state afterwards.

## 058 — docker `-p` INLINE enforcement via pre-DNAT prerouting; nft JSON ct-status bitmask defect (2026-12-11)
- **Decision:** approved approach A (`docs/superpowers/specs/2026-12-11-docker-p-inline-enforcement-design.md`): docker `-p`-published services become inline-enforceable. The selector queue moves from the input hook to **pre-DNAT prerouting** at priority `dstnat - 10` (−110): the client→service rule matches the configured host address + published port before Docker's DNAT (−100), so no container address/port knowledge is needed. The service→client direction is identified by conntrack — `ct status dnat ct direction reply ct original proto-dst <ports>` — plus an `output` chain at `filter + 10` for locally generated service replies. Direction attribution is by queue identity (`queue_start` vs `queue_start + 1`), never tuple guessing; reply-queue packets are attributed to the single active scope without address matching. The docker-bridge heuristic (`is_forwarded_scope`) and the FORWARD chain are removed (bridge-IP scopes cannot match pre-DNAT packets). Supersedes the DECISIONS056 "bind on the host address, not behind a DNAT" deployment finding.
- **Defect 1 (live, fixed `82be3e4`):** nftables 1.0.9's JSON parser rejects the CLI ct tuple spelling (`ct original proto-dst` → "Unknown ct key"); the JSON encoding is `{"key": "proto-dst", "dir": "original"}`. The whole batch was rejected atomically, so activation failed honestly (`nft_failed`) instead of half-applying.
- **Defect 2 (live, fixed this change):** the JSON equality form `{"op": "==", "left": {"ct": {"key": "status"}}, "right": "dnat"}` compiles to an *equality* test against the full `ct status` bitmask, which never matches a live connection (confirmed/seen-reply bits are always set). Proof on the lab host: per-rule counters on a diagnostic chain at the same priority — equality form **0** hits on reply packets, CLI bitmask form 3/3; `nft monitor trace` showed replies traversing the Guard chain straight to `policy accept`. This made server→client UDP enforcement silently pass-through while every failure counter stayed 0 — caught only by the live drop test, not by counters (the engine's `accepts` is indistinguishable from the trigger datagram's accept). Fix: JSON bitwise form `{"op": "==", "left": {"&": [{"ct": {"key": "status"}}, "dnat"]}, "right": "dnat"}` (renders `ct status & dnat == dnat`); `ct direction` and `ct original proto-dst` equality forms were verified correct live (enum and integer, not bitmasks).
- **Diagnosis method (reusable):** `/proc/net/netfilter/nfnetlink_queue` gives per-queue delivered counts (a zero-sequence queue proves packets never reached the engine, excluding engine bugs); `nft monitor trace` with a `meta nftrace set 1` witness rule at −111 shows every chain/rule evaluation.
- **Live evidence (team1, kernel 6.8, nft 1.0.9, external vantage laptop):** docker `-p` fixtures; enforce `raw.bytes regex DROPMARKER[0-9]+ → drop_packet`. TCP: benign echo delivered, client→server marker never reached the container, server→client banner never reached the client (via the output chain — docker's userland proxy terminates published TCP locally; the prerouting reply rule is transport-independent and proven on UDP). UDP: benign delivered/echoed, c2s marker dropped (`docker logs` 0 markers), s2c marker reply dropped after the fix (leaked before). Counters `dropped: 3, accepts: 8, rule_hits: 4`, all failure counters 0. Selector batch validated with `nft -j -c` before deployment. Details in `docs/guard-live-lab-check.md`.
- **Constraints:** the capture slice still observes exactly one enabled service (`unsupported_scope` with two enabled guard services) — INLINE verification required temporarily disabling `bazaar-guard`, restored afterwards (`desired == applied`, `last_error: None`). Known documented gap: a **host-local** client to a docker `-p` service is DNAT'd in nat output and never traverses prerouting; external clients (the threat model) are always covered.
- **Tests:** 313 hydra-guard lib tests with `--features kernel,inline` (incl. new UDP reply/c2s skb probes and the bitmask-form assertion); workspace clippy `-D warnings` and fmt clean; batch dry-run `nft -j -c` PASS on the lab host.

## 057 — Farm is host-only: sandbox removed, global Python launcher (`uv` | `system`) (2026-12-11, operator)
- **Decision:** explicit user direction ("remove sandbox, run all on host just as childs, add select uv or bare python", requirements must work for Python too). The bwrap/cgroup sandbox execution mode is removed from the product. Farm exploits and the Python flag submitter run as ordinary host child processes of Core's OS user — the only execution mode. A global `host_runtime.python_runtime` selector chooses `uv` (default; per-run resolution, unchanged command line) or `system` (bare `<system_python> -u exploit.py` with dependencies pre-installed by Core).
- **System launcher requirements:** listed packages install once via `<system_python> -m pip install --target <work_dir>/pylibs …` (pip cache `<work_dir>/pip-cache`), tracked by a sha256 marker (`.hydra-packages`) so unchanged lists skip pip and changed lists reinstall; runs get `PYTHONPATH=<work_dir>/pylibs`. Dependency preparation stays inside the attempt/run timeout. Missing pip fails explicitly. Same package validation (≤32 entries) applies to both launchers.
- **Compatibility:** legacy `operations.json` containing `execution_mode`/`sandbox` still boots (fields parse-and-drop, dropped on next save; `Settings` lost `deny_unknown_fields`). Manifest `memory_mib`/`cpu_percent` remain in the schema (validated, unused) because stored run rows contain them. `SettingsView.sandbox_configured` became `host_runtime_configured`.
- **Removed:** `infrastructure/sandbox/` (engine, bridge, worker child), `SandboxSettings`/`ExecutionMode`, sandbox branches in `app.rs`/runner, `tests/e2e/farm_execution.py`, `tests/sandbox/`, `docs/sandbox-integration.md`.
- **Why:** fresh-VM preparation time (10-minute budget) must not depend on bwrap/cgroup provisioning; the host runner is the tested path and operator-selected since the 2026-10-17 amendment.
- **Evidence:** `cargo test -p hydra-core --lib` 495/495 (incl. process-group kill tests with grandchild sentinels); `cargo clippy -p hydra-core --all-targets -- -D warnings` clean; frontend `bun test` 344/344 and `bun run build` clean; `scripts/check-contracts.sh` passes with regenerated `contracts/openapi.yaml`. Runtime e2e (`farm_host.py`, `python_submitter.py`) NOT RUN locally per the standing operator execution restriction; authorized on the team1 VM. Design: `docs/superpowers/specs/2026-12-11-farm-host-only-design.md`. Review pass: wf-reviewer APPROVE at `1fadd86` after fix pass (process-group kill, cancel handling, concurrent pipe drains, install mutex, deploy docs).

## 059 — Guard INLINE accepts IPv6 unicast endpoints; kernel scope family defect (2026-12-11)
- **Decision:** IPv6 local addresses are accepted for guard-backed services in **INLINE mode only** (both transports). Previously two validation gates rejected every v6 address (`unsupported_address_family`, "not a supported unicast IPv4 endpoint") even though the nft ruleset already rendered `ip6 daddr`/`ip6 saddr` selectors, the conntrack reply rule is family-agnostic, the queue envelope parser parses IPv6, and the engine matches scopes on `IpAddr` equality. A v6 service is configured as its own service entry (the slice still allows exactly one local address per service — dual-stack per service remains a non-goal, typed refusal unchanged).
- **IPv6 OBSERVE is refused, not accepted (review finding, `capture_unavailable_for_family`):** the original delivery claimed "observe + inline" on a false recon premise — the kernel capture classifier emits IPv4 frames only (`classify.rs` answers `0x86dd` with `NotIpv4`, counted as `kernel_ambient_non_ip`, which is deliberately excluded from capture-health accounting), so a v6 OBSERVE service would have applied cleanly and silently observed nothing: exactly the silent-failure class this project forbids. The typed refusal is enforced in `validate_scope`, in `revalidate` (last-known-good restore), and documented in `guard-kernel-review.md`. INLINE enforcement is unaffected (nft selectors, not the classifier); its Guard flow telemetry and mirroring remain IPv4-only until the classifier emits v6 frames.
- **Endpoint quality check made family-aware:** v6 rejections keep the existing arms (`::1` loopback → `unsupported_topology_loopback`, `::` unspecified, `ff00::/8` multicast, `fe80::/10` link-local) and add the **v4-embedded `::/96` classes** (IPv4-mapped `::ffff:a.b.c.d` and IPv4-compatible `::a.b.c.d`) plus deprecated site-local `fec0::/10` with code `unsupported_address`: deprecated endpoint forms no modern host assigns, accepted only as silently dead v6 selectors. V6 has no broadcast concept.
- **Defect found live, fixed `95cd4b2`:** the first v6 apply failed with `scope_encode_failed: IPv4 scope has non-zero address tail bytes`. `publish()` in the kernel backend hardcoded `FAMILY_IPV4` while the address bytes were family-aware, so the shared scope encoder rejected the 16-byte v6 address as an IPv4 tail violation. The kernel ABI already supported IPv6 (`FAMILY_IPV6`, 16-byte `addr`, decode tests in `hydra-ebpf-common`); only the userspace encoding was wrong. The family now follows the endpoint via `AttachPlan::scope_keys()` with a unit test pinning both families.
- **Live evidence (team1, kernel 6.8, nft 1.0.9, netns vantage):** no routed IPv6 in the lab, so the external vantage is a temporary network namespace (ULA `fd00:6176::2/64`) behind a veth whose host side hosts the fixtures — packets genuinely traverse prerouting/output. Rule: enforce `raw.bytes regex DROPMARKER[0-9]+ → drop_packet`, packet_payload/both/deny. One transport per service (single-scope slice), so the matrix ran twice. UDP: benign delivered/echoed, c2s marker dropped, s2c marker reply dropped. TCP: benign delivered, c2s markers dropped, s2c banners dropped, zero fixture leaks. A first run with only the UDP scope active showed the TCP marker reaching the fixture (`LEAK-C2S`) — transport scoping is real, not silent pass-through. Counters reconcile per matrix (`dropped: 2, accepts: 5` UDP; `dropped: 32, accepts: 43` TCP), all failure counters 0. v6 selector batch dry-run `nft -j -c` PASS.
- **NOT RUN (honest):** docker `-p` v6 publishing (needs daemon-side ip6tables configuration outside this change; host-bound v6 covers the selector semantics); global-unicast/routed v6 from a real external host (no routed v6 in the lab; the netns vantage exercises the same hooks). Details in `docs/guard-live-lab-check.md`.
- **Tests:** 321 hydra-guard lib tests with `--features kernel,inline` (incl. v6 scope accept/reject quality classes with exact typed codes, the IPv6-OBSERVE refusal through validate and revalidate, revalidate coverage for v6 inline accept and v4-embedded rejection, v6 selector rendering for both chains, v6 UDP c2s/s2c engine probes with counter assertions pinning that the regex decides rather than the incomplete path, kernel scope-key family test); fmt + clippy `-D warnings` clean. Review pass: wf-reviewer BLOCK at `093ce6f` (silent IPv6-OBSERVE blind spot, test-path and hardening minors) — all findings implemented in this fix pass.

## 060 — Guard INLINE python-decided drop: held verdict, `on_error` disposition, failure counters (2026-12-12)
- **Decision:** approved held-verdict design (`docs/superpowers/specs/2026-12-11-python-inline-drop-design.md`): a `filter_type: python` enforce rule on an INLINE scope is decided by the bounded Python checker pool, not the regex engine. In `process_packet`, after regex evaluation yields no terminal decision (an explicit Allow, or a Drop the packet path cannot enforce, ends evaluation first), the engine holds the queued packet and asks the pool for the inspected payload; first `Match` applies the rule's action; any `Unknown` (no program, busy, timeout, missing pool — folded into one outcome, no new schema field) applies that rule's existing `inspection.on_error` (`allow` fail-open / `deny` fail-closed), which is also the UI knob ("On inspection error"). The kernel NFQUEUE is the pending buffer — no userspace sweeper; queue overflow stays counted (`queue_overflow`).
- **Counters:** new additive `guard.proto` `InlineCounters` fields `checker_fail_allow = 11`, `checker_fail_deny = 12`, projected through Core `InlineCountersView` → `/system/guard` and the regenerated OpenAPI snapshot; every Unknown is counted on exactly one of the two. Frontend: python rules keep `filter_type: python` on edit (`guardInspectionPayloadPart` — fixes a silent rewrite to `regex`), inspection note and Services-page INLINE counter line added; partial counter reports are omitted from the guard narrowing, never invented as zeros.
- **Live evidence (team1, kernel 6.8.0-155, netns vantage):** binaries `--features hydra-guard/kernel,hydra-guard/inline`; `bazaar-guard` disabled during the matrix, restored after. Missing program → Unknown → allow released (`checker_fail_allow: 20`, `rule_unknown: no_program`); provisioned program → Match dropped (`dropped: 9, rule_hits: 9`), NoMatch echoed; slow program (sleep 1 s > 500 ms deadline) → Unknown → allow released after ≈1 s hold; same program with `on_error: deny` → fail-closed drops of both marker and benign (`checker_fail_deny: 2`); fast program under deny → Match still drops, NoMatch still echoes, zero checker failures. All five matrix rows PASS; details in `docs/guard-live-lab-check.md`.
- **Operational findings (recorded, not fixed):** the default 20 ms `deadline_ms` cannot cover bwrap cold start (20-packet burst: `busy: 18, timeout: 2`, all fail-open — lab used 500 ms; sizing/saturation NOT RUN); program files are bind-mounted into pool workers so program replacement needs a Guard restart (not hot); guard SIGTERM shutdown times out (systemd SIGKILL after 15 s) on every restart including with no inline scope — open issue, unaffected verdicts.
- **Tests:** 9 new engine tests with real bwrap programs (match-drop, nomatch, Unknown×both dispositions, no-pool, regex precedence both ways, non-Drop action, timeout); `PythonChecker` blocking-handle tests; frontend `bun test` 361 pass; `sh scripts/check-contracts.sh` PASS after frontend rebuild. Review pass: wf-reviewer **CHANGES_REQUIRED** at `96f52d2`; both blocking findings fixed with tests: (1) the python verdict path consulted rules regardless of mode/expiry/direction/scope — a *shadow* python drop rule (or an expired, opposite-direction or stream-scoped one) could enforce or fail-closed-drop from a packet; `CompiledSnapshot::python_rule_ids_for_packet` now applies the regex packet path's full gate set (enforce-only, expiry via `now_ms`, inspection direction, non-stream-window scope) before any checker call, while the telemetry accessor `python_rule_ids_for` stays mode-agnostic for capture-path statistics; dead `is_enforce` removed; (2) `[inline].enabled` with `[capture].enabled=false` was accepted although the rule coordinator and checker pool only exist inside the capture pipeline — every governing python rule would decide from `no_pool` (fail-open, or a fail-closed blackhole with `on_error: deny`); the combination is now refused in config validation with a typed message. Feature-build clippy also fixed a pre-existing collapsible-if in the inline backend drain loop. Re-review: **APPROVE** at `5a612ca`. Tracked follow-ups (non-blocking, reviewer-identified): (a) a python `Match` with `rate_limit { on_exceed: drop_packet }` maps to Accept and terminates python evaluation — fail-open; needs either a compile-time refusal of python+rate-limit or `on_exceed` unwrapping; (b) the packet-governance predicate now exists in three places in the engine — worth a shared `rule_governs_packet` helper to prevent drift.

## 061 — Proxy removal: Core+Guard is the whole product (2026-12-12)
- **Decision (explicit user direction, standing, supersedes DECISIONS046's delivery-scope preservation):** *"remove hydra proxy fully"*. The proxy data plane is **removed product-wide**, not deprecated for one delivery: `apps/hydra-proxy`, `crates/hydra-protocol-sdk`, `crates/hydra-protocol-runtime`, `crates/hydra-rewrite` (orphaned when forwarding died), `plugins/`, `contracts/hydra/proxy/v1/proxy.proto` (types folded verbatim into `contracts/hydra/guard/v1/guard.proto` — same field numbers), `infrastructure/proxy_client`, maintenance, the `ProxyView`/`/system/proxy` API surface, the forwarding/flag-substitution feature and all proxy-pair test suites are deleted. The product is the **Core + Guard pair**; `BackendKind::Guard` is the only backend and `backend` is required in `ServiceInput` (no omission-equals-proxy).
- **Migration policy:** single-plane startup migration for the JSON services store — legacy-tolerant parse; every explicit-proxy or backend-absent service is **deleted** with one `control.migrate.remove_proxy` audit row each; guard documents are **sanitized** (removed payload fields stripped) and the strict shape re-serialized; the shared desired revision bumps so a running Guard re-applies. SQL `migrations/0035_remove_proxy.sql` rebuilds `backend_instances` with `CHECK ('guard')` and deletes the proxy row (it asserts a live plane); `capture_source`'s historical `proxy` rows stay as inert production history. Historical rows that *describe* removed surfaces (findings, favorites) are kept; rows that *assert a live plane* are deleted.
- **Honesty note (recorded, not silently dropped):** the per-receipt critical-stream durability guarantee (`stream_critical`/`ack_critical`, `critical_receipts`, the `critical_spool_bytes`/`critical_dropped` status fields and the buffered `Block { http_status }` enforcement executor) died with the proxy. Guard's durable spool + ACK floor remains the loss-accounting mechanism and Guard flag ingestion is bounded/lossy parsed events exactly as its wire contract states; `critical_receipts` rows stay as inert history. The `Block { http_status }` action stays in the rule schema (stored rows may reference it) with its refusal pinned at compile time where no backend can synthesize a response. WS active-bytes history snapshots, traffic favorites/probe/sample APIs and the WASM plugin surface (sdk/runtime/plugins, decoder activation UI) are removed outright, not ported; guard-served history/bodies stay.
- **Tests/evidence:** workspace gates green at every task (fmt/clippy `-D warnings`/`cargo test --locked --workspace` 27/27 suites); `check-contracts.sh` single-proto green; `check-architecture.py` green; frontend `bun test` 312/312 + `bun run build` clean; installer compatibility tests updated and green (`bash -n` + `python3 tests/compatibility/{installer,installer_config,team1_lab_safety,team1_runner_safety}.py`); new `tests/e2e/guard_pair.py` Core+Guard process-pair contract smoke wired into CI (local run NOT RUN under the dated operator restriction — team1-only; CI carries it). Remaining grep hits for `hydra-proxy` in `scripts/` are the installer's upgrade-cleanup code and negative assertions only.
- **Cost if wrong:** an operator with existing proxy-backed services loses those service documents at next Core startup (audit rows name every deletion; restore the SQLite backup to recover); proxy test evidence cannot be regenerated without a product change.

## 062 — UI-authored Python packet filters (2026-12-12)

- **Decision:** Core owns Python source, SHA-256, attribution and audit. Migration
  0036 references `control_attribution(kind,id)` because rules are stored in the
  control snapshot, not a `filters` table. GET/PUT/DELETE `/api/v1/filters/{id}/program`
  use the authenticated filter boundary. Source is not part of list or audit responses.
- **Distribution:** the UI reserves a disabled ID, validates and installs the program
  before requesting activation. Guard's additive store/remove RPCs use a dedicated
  result containing the digest; validation alone never advances applied state.
  A mismatch in Guard's bounded hash inventory triggers repair. The program root
  is exclusively managed: files for missing filters are removed.
- **Runtime:** supersedes the restart limitation of 060 and N3 of the M1 design.
  No legacy boolean checker. The JSON envelope carries the version and kind,
  preserving separate metadata/payload budgets. Per-request lookup replaces
  single-file binding. Workers have no writable host state. One existing slot
  handles one-shot validation; a busy slot may require retry. Save does not
  execute a handler with synthetic data; runtime failures follow `on_error`.
  New installs set 250 ms for cold starts; older installs must configure
  `[capture.python]` explicitly. Core and Guard should be upgraded together.
- **Recovery:** GuardStatus field 21 distinguishes an unavailable Python inventory
  from an empty one. Core skips program synchronization on that tick; service
  updates and counters remain available. Guard recreates missing private roots,
  and workers rebind when the device/inode changes. An unsafe or overfull
  directory requires operator correction.
- **Live evidence (team1, 2026-12-12, `25acf80`):** both default-build
  `tests/e2e/guard_pair.py` cases passed. With the kernel+inline release in
  temporary test namespaces, Chromium created a disabled draft, received
  `400 no_handler` for a legacy checker, retried on the same ID, edited and
  reopened the saved program. The API confirmed the applied digest and refused
  a stale write with 409. A UDP echo fixture received all four requests;
  clean replies passed and only the outgoing marker replies were dropped.
  Removing the test program directory triggered repair at revision 3.
  Changing the marker took effect without restart. Totals: 6 accepts, 2 drops,
  0 fallbacks, queue overflows or verdict errors. Deleting the rule removed
  the program. Sustained-load testing **NOT RUN**.
- **Installed pair:** Core `fc2a39c35873` and Guard `495e03ee9647` (SHA-256
  prefixes), Python pool configured, kernel available, service and rule
  revisions 57 applied, no last error. No fixture rules or namespaces left.
  At 15 s after restart `ps` reported Core 23,040 KiB RSS / 1.5% CPU and
  Guard 17,576 KiB / 1.7% (startup sample, no active Python rules).

## 063 — Capture counter availability, scope-miss honesty and activation facts (2026-12-12)

- **Decision:** a failed or unreadable kernel counter map is **unavailable**, never a healthy zero. `KernelBackend::read_counters` returns `Result<KernelCounters, KernelError>` (the Aya adapter's `.ok()` no longer destroys the four distinct kernel error codes); `GuardCaptureStatus` gains additive fields 16–20 (`counters_available`, `counters_unavailable_reason`, `kernel_scope_published`, `kernel_capture_bytes`, `apply_gaps`), projected through Core `GuardCaptureStatusView`. An unavailable counter reading degrades capture (completeness cannot be proven); the objectless build reports `counters_available = false` with the build reason and does **not** degrade, because there is no capture to prove complete.
- **Scope-miss honesty:** `COUNTER_SCOPE_MISS` counts well-formed packets that matched no configured scope — ambient traffic on the interface, or a window with no scope published. It is no longer a term of `KernelCounters::indicates_loss()`; it stays observable in the `loss` map. A kernel-side generation slot (REPORT item 14) that would separate pre-apply from post-apply loss was **not** implemented: it requires an `ebpf/hydra-ebpf` + ABI change that cannot be built or run under the dated operator restriction, and the userspace-only `apply_gaps` accounting covers the reconfiguration-window fact instead. Kernel object therefore unchanged; **NOT RUN** stays true for anything kernel-runtime.
- **Activation facts vs build capabilities:** `kernel_scope_published` (scope maps live right now), `kernel_capture_bytes` (the clamped capture length published to the kernel `CONFIG` map at every apply, so the configured preview length is honored instead of the ABI default) and `apply_gaps` (re-apply windows that replaced the TCX links while capture was configured) are reported separately from `kernel_available`/`tcx_probe`. Timed-out capture drains are now **aborted**, not detached (the `JoinHandle` was dropped on the 5 s stop deadline, leaving the task draining a dead ring). `AttachmentManager::kernel_status` no longer clobbers the backend's `cleanup_verified` (REPORT item 20, latent); a failed cleanup still can never be reported verified.
- **Tests:** named RED→GREEN tests for scope-miss-not-loss, counter-failure propagation through `State`, availability/degraded semantics and status projection, re-apply gap counting, and abort-on-timeout; `cargo test -p hydra-guard --lib capture` plus the Core guard API tests; `sh scripts/check-contracts.sh` (proto descriptor + regenerated OpenAPI snapshot) and `python3 scripts/check-architecture.py` green. Runtime/kernel evidence **NOT RUN** under the dated operator restriction.
- **`unavailable_deny` status counter (integrator, same change):** the service's `on_unavailable` policy now reaches Guard rule evaluation (REPORT item 6; `UNSPECIFIED`/`allow` keep the fail-open release, `deny` fails closed, and `deny` outside INLINE is refused with `unavailable_policy_unsupported`). A fail-closed drop for lack of an applied rules snapshot must be observable like its fail-open twin, so `InlineCounters` gained the additive field `unavailable_deny = 13`, projected by `grpc/control.rs` and Core's `/api/guard` `inline_counters` view. RED→GREEN tests in both crates; no other field or number changed.

## 064 — Additive decoder profiles and framing parameters on the wire (2026-12-12)

- **Decision:** `ServiceConfig` gains `optional FramingParams framing = 12` and a new `FramingParams` message (`kind` oneof `delimiter`/`fixed_size`/`length_prefix` + `max_frame`, field numbers 1–4 within the new message only; historical ServiceConfig numbers 3, 4, 8–10 stay retired). This is purely additive: every pre-decoder snapshot decodes identically (`framing` absent ⇒ unchanged behaviour), and last-known-good state files without the `decoder` field load as `raw` with no spec.
- **Validation contract:** `hydra-domain::DecoderSpec` (`crates/hydra-domain/src/protocols.rs`) is the single validator for the six decoder ids (`raw`, `utf8`, `http`, `delimiter`, `fixed_size`, `length_prefix`): the three framing ids require matching framing parameters (`max_frame` 1..=8192, delimiter 1..=64 bytes, width 1/2/4/8), the three non-framing ids reject any framing parameters, and unknown ids are refused with typed errors. `http` additionally requires TCP (enforced by the snapshot validator); framing ids are refused for UDP at configure time and never accumulate cross-datagram state.
- **Guard path:** `ScopeService` carries `Option<DecoderSpec>` into the plan; the capture supervisor publishes specs to `CapturePipeline::set_decoders` on every successful apply (and clears them on detach); the `DecoderRuntime` (`apps/hydra-guard/src/inspection/decoding/`) keeps bounded per-flow directional sessions (≤512), resets on flow close/loss/reuse/gap/opaque coverage, emits ≤32 frames per feed (extras dropped and counted), caps pending state at `max_frame`, and emits `utf8.spans`/`utf8.text` for `utf8`, `http.method`/`http.path`/`http.version`/`http.status`/`http.body_length` (+ capped headers) for `http`, and `frame.*` facts for the framing ids. Decoded output only fills the display/typed-field surface of the telemetry event (`event_for_decoded`); coverage, state, counters and `raw_request` are untouched.
- **Tests:** RED→GREEN tests for wire round trip (`hydra-wire`), spec validation and legacy persistence (`hydra-domain`, Guard `state`), plan threading and persisted revalidation (Guard `config::scope`), and decoder semantics (`inspection::decoding`, `telemetry::encode`); `sh scripts/check-contracts.sh` and `python3 scripts/check-architecture.py` green. Runtime capture evidence **NOT RUN** under the dated operator restriction. The frontend service form (owned by a follow-up worker) must send `protocol_id` plus the matching `framing` object for the framing ids and no `framing` for `raw`/`utf8`/`http`, and display `fields['utf8.spans' | 'utf8.text']`, `http.*` fields and `frame.*` facts in the Traffic terminal.

## 065 — Relay with fake flags and the one system flag pattern (2026-12-13)

- **Product change (explicit operator amendment to the 2026-12-12 "no forwarding" rule, per `docs/superpowers/specs/2026-12-13-relay-with-fake-flags-design.md` and the OPERATOR_GOAL ruling "Relay is a new product surface"):** a service may declare a relay destination. Guard then listens on the service's interface + port (TCP accept loop and/or UDP socket) and forwards every connection/datagram to the operator-named destination, optionally replacing matches of the shared flag regex with same-length fake values first. **Not** a proxy restoration: no WASM, no rewrite crate, no HTTP framing, no TLS termination, no response selection, no flag journal or restoration, no arbitrary-host execution, no packet injection, no wildcard listeners. The destination is exactly the operator-entered host/port for that service; relay services stay Guard-backed.
- **Wire (additive, field numbers never reused):** `guard.proto` gains `RelayConfig` (`host`/`port`/`substitute`), `FlagSubstitution` (`UNSPECIFIED` decodes to `RESPONSES`), `RelayListenerStatus` (`service_id`/`port`/`state`/`error_code`), `ServiceConfig.relay = 13`, `ApplyServiceSnapshotRequest.flag_pattern = 5`, `GuardStatus.relay = 22`. Generated Rust comes from the `hydra-wire` build only. Core sends the one system flag pattern (`Settings` → `flag_pattern`) with every service snapshot and re-sends it when the setting is saved (a `watch` channel wakes the reconcile loop, which re-applies the snapshot at an unchanged services revision; the Guard accepts an updated pattern at an unchanged revision and rejects an invalid pattern with `invalid_flag_pattern` without touching the running plan).
- **Validation contract:** `hydra_domain::RelayConfig::validate` (host 1..=253 bytes, no whitespace or `/`, port 1..=65535) is the single validator, enforced by `ServiceSnapshot::validate` for Core's save path, Guard's live snapshot gate and Guard's last-known-good revalidation (`invalid_relay`). `ServiceInput.relay` (`{host, port, substitute: "none"|"responses"|"both"}`, `responses` the default) is optional; invalid values take the existing typed 400 path.
- **Guard path (`apps/hydra-guard/src/relay/`, new module):** apply diffs listeners (kept ones keep running, added ones bind first, removed/re-pointed ones stop after all binds succeed), so a bind/validation failure is a typed error naming the service and port (`relay_bind_failed`/`relay_resolve_failed`/`relay_too_many_listeners`) and leaves the previous plan fully active (commit-or-restore, like the INLINE lifecycle). Relay services contribute **no kernel capture scope** — `RelaySpec::partition` splits the validated plan, and both `validate_scope` and `ScopePlan::revalidate` exempt relay services from the kernel-only address/mode gates while still validating the shared relay limits. Limits: 256 TCP connections total, 5 s connect timeout, 300 s idle timeout, 64 KiB per-direction buffers, UDP mappings idle-expire at 60 s capped at 1,024 (LRU eviction), datagrams ≤ 65,507 bytes, ≤128 listeners. Substitution runs per direction per connection (`none`/`responses`=destination→client default/`both`) over a bounded 512-byte tail carry (`MAX_CARRY_BYTES` 64 KiB force-flush, counted), replacing each match in place with a same-length value (letters/digits re-randomised in class, other bytes kept; splitmix64, no new crate beyond the workspace-bounded `regex`). The relay plan and pattern are part of last-known-good state (`Persisted.flag_pattern`, per-service `PersistedRelayTarget`) and are restored on restart.
- **No blocking of the data path:** the relay hands bounded copies (≤ preview length per read; UDP as whole datagrams) to the same `CapturePipeline` as kernel capture — client→destination as `ClientToServer`, destination→client as `ServerToClient`, plus flow opened/closed events keyed with the documented relay sentinel `ifindex = 0` — so relayed traffic appears in Streams; drops are counted by the pipeline's own loss counters and never awaited. With capture disabled the relay still forwards (byte counters stay truthful, Streams view absent). `GuardStatus.relay` reports measured `running`/`failed` listener rows per service (no third-party hostnames beyond the operator-configured destination), projected by Core's `/api/guard` `relay` view.
- **One flag pattern for all of Hydra:** `Settings` → `flag_pattern` is the single source of truth. At startup the valid system pattern wins and the saved submitter pattern is only the fallback when no valid system pattern exists; saving Settings recompiles the live Flags regex immediately (`Flags::replace_system_pattern`, the same bounded compile as startup — an invalid pattern never replaces a working one and returns the typed 400); saving the submitter configuration never overrides a configured system pattern (its `flag_pattern` field stays in API/storage for compatibility, submitter-form data only).
- **Tests:** RED→GREEN loopback-only tests in `relay::flags` (contained/split/`none`/shape/limits) and `relay` (unchanged forwarding, responses-only leaves requests untouched, limits as constants, bind failure keeps the previous plan, pattern update at unchanged revision, apply diffs, restart restores, UDP both ways, unresolvable destination, spec threading), plus wire round trip (`hydra-wire`), domain validation and legacy loading (`hydra-domain`), Core service-input validation (`modules::services`), status projection (`api::guard`), and the flag-pattern ownership tests (`flags::script_tests`, `modules::settings`); `sh scripts/check-contracts.sh` and `python3 scripts/check-architecture.py` green. Runtime relay evidence (real two-host fixture), privileged network tests and the frontend form **NOT RUN** under the dated operator restriction; the frontend service form (owned by a follow-up worker) must send `relay: {host, port, substitute}` only when the operator chooses "Relay to another host", say that the real service must run at the destination, and show `guard.relay` listener state; the submitter form should say the regex now comes from Settings (its own `flag_pattern` field is stored but no longer drives extraction while a system pattern is configured).

## 066 — Whole-packet capture: kernel ABI v3, no packet-size limit anywhere in the capture/storage path (2026-12-13)

- **Product change (explicit operator direction, `docs/OPERATOR_GOAL.md` ruling "Capture has no packet-size limit" + TODO §3):** traffic capture and storage carry the **whole packet**. The only remaining limit on stored traffic is its total stored size (a separate worker owns the 1 GB default setting); no per-packet, per-row or preview-size limit survives except the RAM/durability bounds listed below. Renumbering note: this entry was authored as DECISIONS066 (the brief said 067 if 066 was taken — it was free).
- **Kernel ABI v3 (`crates/hydra-ebpf-common`, additive-to-2 wire header, no field moved):** `MAX_CAPTURE_BYTES` 512 → **65 536** (a `u16` `payload_len` can never exceed 65 535, so one record holds every representable IPv4 payload; `captured_len` stays `u16` and the `CapturedLenTooLarge` decode arm is now purely defensive); `EVENT_SIZE` 80 + 65 536 = **65 616**; `ABI_VERSION` 2 → 3; `clamp_capture_bytes` and `CONFIG_CAPTURE_BYTES` semantics unchanged — the default is the full window and an operator may lower it (the truncation contract stays exercised and stays explicit). `CaptureEvent` no longer derives `Copy` (a 64 KiB implicit copy would be a silent fast-path regression; `Clone` stays). Guard mirrors the version (`capture::ABI_VERSION`) and refuses an older object by digest/version as before.
- **Kernel program (`ebpf/hydra-ebpf`):** the fixed-size ring reservation stays (the verifier cannot track variable-size ring memory); the whole 64 KiB payload tail is still cleared with one constant-size `bpf_loop` fill (`r3 = 0x10000` before `call 0xee` in the object), so every static predicate keeps its proven shape. The egress linearisation bound grew with the window: `MAX_PULL_BYTES` 704 → **65 674** (`18 + 60 + 60 + MAX_CAPTURE_BYTES`). Object (release, pinned nightly/bpf-linker): **size 192 376 bytes, sha256 `878da3c185f188dbfd14a18ae3266ddca05590902dea617029a3d3c982841df0`**; `scripts/build-ebpf.sh` static checks all pass unchanged except one constant: `scripts/check-ebpf-copy.py` `MAX_CAPTURE_BYTES` 512 → 65 536 (its own "keep in sync" constant; rule 3b expects a tail clear of exactly that many bytes). B3 lower-bound proof: 10 helper 26/68 callsites, every size `r4` lower bound ≥ 1. TCX_NEXT verified from disassembly for both programs. Verifier/attach/packet evidence **NOT RUN** (authorized team1 only) — kernel evidence is produced by the integrator there.
- **Ring sizing:** 2 MiB → **16 MiB** (`RingBuf::with_byte_size(16 << 20, 0)`, power of two as the kernel requires): one ABI v3 record is 65 616 bytes, so the ring holds **~255 whole maximum-size packets** in flight (8 MiB ≈ 127, 4 MiB ≈ 64); 16 MiB is 0.8 % of a 2 GiB VM and inside the Guard unit's `MemoryMax=512M`. `deploy/systemd/hydra-guard.service` needs **no change**: it grants `CAP_BPF` + `CAP_NET_ADMIN` and sets no `LimitMEMLOCK`; on the pinned Linux 6.6+ kernels BPF map memory is memcg-charged (kernel ≥ 5.11), not memlock-charged, and `apps/hydra-guard/src/security` sets no memlock expectations (it owns only the UDS boundary). Documented cost: the per-packet 64 KiB clear is ~65 536 `bpf_loop` iterations per captured packet — deliberate, constant and verifier-proven; an operator needing the last budget can lower `CONFIG_CAPTURE_BYTES`, which changes the captured length, not the clear.
- **Guard userspace:** decode/record path is size-generic (`MAX_PREVIEW_BYTES` = ABI window); config `capture.preview_bytes` and `kernel.capture_bytes` default = **65 536** (validation 64..=65 536, messages no longer hardcode 512); history `max_preview_bytes` default = full packet and the stale "history preview must be 1..=128 bytes" message now names the real bound (reads stay bounded by `sample_max_bytes` ≤ 4096 per page — paging, not a capture limit); telemetry `preview_cap` and relay preview clamp to the ABI window; flow table keeps its defensive `preview_too_large` guard. RAM bounds stay explicit: per-flow reassembly budgets, `global_pending_bytes`, history quota (32 MiB default ≈ 512 whole-packet entries before counted eviction) and drain batching (`DRAIN_BATCH` 64) are unchanged — large packets are dropped and counted, never grown into.
- **Spool and transport:** `EVENT_ENCODED_MAX` 64 KiB → **128 KiB** (one event with a 65 507-byte payload plus metadata fits; admission still refuses larger events as counted `AdmissionOversize`), replay coalescing still bounded by `MAX_BATCH_REPLAY_BYTES` (256 KiB per durable batch, now 2–4 whole-packet events per batch), Guard telemetry server `max_encoding_message_size` 256 KiB → **16 MiB** (a tail batch is ≤ `MAX_TAIL_EVENTS`=64 × ~66 KiB ≈ 4.2 MiB), and Core's telemetry client (`GuardCaptureSession`) now sets an explicit `max_decoding_message_size(16 MiB)` — the tonic 4 MiB default would have silently truncated exactly that stream. Diagnostics body paging is unchanged (`MAX_BODY_CHUNK` 32 KiB pages, `REPLY_DECODE_LIMIT` 320 KiB), so a 64 KiB body still pages. Core reorder window `DEFAULT_MAX_BYTES` 512 KiB → **16 MiB** (256 events × ~65 KiB): the old bound would have started dropping *contiguous* heads under a burst of large packets — still a hard RAM bound, overflow is counted loss. Guard flows truncation fixtures now model an operator-lowered 512-byte capture length, because with the v3 default every fixture datagram is genuinely complete.
- **Wire conversion:** `hydra-wire::capture::from_proto` capped previews at 4 KiB — every whole-packet event from Guard would have arrived at Core as counted poison. The conversion bound now mirrors the ABI window (65 536, local constant: `hydra-wire` keeps its dependency edge list; `check-architecture.py` untouched). **Core storage:** row cap widened end to end — `MAX_ROW_BYTES` 65 536 → **524 288 (512 KiB)** in `projection.rs` (one row carries the original bytes as `preview_hex`, 2 chars/byte ≈ 131 KiB for the largest datagram, plus the lossy text preview; a pathological control-byte payload may lose its *text* preview to the `fit()` chain but never its authoritative `preview_hex`), mirrored by `repository.rs` row checks, `search.rs` per-row decode bounds and `hydra-compression::RECORD_MAX_BYTES` (`hydra_zstd` input cap) 65 536 → 524 288; the `hydra_text` output bound and the table CHECK now follow `ROW_CHECK_BYTES` = **524 800**. Migration **`0038_traffic_full_packets.sql`** (registered in the traffic module's startup chain, strictly after 25 — the zstd tables do not exist before 0025 runs, so a `db/mod.rs` startup listing would rebuild nothing) rebuilds the three zstd tables transactionally with the new `CHECK(length(data)<=524800)`, copying every row verbatim (all are zstd frames under the old CHECK), and recreates the 0025 indexes, budget/favorites triggers and views with byte-identical SQL; the views must be dropped before the table rename because SQLite's `ALTER TABLE RENAME` re-parses every view and refuses to run while a view dangles on the dropped name. Also R34: `capture_body.rs` now writes the `traffic.body.read` audit row **before** calling Guard (attempt starts `success=false`, finalized on the same row afterwards), so a hung or dying Guard cannot erase body-read provenance.
- **Tests (named RED→GREEN):** ABI codec round trip of a 65 507-byte payload, u16-superset window proof, truncation flags from lengths only, clamp window; wire `rejects_generation_prefix_and_preview_violations` moved to the new window (65 537 refused, 65 536 accepted); host classifier boundary tests at the new window (frag-backed 60 KiB+ recover with exactly one bounded pull); Guard end-to-end `a_60kib_packet_flows_and_encodes_without_truncation` (decode → flows → spool replay → wire event: byte-identical 60 KiB preview, no truncation flags, admitted under `EVENT_ENCODED_MAX`); spool `a_whole_packet_event_is_admitted_by_the_widened_cap` (oversize fixtures moved above the new cap); history `a_whole_packet_preview_is_retained_under_the_default_config`; compression `the_row_cap_admits_a_whole_packet_and_refuses_more`; Core ingest `a_whole_60kib_packet_is_stored_without_truncation_under_the_new_row_cap` (row under the new cap, above the old one, `preview_hex` complete, `coverage_state=complete_for_scope`); capture_body `the_body_audit_row_is_written_before_the_guard_call` (the Guard stub blocks until the test has proven the row exists in flight; the audit table is append-only — `audit_no_update` — so the pre-written row is never updated afterwards, and an audit failure can no longer turn a served read into a 503). Final suite state at hand-off: `hydra-ebpf-common` 27 OK, `hydra-wire` 44 OK, `hydra-compression` 9+6 OK, `hydra-capture` 84 OK, `hydra-guard` 444 OK default / 445 OK `--features inline,kernel`, `hydra-core --lib traffic` 234 OK (near-cap/truncation-chain fixtures reworked: with the 512 KiB cap, bounded headers/fields (~320 KiB) can never overflow after the preview drop, so the fixtures reach the cap through JSON-escaped preview bytes — `\u0001` costs 6 text chars + 2 hex chars per payload byte — and the chain provably drops only the lossy text while the authoritative `preview_hex` survives); `check-contracts.sh` and `check-architecture.py` green; fmt/clippy clean on every touched crate.
- **Left open / owned elsewhere:** the 1 GB stored-traffic setting, its UI field and eviction order (TODO §4 worker); live whole-packet check on team1 (TODO §3, integrator); bpf_loop clear cost under load (measure on team1; mitigation documented above). No helpers added; `unsafe_code` scope unchanged (kernel `main.rs` assert only widened to 65 616).

## 067 — Relay via an nftables redirect: Guard never binds the service port (2026-12-13)

- **Product change (explicit operator direction; narrows DECISIONS065's listener model, per the OPERATOR_GOAL ruling "Relay is permitted, only through an nftables redirect"):** for every service configured as Relay, Guard (a) listens on a high, **unprivileged redirect port** and (b) installs **one nftables rule** in a Guard-owned table `hydra_relay_<instance>` (separate from `hydra_inline_*`, created/removed only by Guard) that DNAT-redirects packets arriving on the service's interface for the service's port (and address) to that listener. Guard **never binds the service port**; the real service keeps it. The listener section of `docs/superpowers/specs/2026-12-13-relay-with-fake-flags-design.md` was rewritten to this model; every other DECISIONS065 norm (limits, fake-flag behaviour, no proxy restoration, relay outside the kernel capture scope, bounded telemetry hand-off) is unchanged.
- **Redirect-port allocation:** deterministic — FNV-1a over `(service_id, transport, service port)` maps into the configured `[relay].redirect_port_min..redirect_port_max` range (defaults **20000–29999**, validation 1024..=65535 and min ≤ max), collision-probed in a deterministic allocation order, never claiming a port that is any relay service's own port. Stable across applies and restarts by construction; assignments are additionally persisted with the last-known-good plan (`Persisted.relay_redirect_ports`, service → service port → redirect port) and honoured on restore, so an operator-changed range does not silently renumber a restored plan. A fresh live apply allocates deterministically without the persisted map, so a range change takes effect at the next apply.
- **Rule shape and rationale:** `inet` family, base chain `prerouting`, type `nat`, **priority -110** — strictly ahead of other destination NAT (`dstnat`, -100, e.g. Docker's published ports) so the redirect wins, after conntrack (-200) so `ct` lookups resolve; the same pre-DNAT priority the INLINE table already uses. One rule per service port, family and transport (IPv4 + IPv6, TCP + UDP): `iifname == <service interface>` (nothing beyond the service's own interface), `ip/ip6 daddr == <service address>`, `tcp/udp dport == <service port>`, then `redirect to :<redirect_port>`. No sysctl changes (no `route_localnet`); locally generated traffic never enters `prerouting`, so the redirect cannot loop Guard's own upstream connections or the real service's local traffic; replies reach the client with the original destination restored because conntrack reverses the DNAT for the flow — the table contains no reply rule and never filters.
- **Apply semantics (commit-or-restore, like the INLINE lifecycle):** new listeners bind first (wildcard on the redirect port, family of the service address — a service address is always concrete unicast, so exactly one family), then the owned table is rebuilt atomically (delete-then-add batch); a bind failure (`relay_bind_failed`) or nft failure (`relay_nft_failed`/`relay_nft_unavailable`) is a typed apply error naming the service and port, stops only the listeners the apply started and **restores the previous plan's rule batch**, so the previous plan stays fully active. Kept listeners (same transport + redirect port + destination + substitution) keep running; a service address change only rewrites the rule (the listener identity deliberately excludes the service address). Stale Guard-owned relay tables (crashed or renamed previous run) are deleted at startup (`nft -j list tables`, prefix-filtered, foreign tables never touched) and the current table at shutdown; an empty relay plan removes the table.
- **Status (additive, field numbers never reused):** `RelayListenerStatus` gains `bool redirect_installed = 5` and `uint32 redirect_port = 6`, projected through Core `GuardView.relay` (`redirect_installed`, `redirect_port`) and the frontend relay listener lines (which show `port N (redirect P)` when Guard reports a redirect port). `redirect_installed` is measured apply state, never inferred.
- **Implementation notes:** the relay reuses the INLINE ruleset's shared `run_batch` (`pub(crate)` exposure, no second nft child-process implementation); the nft control is behind a small `RelayNft` trait so the whole apply lifecycle is unit-tested without host privileges (the real `NftRelay` runs `nft -j -f -` and `nft -j list tables`). Config gained the `[relay]` section (`redirect_port_min`/`redirect_port_max`). A leftover debug `eprintln!` in the relay pump was removed.
- **Tests (named RED→GREEN, loopback-only, scripted nft):** ruleset batch text per family/transport for add (`the_plan_batch_installs_a_pre_dstnat_redirect_rule_per_service`, `ipv6_and_udp_rules_use_the_right_family_and_transport`, `tcp_and_udp_get_separate_rules`, `the_remove_batch_deletes_the_owned_table`, `the_batch_is_deterministic`) and lifecycle (`redirect_ports_are_deterministic_and_collision_free`, `the_listener_binds_the_wildcard_redirect_port`, `the_service_port_is_never_bound`, `an_nft_failure_keeps_the_previous_plan_active`, `apply_installs_rules_and_shutdown_removes_the_table`, `stale_owned_tables_are_cleaned`, plus the loopback relay suite re-targeted to the redirect port). Core status projection updated (`relay_listener_rows_are_projected`), frontend narrowing/lines tests updated, `bun test` green. `nft --check` batch validation and all live network evidence **NOT RUN** (authorized team1 only).

## 067 — Relay is nftables redirect only: Guard never binds the service port (2026-12-13)

- **Decision (explicit operator direction, `docs/OPERATOR_GOAL.md` ruling "Relay is nftables redirect only"; supersedes the port-taking listener mode of DECISIONS065 — the earlier "Guard takes the port" behaviour is removed):** for a service configured as Relay, Guard **never binds the service port**. It (a) listens on a high, unprivileged **redirect port** and (b) installs **one nftables rule** in a table only Guard creates and removes, `hydra_relay_<instance>` (always separate from the INLINE `hydra_inline_<instance>` table), that DNAT-redirects packets arriving on the service's interface for the service's port and address to that listener. The real service keeps its port; its external traffic is simply redirected. Numbering note: this entry is 067 because 066 was taken by the whole-packet-capture decision while this work was in flight.
- **Rule shape (verified with `nft -c -j -f -` in an unprivileged net namespace, no rules loaded):** `inet` table, `prerouting` base chain of type `nat` at priority **-150** — strictly after conntrack (-200, so tuples are conntrack-visible) and strictly before `dstnat` (-100, so it precedes container-published ports and any other destination NAT; -110 stays the INLINE table's prerouting priority). One rule per service port, family and transport: `iifname == <service interface>`, `ip/ip6 daddr == <service address>`, `tcp/udp dport == <service port>`, then `redirect to :<redirect_port>`. No sysctl changes (no `route_localnet` reliance); no wildcard rule beyond the service's own interface + port (+ address); locally generated traffic never traverses `prerouting`, so Guard's own upstream connections and replies cannot be re-redirected — no loop by construction. **Replies need no extra rule:** the redirect is a conntracked DNAT for the flow, so conntrack reverses it in the reply direction and the client always converses with the service address/port it originally targeted (TCP and UDP, IPv4 and IPv6 alike); this is documented in code and pinned by the batch-text tests.
- **Redirect ports:** allocated deterministically (FNV-1a over service id, transport and service port, collision-probed) inside the configured `[relay].redirect_port_min..redirect_port_max` range (defaults 20000–29999, unprivileged, validated ≥1024), so the same services always get the same ports across applies and restarts; assignments are persisted with the last-known-good plan (`Persisted.relay_redirect_ports`, additive `serde(default)` — pre-redirect state files load unchanged) and honoured on restore. A service's own port is never chosen as a redirect port; listeners bind the wildcard address of the service's address family, so an address change only rewrites the rule.
- **Guard path:** `apps/hydra-guard/src/relay/ruleset.rs` holds the pure batch functions (`plan_batch`/`remove_batch`, deterministic JSON documents; `rule_specs` derives rules from the applied plan) and the manager diffs listeners and rules together: new listeners bind first, then the owned table is rebuilt atomically (delete-then-add, like the INLINE lifecycle); on a bind or nft failure the started listeners are stopped, the previous table is restored and a typed error naming the service and port is returned (`relay_bind_failed`, `relay_nft_failed`, `relay_nft_unavailable`) with the previous plan still fully active (commit-or-restore). The nft child-process execution is **not duplicated**: `enforcement/inline/ruleset.rs::run_batch` is exposed `pub(crate)` and reused; the `RelayNft` trait injects it so unit tests exercise the lifecycle with a scripted fake. Stale Guard-owned relay tables (crashed or renamed runs) are removed at startup (`cleanup_stale_tables` touches only `hydra_relay_*` names, never foreign tables) and the owned table is removed at shutdown; an empty relay plan removes the table.
- **Status:** `RelayListenerStatus` gains additive fields `redirect_installed = 5` (whether the Guard-owned redirect rule is installed — measured apply state, never inferred) and `redirect_port = 6` (the unprivileged high port Guard actually listens on); `port` stays the service's own port. No field renumbered. Core's `/api/guard` `RelayListenerView` projects both additively and the OpenAPI snapshot is regenerated. Relay services stay outside the kernel capture scope and keep handing bounded, loss-counted observations to the same telemetry pipeline, so Streams shows relayed traffic once.
- **Unchanged limits:** 256 TCP connections total, 5 s connect timeout, 300 s idle timeout, 64 KiB per-direction buffers, UDP mappings idle-expire at 60 s capped at 1,024 (LRU eviction), datagrams ≤ 65,507 bytes, ≤128 listeners, 512-byte bounded substitution tail, same-length fakes, no real flag value ever stored or logged. No new privileges beyond what Guard already needs for nft/NFQUEUE; `unsafe_code = "forbid"` untouched.
- **Tests:** RED→GREEN named tests for the exact batch text (IPv4 TCP and IPv6 UDP rule documents, one rule per port, determinism, remove batch, table-name separation from the inline table), service-port-never-bound (loopback), deterministic/collision-free/persisted redirect ports, wildcard bind address, nft-failure commit-or-restore, install-then-shutdown-remove, stale-table cleanup (foreign tables untouched), plus the 22 pre-existing relay tests adapted to connect to the redirect port; Core `api::guard` projection extended; frontend `service-relay.test.ts` pins the new hint wording. The rule/batch documents were additionally syntax-validated with `nft --check` (no changes) in a user+net namespace. Runtime redirect evidence (real two-host traffic through the rule, conntrack reply restore) **NOT RUN** under the dated operator restriction — team1-only, together with the live checks of TODO §2.

## 068 — One storage limit for all saved traffic, from configuration (2026-12-13)

- **Decision (explicit operator direction, `docs/OPERATOR_GOAL.md` ruling "Capture has no packet-size limit", item 3: "The only limit on saved traffic is its total stored size"; supersedes the per-service budget of DECISIONS002-era history and the retired `traffic_history_per_service_mib` setting):** the only limit on saved traffic is the **total stored size across all services**, taken from configuration with a default of 1 GB. New operations-file key `traffic_storage_mib` (default **1024**, valid range **64..65536** MiB), exposed in the Settings UI as **"Space for saved traffic (MiB)"** with the one-line explanation "When the limit is reached, the oldest traffic is deleted first." The retired `traffic_history_per_service_mib` key stays loadable in the operations file (`Settings` does not deny unknown fields, so existing deployments load unchanged and the next save drops the ignored key); it is removed from `EditableConfig`, the settings API schema and the UI.
- **What is measured:** the limit evicts against `traffic_budget` (single row, maintained since migration 0006 and recomputed by 0025/0038 triggers), which holds the **sum of `length(data)` over `traffic_flows_zstd`/`traffic_messages_zstd`/`traffic_events_zstd`** — exactly the **zstd-compressed bytes the database stores**, never an estimate of raw payload bytes. Stored traffic remains zstd-compressed (level from `traffic_history_compression_level`, unchanged), so the accounting is an upper bound on nothing: it is the stored size itself.
- **Eviction (`apps/hydra-core/src/modules/traffic/retention.rs`):** one bounded maintenance pass in the ingest transaction, `VICTIMS_PER_PASS = 64` rows maximum, never looping until the budget is met and never a write stall. Victims are the **oldest traffic first across services** (`seq` is a global arrival order), keeping the existing safety order inside each flow: whole closed flows before live ones, then individual messages in arrival order with a flagged stream's evictable middle first and its **first and last 512 KiB only as a last resort**, favourites protected throughout, and the same floor/watermark/tombstone/loss bookkeeping as before. When the pass cannot free more (all remaining rows protected) it records the explicit `quota_exhausted` loss disposition and flags `traffic_quota_state` for **every** service, so new capture rows are refused store-wide until a later pass fits again; the flag clears automatically once the store fits, so refusal is bounded, never a wedge. The runtime limit lives in one atomic (`retention::set_storage_limit_bytes`), seeded at startup from the operations file and applied live on every Settings save (the save-time `history_policy` watch channel, whose receiver was never consumed, is gone — the save now applies the limit directly, the same pattern as the zstd level). The ingest call sites pass `retention::storage_limit_i64()` (no admission slack; the pass itself is the bound).
- **Settings:** `SettingsView` gains the additive field `traffic_storage_used_bytes` (the same `traffic_budget` accounting, one indexed row read per settings view); the Settings page shows the current usage against the limit both in the form ("Used so far: X of Y MiB") and in the running-configuration table. `restart_revision` now excludes `traffic_storage_mib` (it applies live) instead of the retired per-service key. Docs updated so the retention sentences are true: `docs/traffic-view.md` (total limit, oldest-first, 64..65536, favourites and 512 KiB flagged head/tail) and `config/operations.example.json`; the Settings form no longer claims a 64 KiB/24-hour tail or per-service rotation.
- **Tests (named RED→GREEN):** `total_over_the_limit_evicts_oldest_first_across_services`, `a_service_alone_under_the_old_per_service_limit_still_evicts_when_the_total_is_over`, `flagged_head_and_tail_are_evicted_last_under_the_total_limit`, `default_total_storage_limit_is_1024_mib` (retention), `a_legacy_operations_file_with_only_the_per_service_key_loads`, `default_traffic_storage_mib_is_1024`, `invalid_traffic_storage_values_are_rejected` (operations), `storage_limit_updates_are_live_and_audited`, `history_defaults_and_bounds_preserve_existing_configuration` (settings), `a_protected_service_refuses_new_capture_while_over_its_limit_then_resumes` (ingest), plus the pre-existing eviction/tombstone/floor tests re-based on the total budget (`traffic_budget`) and the Task-14 flagged-stream tests re-expressed as successive one-byte total-pressure passes with unchanged expectations. `cargo test --locked -p hydra-core --lib traffic|settings|infrastructure` green for every test this change owns; `bun test` 405 pass; `bun run build` green; `sh scripts/check-contracts.sh` green (regenerated OpenAPI snapshot + frontend types). The 6 remaining `--lib traffic` failures at report time are the whole-packet-capture worker's in-flight RED tests (row caps/preview truncation), not this change's scope. Live eviction evidence on a real deployment **NOT RUN** (team1 only).

## 069 — Packet capture, Inline literals and Python startup (2026-12-14)

- An already published Inline rule may decide the arriving packet synchronously.
  Async capture never decides it. Guard accelerates only a leading eligible
  literal on one IPv4 ingress scope, matching up to 32 bytes wholly within the
  first 256 payload bytes. Guard publishes one atomic hash entry and keeps
  the complete userspace rules. Egress, misses and incomplete observations
  continue normally. `GuardCaptureStatus.kernel_literal_drops` (field 21)
  is additive, separate from queue drops and loss. Older peers report zero.
- NFQUEUE requests segmentation and a 65,535-byte copy by default. This is
  independent of capture/storage. A rolling window is a derived inspection
  view; attach its hits to the current segment and never duplicate bytes in
  decoders, mirrors or history. Packet regexes and window regexes use the
  bytes of their respective views. Window diagnostics cannot block a packet.
- Keep a filter's evaluator fixed. Start isolated Python workers with a
  bounded readiness exchange during rule application, before the first
  packet's deadline. It loads no user code. The capture path does not
  repeat Inline Enforce Python checks.

## 070 — Fixed-position packet regexes and baseline KVM builds (2026-12-14)

- Guard can publish a packet regex only when the entire normalized expression
  reduces to 1–32 independent byte sets. The same Shift-And table represents
  a literal (one choice at each position) or a class (multiple choices).
  There is no kernel regex parser, prefix-only drop or extra packet loop.
  Keep the eligibility and scan bounds of 069. If a replacement cannot be
  represented exactly, remove the old table and use the full queue evaluator.
  `kernel_literal_drops` retains its wire name and counts both kinds of
  positive table matches. The map layout and wire schema stay compatible.
- Ship baseline x86-64 Rust and native C code. The optional Vectorscan
  experiment's SSE4.2 requirement is not a Hydra requirement. Test release
  commands, the installer preview, filter evaluation, mask matching and
  compression under QEMU `kvm64`. CPU emulation does not prove a guest can
  attach TCX or activate NFQUEUE; verify those on the isolated team1 network.

## 070 — Farm-only start-up mode, simpler service form, immutable releases (2026-12-15, operator)

- **Decision:** explicit operator direction on three points. (1) Farm stays inside Core but must run without the traffic stack. (2) The Add service form is reduced to name, colour, interface/local IP, port, transport and decoder, with history and blocking enabled for every service, and Edit adds mirroring. (3) Every release from now on is a new versioned release (`v0.2.0` first) with changes, binaries and the install archive; `hydra-latest` is never updated again.
- **Farm-only mode:** `hydra-core serve --mode full|farm`, default `full`. `farm` opens only Flags (first, for the 0018 migration ordering), Farm and Settings, serves login, Farm, flags, submission and settings, and never starts Traffic, Control (services/filters), Mirroring, the Guard reconcile loop or the capture consumer. It is a start-up flag and not an `operations.json` key: a settings edit would silently stop capture on the next restart, while a flag is visible in the unit. Same binary, database and login in both modes; two Core processes must never share one database. `GET /api/v1/system/mode` reports the mode and the console hides the other sections. `--snapshot` with `--mode farm` is refused. The Farm router reuses the full router's audit and concurrency middleware as a second copy rather than refactoring the full path.
- **Service form:** a new service is always `enabled`, `retain_history: true`, `inspection_mode: inline`, `on_unavailable: allow`. "Blocking enabled" means blocking is possible; nothing is blocked until an Enforce rule with a Drop action exists, and new rules for an Inline service already default to that. Existing services keep their stored mode, history, relay and framing byte-identical on edit; the simple form shows one interface/address/port and replaces a stored list only when its own field changed, so extra entries are never dropped. Colour is saved through the existing colour endpoint after creation. Mirroring on Edit manages one metadata-only policy per service through the existing mirroring API; turning it off disables the policy and a policy that covers several services is never rewritten from the service form.
- **Releases:** plain pushes to `main` verify and keep the Actions artifact only. A release is published by a manual dispatch with `version=vX.Y.Z`. `scripts/publish-release.sh` refuses before any GitHub change when the tag exists, the build is superseded on `main`, or `BUILD.txt` names another commit; it then creates the tag, the release with generated notes (version, commit, changes since the previous `v*` tag, archive SHA-256, install command) and uploads the archive plus both binaries and `SHA256SUMS`. The S3 job runs for the same dispatch and writes immutable `releases/<version>/…` keys besides the two unversioned keys the default S3 installer reads. The installer takes `--version` and `--mode farm` (Guard is installed and verified but neither enabled nor started).
- **Known limits:** the Edit form no longer exposes the relay section; a service that already relays keeps its setting and changing it needs the API. `--version` is accepted only with `--source github`; every other source refuses it instead of installing a different build. Runtime verification of this entry is recorded in the delivery report, not here.

## 072 — Plain HTTP, no origin gate, default port 14488 (2026-12-17, operator)

- **Decision:** on explicit operator direction the console is **plain HTTP only**: the `--tls-cert`/`--tls-key` arguments, the rustls listener branch and the self-signed-certificate generation in the installer are removed. The **Origin header gate is removed** everywhere (login/refresh/logout CSRF, WebSocket upgrade, Flags mutations, Settings save, mirroring mutations, user creation); the defense left in place is `SameSite=Strict` cookies, the HttpOnly refresh cookie with its `Path=/api/v1/auth`, the CSRF cookie+`X-CSRF-Token` pair on refresh/logout, bearer-only mutations, and `frame-ancestors 'none'`. Cookie `Secure` flags are dropped (meaningless on HTTP). The **default listen port is `127.0.0.1:14488`** (`--listen` still overrides; installer `--core-port` still overrides).
- **Rationale:** the deployment model is an SSH tunnel to loopback on an isolated lab network; the operator weighed that against CSRF/TLS hardening and chose plain HTTP on 14488.
- **Kept:** loopback-only bind is still enforced (`serve` refuses non-loopback listen addresses). Outbound TLS for the ForcAD submitter still works (rustls remains a dependency for the client side only).
- **Tests:** the origin-rejection tests are replaced by auth/CSRF-only assertions (`identity.rs`, `ws_tests`, mirroring, settings, e2e scripts); the cookie assertions no longer expect `Secure`.

## 071 — The exploit editor: four tabs from one captured stream (2026-12-16/17, operator)

- **Decision:** on operator request, **Create exploit** on the Traffic page opens the **Sploitgen** editor for the selected stream (the operator's mockup). It has four tabs — `requests`, `pwntools`, `adkit`, `raw` — built from one analysis, the values and steps with their edits, a seed and shuffle, and the script as editable text. **Add to Farm** saves the chosen tab as a Farm exploit; **Test against all teams** runs it once per enabled team through Farm. No flag ids anywhere (operator, 2026-12-17).
- **Where it lives:** `apps/hydra-core/src/modules/traffic/exploit/` (`http` → `values` → `plan` → `render`, `sources` for loops, `adkit.py` embedded), the window in `frontend/src/features/traffic/SploitgenDialog.vue`. Not a new crate, no new permanent process.
- **Routes:** `POST /api/v1/traffic/flows/{id}/exploit` (`ExploitInput`: edits, backend, seed, shuffle → `ExploitView`: script, adkit, backend, values, steps, report, notes, packages, raw_view) and `POST …/exploit/farm` (the same plus a name → the saved exploit's id). Both authenticated and audited.
- **What the script does:** the target comes from `sys.argv`; neither captured address reaches the script. Account values are generated afresh when the stream registers (a login without a registration keeps the credentials as captured, because they may be the service's default, and the notes say so). A value the service issued is read from the answer at run time. A taken name is retried with another. Each changed line carries the original request as a `#` comment, so a value can be restored by hand.
- **The tabs:** `requests` and `adkit` need `adkit.py` (saved with the script, and written by Farm beside a generated exploit); `adkit` holds the plan as data and calls `adkit.run`; `pwntools` sends the request as bytes over `remote` and needs `pwntools`; `raw` is byte for byte over a socket with the standard library only, shows hex and text with the replaced ranges marked, and refuses a body that holds a captured address.
- **Loops:** a run of at least three alike requests is folded only when every changing value has a source (constant, counter, or a value the previous iteration's answer shows) and the counter or the server-state value fits every recorded iteration. Otherwise the requests stay expanded and the notes name the value. Each loop has its own count (`N`, `N2`, …), the recorded count plus a tenth. The check uses the recorded run only; nothing is sent.
- **Rulings:** Core never starts Python in a request: the script is not compiled by Core (`syntax_ok` is null and the notes say so). Shuffle orders the parts of a form body through `adkit.shuffled`, never as a call argument. `adkit.py` is saved beside the artifact by `Farm::upload_library` and copied into the run directory when `manifest.generated` is set; the mark is not part of the version binding.
- **Known limits:** HTTP over TCP only. A loop check is a classification against the recorded run, not a replay. The raw tab does not yet write a length field inside a binary body as `len()`, and its view shows the body only. The pwntools tab sends a computed header as captured. Edits reach the API and the window; Farm's own editor does not offer them. Test against all teams reads one page of runs, then each run's own page for the per-team counts. Add to Farm needs the stream's service in Farm's catalog (422 with the service named; the window offers to add it), and a name already in Farm takes a new version only with the revision Farm reported (409 otherwise). On team1 (2026-12-17) all four tabs' scripts, run by hand from the client namespace, printed the lab service's flag; the raw tab was also run through Farm itself (`succeeded`, 1 new flag) against a copy of the service reachable from Farm's worker. The `requests`, `adkit` and `pwntools` tabs through Farm need `pip` or `uv` on the host, which the lab VM lacks, and real `pwntools`, which is not installed there: NOT RUN.
- **Tests:** `cargo test --locked -p hydra-core --lib modules::traffic::exploit` (74 tests, including the `requests`, `adkit`, `raw` and `pwntools` scripts run against a loopback stub, the raw script against a keep-alive stub, and the Add to Farm route), `python3 -m unittest discover -s apps/hydra-core/src/modules/traffic/exploit -p 'adkit_test.py'` (15, in CI), and the frontend helper tests in `frontend/tests/exploit-api.test.ts`.
