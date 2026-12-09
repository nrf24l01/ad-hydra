# Team1 remote operator resume — 2026-12-02

**Preparation-pass status (superseded by the authorized r9 run below): READY for the
reviewed r9 handoff; no new workload was run during that preparation.**
M1 Gate 3 remains **NOT PASSED**; M2–M7 are not started. r3 Gates 1–2 are historical,
not acceptance evidence for r9. Preserve all existing dirty/untracked work.

## Read-only evidence recovered

Verified existing team1 run: `/root/hydra-mb-run-r8-20261202T0732Z`.
Downloaded unchanged synthetic evidence into the new private local directory
`/tmp/opencode/hydra-team1-resume-readonly/`:

| Local file | SHA-256 (matches remote and r8 report) |
|---|---|
| `process.log.raw` | `ee1851632a7ef61cd85cdda5d72fecc3fae302a387098aeb36c7b71f97bdf988` |
| `attribution.json` | `658f240382288a996db4ffbf0af0774c370e15d2295d6f947d17af8840d69a36` |
| `report.json` | `c35f694bbd7969261824ab0b4dba5f74593aae3ab9c1e3d27105b0addb9410dd` |

- Report start: `2026-12-02T04:54:54Z`; elapsed **119.149 s**. The run-directory
  timestamp is not the measured start time.
- Raw log: Core ready at `04:54:55.736781Z`, Proxy trace at `04:56:48.878372Z`.
  **No Core trace, exit code, signal, stop reason, join outcome or shutdown timing is
  retained.** These timestamps cannot establish Core's exit time.
- Report `process_identity` records startup PIDs (Core 4129896, Proxy 4129895), not
  exit outcomes. No r8 executable remained live when inspected.
- Actual fixture workdir `/tmp/opencode/hydra-visible-traffic-yk3hbz4s` is **absent**.
  Its DB cannot be inspected or reconstructed. No rerun was attempted.
- Saved attribution contains response-row generation/revision/state/body-presence
  summaries, probe tags, and the reported flow mapping. It contains **no raw projected
  request fields or `http.path` evidence**. The report's only probe-string references
  are its two attempt tags. Thus request-path projection cannot be verified from these
  retained artifacts; do not conclude that it was absent in the deleted DB.

## Attribution limits carried forward

Use `multi-backend-r8-runtime-review.md` to qualify the older remote report:

- Port-only lookup selected an older same-port flow; r8's **17.915 s** is not a
  valid actual-probe publication measurement.
- Actual probe response Proxy enqueue→spool-admission: **27.922 ms**; this does not
  measure spool durability, delivery to Core or Core indexing.
- Missing Core summary could mean an empty trace, an earlier error, or shutdown
  delay/kill. **None is proven.** Idle capture cancellation already exists.
- r6 byte integrity alone does not establish flow identity: responses are
  tag-independent. Preserve its historical timing with identity attribution unproven.
- Two milestone entries in the six-entry Proxy summary contain only `enqueued`;
  do not call all six complete stage timelines.

## Access method and lifecycle

Inspected the existing secret-free helpers in `/tmp/opencode/hydra-bridge/`.
No bridge process or port file existed at entry. `hostkey-check.js` exited **0**:
synthetic key rejected, actual team1 ED25519 fingerprint accepted:
`SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c`.

For future access: start the unchanged loopback-only `bridge.js`, read its ephemeral
port, then pass the operator credential **only** through the dedicated
`ssh-mcp.ssh_connect.password` parameter to `127.0.0.1`. The helper pins outbound
`10.58.57.1:22` before authentication, bounds channels/lifetime, and keeps credentials
in memory. Never authenticate directly through the unpinned SSH backend.
Use dedicated SFTP transfers, not shell/base64 payloads.

This pass authenticated through that method, read only existing synthetic lab
evidence/metadata, then disconnected and terminated its own bridge. An initial
one-second bridge launch timed out and closed before authentication; its replacement
was used and explicitly closed. Helpers were not modified.

## Pending r9 authorization

Await manager-provided reviewed frozen source, manifest, build stamp and artifacts.
No transfer, Hydra startup, gate or performance tuning was performed. Preserve the
8 s metadata, 15 s median, 60 s ceiling and 90 s publication budgets.
Next runtime evidence needs identity-safe lookup and recorded Core-first shutdown
outcomes/flush state, including idle live Proxy and admitted backlog.

Runtime remains team1-only in a private synthetic lab with
`MemoryMax=2G CPUQuota=200% MemorySwapMax=0` on the **~4 GiB host**, not a whole-machine
2 GiB claim. No gateway, production traffic, interception repair or deployed-binary
replacement is authorized. Production DB/config/auth material was not read.
Production hashes/listeners/NAT were **not remeasured in this read-only preparation**;
the previous before/after record remains historical evidence.

Only this documentation file was added. No product/Cargo edits, builds, tests,
commits, pushes, subagents or local Hydra runtime were used.

## Subsequent authorized r9 runtime — 2026-12-02

See [`multi-backend-team1-r9-trace.md`](multi-backend-team1-r9-trace.md).
The actual first one-worker diagnostic **FAILED**, both metadata lookups timing out
at 8 s. Matrix 15/15 and zero client errors do not override that failure. Both child
processes exited 0 without forced kills; Core and Proxy traces and `shutdown.json`
were recovered. No repeat/full gates followed. Production binaries/units/listeners
matched; NAT rule equality has a documented counter-hash verification limitation.
Evidence retained, no live r9 binaries, transfer stage removed, owned bridge closed.
Await owner diagnosis and another reviewed authorization; M2–M7 remain blocked.

## r10 — 2026-12-02 (scoped lookup)

See [`multi-backend-team1-r10-trace.md`](multi-backend-team1-r10-trace.md). The r10
scoped lookup **worked**: attempt 2 selected and identity-verified the current flow in
**2.104 s**. The one-worker gate still **FAILED** the unchanged 15 s median at
**35.19 s**. The existing trace localizes that latency to the **durable-spool → Core
ingest backlog** (`publish`-entry → `Core commit_begin` ≈36–37 s), not Proxy publish
processing (`checkpoint_end` ≈29.4 ms after send). Attempt 1 returned zero scoped rows
for its whole 8 s budget; because its query is the flow-listing plane (not the terminal
batch index) and its fixture DB was deleted, its cause is **unknown, not attributed to
the shared commit batch**. No full gates followed.

## r11 — 2026-12-03 (measurement-only tracing, executed)

See [`multi-backend-team1-r11-trace.md`](multi-backend-team1-r11-trace.md). The recovered
r11 build (`hydra-core` `15f3f77f…`, `hydra-proxy` `a42da889…`) was **not rebuilt**. Gate
still **FAILED** the unchanged 15 s median at **36.488 s** (`integrity_verified=1`, 7 594
requests, 0 errors, matrix 15/15). The r11 stages **close the 40.218 s send→row accounting
exactly**: Proxy to `spool_durable` **0.127 s**; `spool_durable`→`core_batch_recv`
**≈25.2–26.1 s** (bounded, unsubdividable); Core `channel_admit`→`channel_dequeue`
**13.923 s**; prepare/commit/index **24.5 ms**; index→row **≤0.15 s**. The sampler directly
measured **11 787 uncommitted sequences** at probe send with a **~347 seq/s** drain, so the
probe's sequence 15 223 simply queued behind the backlog. Proxy admission, fsync and
prepare/commit are milliseconds — **not** the bottleneck. No fix is claimed and the 26 s hop
cannot be split into gRPC versus permit-blocking from these markers. Attempt 1 again
returned **0 rows** (8.101 s, one `query_error`); its DB is **retained remote 0700 (229
MiB)** but unqueried, so no cause is claimed. Production matched counter-free; owned bridge
closed, transfer stage removed, run state retained. **Gate 3 NOT PASSED; M2–M7 blocked.**
