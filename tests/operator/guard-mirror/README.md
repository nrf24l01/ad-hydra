# Guard mirroring M1 — managed archive runtime gate (Team2)

Bounded, independent runtime gate for the **already implemented, component
approved** Guard mirror engine, managed-archive path only. It does not modify,
extend or replace `tests/operator/guard-team1/**`, `tests/operator/guard-lifecycle/**`,
product source, pins or contracts.

**Mirroring is diagnostics only.** It is not forwarding, not flag substitution,
not a response selector, not a filtering mode and never a substitute for Proxy
buffered enforcement or Guard `STRICT_RESPONSE`. M1 uses no collector.

- Target host: Team2 `10.58.57.3` (vmid 722). The driver refuses any other host.
- Artifacts: Guard `6f835ffa…`, Core `89f41a8c…`, kernel object `013e95e4…`
  (copy-only; no rebuild, no new pin).
- Status: **implementation + pure tests only. No runtime gate has been executed
  for this file set; every runtime gate is NOT RUN until Team2 runs it.**

---

## 1. Files

| File | Responsibility |
|---|---|
| `mirror_lab.sh` | Self-contained lab helpers: private-mount-ns guard, owned netns/veth, PID start-time+executable identity, host digests, fail-closed cleanup. Does **not** source `guard-team1/lib.sh` (its readonly Team1 constants cannot be repointed). |
| `mirror_config.py` | Pure renderer/validator for the Guard TOML (`[mirror]`, `[mirror_trust]`) and the Core `snapshot.json`; `plan`, `render`, `check`. |
| `mirror_api.py` | Typed Core HTTP client (login, destination, policy, toggle, status, guard status, history, wait-applied) plus a read-only audit query. Bodies match the server's `deny_unknown_fields` DTOs; the token is never printed. |
| `mirror_archive.py` | Pure `HYMARCH1`/`HYMR` parser and archive-root inspector. Read-only, no sockets, no payload in summaries. |
| `mirror_collector.py` | M2 stub: exits 2 "M2 not enabled". |
| `verify_mirror.py` | Gate evaluator over one finished lab's evidence; writes `artifacts/gates.json` and `status.tsv` rows. |
| `mirror_acceptance.py` | Acceptance contract over the three reports; exit 0/1/3. |
| `driver.sh` | Orchestrator: `preflight`, `mirror-off`, `mirror-archive-tcp`, `mirror-archive-udp`, `all`, `--dry-run`. |
| `test_mirror_config.py` | Pure config tests. |
| `test_mirror_archive.py` | Pure parser tests (golden bytes + corruption matrix + Rust drift). |
| `test_mirror_api.py` | Pure client tests against an in-memory transport. |
| `test_verify_mirror.py` | Pure evaluator + acceptance tests. |
| `test_shell.sh` | Pure shell tests + `--dry-run`. |

Reused **unchanged, read-only** from `guard-team1`: `fixture.py` (relative path,
explicit `--bind/--bind-client/--tcp-port/--udp-port/--extra-udp-port/--scope/
--transport/--log/--ready`) and `bootstrap_user.py` (password on stdin only).

---

## 2. What M1 proves

Three fresh labs, each its own evidence directory:

- `mirror-off` — shipped default: engine disabled, no Core mirror resources.
- `mirror-archive-tcp` — one `guard-tcp:21080` service, managed archive, off → on → disable.
- `mirror-archive-udp` — one `guard-udp:21090` service, managed archive, off → on → disable.

Per archive case: create a `managed_archive` destination (canonical UUID) → create
one metadata-only policy `enabled=false`, both directions, `transport` literal,
`local_ports=[case_port]` → off-baseline traffic → toggle on → traffic →
inspect archive → toggle off → drain → traffic → quiet window.

### Gate contract (`--phase archive`)

`mirror-off`

| Gate | PASS means |
|---|---|
| `mirror_case` | report identity matches the requested case |
| `mirror_config_default_off` | TOML `enabled=false`, one service, `--check` exit 0 |
| `mirror_no_engine` | `/system/guard` `connected=true`, `mirror_enabled=false` |
| `mirror_no_archive_root` | archive root absent/empty; no `*.hym` under the lab |
| `mirror_status_not_applied` | `has_enabled_policy=false`, `applied_revision=0`, no resources |
| `mirror_service_bytes_identical` | fixture TCP **and** UDP byte-exact |
| `mirror_host_unchanged` | every host digest equal |

`mirror-archive-tcp` / `mirror-archive-udp`

| Gate | PASS means |
|---|---|
| `mirror_case` | report identity matches the requested case |
| `mirror_config_enabled_archive` | `enabled=true`, trust root == mirror root, one service, `--check` exit 0 |
| `mirror_destination_created` | server id, `managed_archive`, enabled, UUID echoed |
| `mirror_policy_created_disabled` | create response disabled with `applied_revision=null`; the **post-ACK** status shows per-policy `applied_revision == desired_revision`; global applied advanced past the pre-create baseline and equals desired; archive empty |
| `mirror_off_bytes_identical` | byte-exact for the case transport; archive still empty |
| `mirror_policy_enabled` | toggle 200 and enabled |
| `mirror_apply_acked` | global `applied_revision == desired_revision` (authoritative ACK) and `has_enabled_policy=true`; then, after a **bounded readiness poll** (≤20 s, 0.25 s interval), `/system/guard.mirror_enabled` is exactly `true` for the pinned Guard instance and the ACKed revision. A timeout is NOT RUN, never PASS. |
| `mirror_on_bytes_identical` | byte-exact while mirroring |
| `mirror_archive_files_private` | root 0700, dirs 0700, files 0600, no symlink/other entry |
| `mirror_archive_header_valid` | `HYMARCH1` v1, `archive_id == UUID`, `created_ms > 0` |
| `mirror_archive_records_parse` | every frame decodes; ≥1; instance/policy/service/transport/port match; both directions; unique observation ids |
| `mirror_metadata_only_no_payload` | `payload_included=false`, `captured_len=0`, `redaction=metadata_only`, `original_len` in the sent set; the `truncated` flag reports the **source** truncation (`true` for `original_len > 128`, `false` otherwise) |
| `mirror_completeness_truthful` | `complete` means **capture-scope** completeness (all observed bytes present, no gap/truncation), not a complete L7 message; truncated/partial never claims `complete`; per-length truth for the single-segment fixture: ≤128 → `complete`, >128 → `partial` + source `truncated` |
| `mirror_disable_stops_new_copies` | applied advances; counts/bytes stable over a ≥2 s quiet window after a documented drain; Guard PID unchanged; service still exact |
| `mirror_actor_audited` | the four audit actions exactly once each, actor kind `user`, actor = the JWT subject (`GET /auth/me` id, a user UUID) — never the username |
| `mirror_no_out_of_scope_records` | no record for port 21999 / foreign service/transport; out-of-scope exchange really ran |
| `mirror_binary_tcp_record` (tcp) | a TCP record with `original_len=200`, no payload |
| `mirror_tcp_length_matrix` (tcp) | 127/128/129/200 in both directions |
| `mirror_zero_length_udp_record` (udp) | a UDP record with `original_len=0` |
| `mirror_udp_length_matrix` (udp) | 0/4/127/128/129/200 in both directions |
| `mirror_host_unchanged` | every host digest equal |

`postflight` (every report)

| Gate | PASS means |
|---|---|
| `mirror_lab_removed` | lab + marker gone; `pgrep -f "$LAB/"` empty |
| `mirror_no_stale_lab_mount` | `/run/netns` mount state matches the baseline |
| `host_<item>_unchanged` | listeners, containers, routes, bpf progs/links/pins, qdisc, counter-free iptables/nft, mounts |

**A gate that cannot be evaluated is `NOT RUN`.** It is never omitted and never
`PASS`.

---

## 3. Exit codes

`driver.sh`: `0` all selected gates PASS; `1` a gate FAILed or a runtime step
failed; `2` refused (host/scope/bounds/path/binary); `3` a gate is NOT RUN.

`verify_mirror.py`: `0` all PASS; `1` a gate FAILed; `3` a gate is NOT RUN;
`2` usage.

`mirror_acceptance.py --phase archive`: `0` all three reports green; `1` a
contract violation or a FAILed gate; `3` unproven (missing report, missing gate,
NOT RUN).

`mirror_collector.py`: always `2` (M2 not enabled).

---

## 4. Runbook (Team2, after independent review)

Prerequisites, verified at run start (the driver refuses otherwise):

1. Host owns exactly `10.58.57.3` and **not** `10.58.57.1`; vmid 722 recorded in
   a private root-owned attestation `/root/guard-mirror-scope.txt`:
   ```
   scope=guard-mirror
   team=team2
   address=10.58.57.3
   vmid=722
   authorized=yes
   operator=<name>
   ```
   mode `0600`/`0400`, owner root, not a symlink.
2. cgroup v2 scope `MemoryMax=2G`, `MemorySwapMax=0`, `CPUQuota=200%`.
3. `unshare`, `ip`, `ss`, `pgrep`, `bpftool`, `tc`, `python3` (3.11+ for
   `tomllib`), glibc ≥ 2.39, kernel ≥ 6.6, `MemAvailable` ≥ 1 GiB.
4. A free `/30` (default `10.213.77.0/30`); `--subnet` to change it.
5. Copy-only artifacts whose SHA-256 equals the **reviewed** pins. The
   `--guard-sha256/--core-sha256/--object-sha256` flags are accepted only when
   they equal the reviewed values (`6f835ffa…`, `89f41a8c…`, `013e95e4…`); any
   other value is refused. A legitimate re-pin needs a reviewed manifest bound
   into the attestation, not an argument.
6. A free loopback API port is allocated by the driver (`20000..39999`) and the
   exact numeric port is passed to Core `--listen`/`--origin` and to the HTTP
   client; an empty port can never reach Core.
7. The access token lives 60 s. The driver keeps the lab password in memory only
   and re-logins **once** on a 401, re-reading `/auth/me` and refusing if the
   JWT subject changes. A second 401 fails closed.

```bash
# read-only plan (no root, creates nothing)
bash driver.sh --dry-run --phase all

# one case
HYDRA_GUARD_MIRROR_CONFIRM=yes systemd-run --scope --quiet \
  --unit=hydra-guard-mirror-$(date +%s) \
  -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
  bash -- /root/hydra-mirror-driver/driver.sh \
    --phase mirror-archive-tcp \
    --approved-scope /root/guard-mirror-scope.txt \
    --lab-root /root/hydra-mirror-$(date -u +%Y%m%dT%H%M%SZ)-abcd1234 \
    --guard-bin /root/hydra-mirror-artifact/bin/hydra-guard \
    --core-bin /root/hydra-mirror-artifact/bin/hydra-core \
    --remove-lab

# acceptance over the three evidence directories (bindings required)
python3 mirror_acceptance.py --phase archive --require-bindings \
  --bindings <off>/artifacts/run-bindings.json \
  --bindings <tcp>/artifacts/run-bindings.json \
  --bindings <udp>/artifacts/run-bindings.json \
  /root/hydra-mirror-evidence-*/status.tsv
```

The run is invoked through `bash -- <driver>` so a 0644 checkout works and the
private-namespace re-exec cannot try to exec a non-executable or relative path.

Host measurements are taken from the **host init mount namespace**
(`/proc/1/mounts`) so the driver's private namespace cannot mask a production
mount change; a post-cleanup `host-attestation.json` records the measurement
namespace. `run-bindings.json` binds the case, the reviewed pins, the **actual**
Guard/Core hashes, the status-file hash and the artifact hashes; acceptance
re-hashes the status/artifacts and requires `actual.guard == pins.guard` and
`actual.core == pins.core`, refusing a mismatch or a `None`/missing digest.
`host-attestation.json` is informational only and is **not** consumed by
acceptance (D3); the host facts that acceptance relies on are the tri-state
`host-compare.json` values, which are gate inputs.

`--phase all` runs the three cases sequentially, each in its own lab and
evidence directory; it is **not** an acceptance phase.

The runtime lab is removed after the evidence is captured (the
`mirror_lab_removed` gate requires it). `--keep-lab` keeps it for debugging and
makes that gate FAIL by design. Evidence is never deleted.

---

## 4a. Token file format and secret boundary

**One canonical token file format (fix-round 3, run-1 defect).** `mirror_api.py login --token-out <path>`
writes a bounded JSON object `{"access_token": "<raw token>"}` with mode 0600.
Every later subcommand reads that file with a strict reader that:

- refuses a symlink, FIFO, non-regular file, group/world-accessible mode, or a
  file larger than 64 KiB;
- requires exactly one key `access_token` whose value is a non-empty string
  (never a bool/number/object), at most 8192 bytes, with no whitespace, CR/LF or
  control characters (header-safe visible ASCII only);
- refuses a raw legacy token (the run-1 defect) with an explicit
  "re-run login" message that never echoes the value.

The token is validated **before** the `Authorization` header is built, so a
malformed value can never reach `http.client` (whose own `ValueError` would echo
it). Transport errors — including that `ValueError`, `http.client.HTTPException`,
`URLError` and socket errors — are converted to a typed `ApiError` that names
only the method, endpoint path and category. Server error bodies are untrusted
and are never echoed; only the bounded machine code is kept. The CLI prints a
secret-scrubbed diagnostic (`redact_secrets` removes `Bearer …`, JWT-shaped
strings, `access_token` values and password assignments). `main` ends with a
catch-all `except Exception` that prints only the exception **class name**
(`describe_error` / `safe_error_category`), never `str()` of an unknown type,
never args and never a traceback; `KeyboardInterrupt`/`SystemExit` remain
uncaught. This applies to the `mirror_api.py` entry point only, not to unrelated
tools.

**Credential boundary (normative for this harness):**

- The SSH/root password is never placed in a file, environment variable, argv or
  log; it is supplied only through the SSH tool's password field.
- The lab access JWT exists only as the ephemeral, owned lab's token file:
  `0600`, no symlink, inside the evidence root (`<evidence>/token.json`), never
  in the repository, the archive root or a shipped artifact. It is deleted by
  `cleanup_owned` after the case, and its on-disk lifetime is one case.
- The lab password is held in memory only (`RELOGIN_PASSWORD`) for a bounded
  single re-login; it is never written.
- No test uses a live JWT. Tests use clearly fake, non-secret fixture tokens.
- A failure-evidence export must exclude `token.json` and scrub logs for
  `Bearer`/JWT patterns before archiving; the harness itself never writes a
  token into a log or an artifact, and `me.log`/`login.log`/`relogin.log` are
  produced by the redacting CLI.
- `mirror_api.py sanitize-evidence --root <evidence>` removes token-named files
  anywhere under the evidence root and redacts `Bearer`/JWT/`access_token`/
  password patterns **only in `logs/`**. Fixture logs and rendered configs are
  gate inputs and are never rewritten.
- **It fails closed.** Any unlink/read/write/scan failure is collected and
  reported (safe relative path + category, never file contents) with `ok:false`;
  the CLI exits **3**. `finalize_lab_state` then refuses the archive copy,
  verification, bindings and export, keeps the evidence (including the `0600`
  token artefact) in place, and `main` exits non-zero. Physical cleanup of owned
  processes/netns still runs first: a sanitisation failure never leaves a lab
  process behind. Fix it manually with
  `mirror_api.py sanitize-evidence --root <evidence>` before exporting.
- **Not crash-proof.** A `SIGKILL` of the driver (or a host crash) skips the EXIT
  trap, so a mid-case `token.json` can remain `0600` inside the `0700` evidence
  root until an operator runs `sanitize-evidence` manually. The harness does not
  claim atomic secret deletion across a crash; the file is owner-private and
  outside the repository, archive and shipped artifacts.

## 4b. Why there is a readiness wait (run-2)

`/api/v1/mirroring/status` is **authoritative**: `applied_revision` advances only
when a real Guard ACKs the snapshot. `/api/v1/system/guard` is a Core
**projection** rebuilt on each reconcile tick (about 2 s), and the tick reads the
Guard status *before* applying the mirror snapshot. A single read ~0.2 s after the
ACK therefore still reports `mirror_enabled=false` — exactly what failed run-2
(`status-enabled.json` desired=applied=4, `guard-status-on.json`
`mirror_enabled=false` 181 ms later, with 10 real archive records written).

The driver now:

1. waits for the authoritative ACK (`wait-applied` → `logs/apply-on-ack.json`);
2. polls `wait-mirror-ready --expect-enabled --expect-revision <acked>
   --expect-instance-id <pinned> --timeout 20 --interval 0.25`, which requires on
   the **same** iteration: status still ACKed at that revision with
   `has_enabled_policy=true`, `guard.connected=true`, `guard.mirror_enabled` a
   strict JSON `true` (a string/int/missing value never counts), and the pinned
   `instance_id`;
3. writes the typed result to `artifacts/status-enabled.json` and derives
   `guard-status-on.json` from that same record's `guard` view, so the gate and
   the artifact cannot disagree;
4. only then sends the on-traffic.

A readiness timeout fails the case (`die`), so a stale projection is never
silently accepted. The gate keeps its positive backend-readiness assertion and
additionally FAILs on a non-boolean `mirror_enabled`; a readiness timeout is
recorded NOT RUN (exit 3), never PASS.

## 5. Evidence layout

```
<evidence>/
  status.tsv                     phase, gate, result, reason (contract rows only)
  artifacts/
    guard-config-check.json      mirror_config.py check output
    guard-check.rc               hydra-guard --check exit
    destination.json  policy-create.json  toggle-on.json  toggle-off.json
    status-baseline.json  status-disabled.json  status-enabled.json  status-disabled-2.json
    guard-status-off.json  guard-status-on.json  history.json
    archive-before.json  archive.json  archive-drained.json  archive-after.json
    archive-counts.json  guard-before.json  guard-after.json  guard-pid.json
    audit.json  actor.json  lab.json
    host-compare.json  gates.json
    archive-raw/                 raw copy of the metadata-only *.hym files
                                 (not stripped; refused if any record stored payload)
    host-attestation.json        informational: post-cleanup measurement namespace
                                 (host init ns). NOT consumed by acceptance (D3).
    run-bindings.json            bound by acceptance: case + reviewed pins +
                                 actual hashes + status/artifact hashes
  guard/guard.toml               rendered Guard config (no secrets)
  core/snapshot.json             rendered Core snapshot
  fixture/*.jsonl                fixture server/client logs
  logs/                          bounded run logs
```

Never captured: the JWT signing key, the password, the access token, payload
bytes, or any raw captured content. The token file is `0600` inside the evidence
root and is deleted by cleanup; only audit action names/actor ids remain.

Archive summaries contain metadata only: ids, direction, transport, endpoints,
completeness, `original_len`, `captured_len`, modes. No payload and no payload
digest. `archive-raw/` is a **raw** copy, not a stripped one: it is payload-free
only because the M1 API builder forces `metadata_only`, and the driver refuses
to copy if any record reports `payload_included=true`.

---

## 6. Safety properties

- Refuses a host that does not own `10.58.57.3`, that also owns `10.58.57.1`, an
  out-of-prefix/existing/symlinked lab or evidence path, a non-private
  attestation, an out-of-bounds cgroup scope, or a binary hash mismatch.
- One fresh private mount namespace (`unshare --mount --propagation private`),
  one owned netns pair and veth on a free `/30`.
- Signals only PIDs recorded with a start time and executable, after a re-check;
  never by name, never a production PID.
- Never changes routes, firewall, qdisc, Docker, production units or the
  production DB; never mounts over an existing `/run/netns`.
- Removes only its own lab, only with its marker and only when no process
  references it; never `rm -rf` on a broad path.
- Reads SQLite with `mode=ro`; never seeds rows.
- No collector, no `STRICT_RESPONSE`/`SHADOW`/`FAST`, no Proxy.

---

## 5a. C5 / C5b — capture completeness vs message completeness (parent ruling)

The original harness failed **any** TCP record whose `completeness == "complete"`.
That was a harness semantic error, not a product defect:

- `MirrorCompleteness::Complete` means "all bytes declared by the **capture
  scope** are present" (`crates/hydra-domain/src/mirroring.rs`), and
  `Coverage::CompleteForScope` means "no gap and no truncation".
- A clean TCP observation is simultaneously capture-complete and
  message-partial (`MessageState::Partial`, `tcp_stream_prefix`). Those are two
  separate axes; the mirror record deliberately carries only the capture axis
  (`apps/hydra-guard/src/capture/mirror_adapter.rs`). The approved capture design
  expects a short TCP payload to be `complete_for_scope`.
- `MetadataOnly` keeps the **source** truncation truth: `truncated` is
  `mirror_truncated || source_truncated` (`record.rs:167-176`). For a
  single-segment fixture, `original_len <= 128` is complete/untruncated and
  `original_len > 128` is partial/source-truncated. The original gate rejected
  that truthful `truncated=true` as "mirror truncation".

The corrected gate keeps the real byte-coverage checks (truncated or
`captured_len < original_len` never claims complete) and enforces the per-length
truth above; it never coerces a source-partial record to complete. A **product**
change was not authorized or needed, and no Guard/Core/object hash changed.
Cost if this ruling were wrong: every clean short TCP observation would be
mislabelled partial, i.e. a false capture-partial signal (the inverse of the
review-B3 fix), and the approved 4-byte-`PING` acceptance would fail.

**Synthetic goldens remain format fixtures, not product-behaviour proof.**

## 6. Deviations from the plan brief (recorded, not silent)

1. **Policy `retention_records` is 4096, not 8.** One TCP case produces 10
   records and one UDP case 12 (see `mirror_config.records_produced_by`). The
   archive sink deletes the oldest file as soon as the total record budget is
   exceeded, so an 8-record budget would prune records that
   `mirror_tcp_length_matrix` / `mirror_udp_length_matrix` must observe. 4096 is
   still a real bound (domain max 1,000,000), and `mirror_archive_records_parse`
   fails if the observed count exceeds the policy's own budget.
2. **The runtime lab is removed after a completed case, while the evidence
   directory is kept.** `mirror_lab_removed` requires the lab and marker to be
   gone, but verification needs artifacts after removal. All evidence (configs,
   logs, fixture logs, archive metadata, and bounded raw `.hym` bytes under
   `artifacts/archive-raw/`) is written under the evidence root first. On an
   operational failure the runtime lab is **kept** for debugging (stop rule 6)
   and `mirror_lab_removed` fails truthfully. `--keep-lab` does the same on a
   completed run.
3. **A `mirror_case` identity gate exists in every report.** The brief's table
   has no identity row; without one a report cannot be attributed to a case, so
   acceptance could accept a mislabelled file. It is a harness-level addition,
   not a product behaviour.

---

## 7. NOT RUN in M1 (stated, not hidden)

- Collector transport and every collector gate (M2, `mirror_collector.py` exits 2).
- Saturation/queue/drop counters (M3): Core HTTP exposes **no** mirror counters;
  they exist only on Guard `GetMirrorStatus`. Blocked on a reviewed read-only
  Core endpoint or a harness gRPC client. Not faked here.
- Dedupe suppression through the real capture path (the adapter assigns a fresh
  `observation_id`; only engine unit tests prove it). M1 only proves no duplicate
  records for one flow.
- Remote HMAC/TLS collectors (rejected as unsupported).
- Distinct-UID collector socket path (TB-05).
- Archive per-file `max_files` (engine-level, not policy-configurable).
- Proxy, mixed three-process, `STRICT_RESPONSE`/`SHADOW`/`FAST`.

---

## 8. Pure checks

```bash
bash -n tests/operator/guard-mirror/*.sh
python3 -m py_compile tests/operator/guard-mirror/*.py
python3 tests/operator/guard-mirror/test_mirror_archive.py
python3 tests/operator/guard-mirror/test_mirror_config.py
python3 tests/operator/guard-mirror/test_mirror_api.py
python3 tests/operator/guard-mirror/test_verify_mirror.py
python3 tests/operator/guard-mirror/test_producers.py
bash tests/operator/guard-mirror/test_shell.sh
python3 tests/operator/guard-mirror/mirror_acceptance.py --phase archive --self-check
```

`test_mirror_archive.py` also parses the Rust sources
(`capture/mirroring/record.rs`, `sink/archive.rs`, `crates/hydra-domain/src/mirroring.rs`)
and fails if the Python constants drift from the product wire format.
