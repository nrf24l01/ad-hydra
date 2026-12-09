# Guard mirroring M2 — approved Unix collector runtime gate (Team2)

Bounded, independent runtime gate for the **already implemented, component
approved** Guard mirror collector path. It adds **only** new files under
`tests/operator/guard-mirror-collector/`; it does not modify product source,
Core, Guard, the kernel, config, pins, contracts, shared docs, the M1
`guard-mirror` harness, the lifecycle/resilience/UID harnesses or the Git state.

**Mirroring is diagnostics only.** A collector is never forwarding, never flag
substitution, never a response selector, never a filtering mode and never a
substitute for Proxy buffered enforcement or Guard `STRICT_RESPONSE`. The
collector stream is one-way: Guard writes a handshake and framed records and
**never reads a collector response**. This harness proves the collector response
is never used as the original service answer.

- Target host: Team2 `10.58.57.3` (vmid 722). The driver refuses any other host.
- Artifacts: Guard `6f835ffa…`, Core `89f41a8c…`, kernel object `013e95e4…`
  (copy-only; no rebuild, no new pin).
- Status: **implementation + pure tests only. No runtime gate has been executed
  for this file set; every runtime gate is NOT RUN until Team2 runs it after
  independent review.**

---

## 1. Files

| File | Responsibility |
|---|---|
| `collector_lab.sh` | Self-contained lab helpers. Reuses the read-only M1 `mirror_lab.sh` for Team2 identity, host digests, netns ownership, PID identity, bounded cgroup checks and loopback-port allocation. Defines its own lab prefix, marker, scope and collector-specific pure decisions. |
| `collector_config.py` | Pure renderer/validator for the Guard TOML (`[mirror]`, `[mirror_trust]` collector), the Core `snapshot.json` and the Core `--operations` `mirror_allowlist`. `plan`, `pin`, `render`, `check`, `check-operations`. |
| `collector_frames.py` | Pure `HYMCOL1\0` handshake + `u32`-framed `HYMR` parser. Bounded, strict, payload-free summaries. Reuses the read-only M1 `mirror_archive` record decoder. |
| `collector_fixture.py` | The only socket-using test tool: one lab-owned `AF_UNIX` `SOCK_STREAM`, `SO_PEERCRED` peer-uid check, handshake/frame parse, bounded lifetime/bytes/records, single worker, **never writes a response** except the explicit `--sentinel` mode. |
| `collector_api.py` | Focused Core HTTP helpers: `approved_collector` destination, metadata-only collector policy, unauthenticated probe and the actual unapproved-collector rejection. Reuses the read-only M1 `mirror_api` transport/token/redaction/sanitizer. |
| `collector_stats.py` | Pure measured-freshness helper for the fixture's stats snapshots: records the pre-request inode/device/size/mtime_ns and current generation, then requires the same inode to hold **complete** JSON with a strictly greater `stats_snapshot_generation` and `stats_observed_ns >= request_ns`. Never unlinks the path. |
| `verify_collector.py` | Gate evaluator over one finished lab; writes `artifacts/gates.json` and `status.tsv`. Missing evidence is `NOT RUN`; a malformed collector stream is `FAIL`. Every stats artifact is validated for the v2 schema and a monotonic generation before any gate reads a field. |
| `collector_acceptance.py` | Acceptance contract over the five reports; exit 0/1/3. |
| `driver.sh` | Orchestrator: `preflight`, `collector-off`, `collector-on-tcp`, `collector-on-udp`, `collector-peer-uid-mismatch`, `collector-negatives`, `all`, `--dry-run`. |
| `test_collector_frames.py` | Pure producer-shaped golden handshake/record + corruption matrix + product-source drift. |
| `test_collector_config.py` | Pure config/operations tests + actual Core DTO / Guard trust field-name drift + M1 off-shape cross-check. |
| `test_collector_fixture.py` | Pure fake-listener/connection/clock tests: peer-uid model, bounded framing, slow/no-read/sentinel, capture refusal. |
| `test_collector_api.py` | Pure in-memory transport tests: DTO bodies, applied-null → post-ACK view, negative probes, token/redaction/sanitizer fail-closed. |
| `test_verify_collector.py` | Pure evaluator + acceptance tests; missing/duplicate/mis-phased/stray/NOT RUN/malformed. |
| `test_fix_round3.py` | Run-2 defect regression: a real held-descriptor writer proves the snapshot helper no longer unlinks the inode, never accepts stale/torn/swapped content, and that the fixture increments the generation on every flush. |
| `test_shell.sh` | Pure shell tests + `driver.sh --dry-run` (creates nothing, refuses a wrong pin). |

Reused **unchanged, read-only**: `../guard-mirror/mirror_lab.sh`,
`../guard-mirror/mirror_api.py`, `../guard-mirror/mirror_archive.py`,
`../guard-mirror/mirror_config.py`, `../guard-mirror/verify_mirror.py`, and
`../guard-team1/fixture.py` / `bootstrap_user.py`.

**Staging closure (26 files, verified by the run-2 AST import graph).** The
runtime closure is not optional and is wider than it looks: `collector_frames.py`
imports `mirror_archive`; `verify_collector.py` imports `verify_mirror`, which
imports `mirror_api`, which imports **`mirror_config`**. Omitting
`mirror_config.py` reproduces the run-1 `ModuleNotFoundError`.

| Group | Files |
|---|---|
| Collector harness (all 19: 9 runtime + 10 tests/README) | `driver.sh`, `collector_lab.sh`, `collector_stats.py`, `collector_config.py`, `collector_frames.py`, `collector_fixture.py`, `collector_api.py`, `verify_collector.py`, `collector_acceptance.py`, `README.md`, `test_collector_{frames,config,fixture,api}.py`, `test_verify_collector.py`, `test_fix_round{1,2,3}.py`, `test_shell.sh` |
| read-only M1 Python + bash | `mirror_lab.sh`, `mirror_api.py`, `mirror_archive.py`, `mirror_config.py`, `verify_mirror.py` |
| read-only Team1 helpers | `fixture.py`, `bootstrap_user.py` |
| **Total** | **26** |

Stage the M1/Team1 files at their relative paths (`../guard-mirror/...`,
`../guard-team1/...`) beside the driver; the harness itself imports only its own
modules plus those read-only ones. The stage must not be given a `PYTHONPATH`
alias that hides a missing transitive: run the standalone import check with cwd
`/` and no extra path entries. `driver.sh` exports
`PYTHONDONTWRITEBYTECODE=1` so a run leaves no `__pycache__` on the stage.

---

## 2. What M2 proves

Five fresh labs, each its own evidence directory:

- `collector-off` — shipped default: mirror disabled, no collector, no mirror
  resources; TCP **and** UDP service bytes exact.
- `collector-on-tcp` — one `guard-tcp:21080` service, one approved Unix
  collector, metadata-only policy, off → on → disable, then slow / sentinel /
  unavailable resilience sub-steps.
- `collector-on-udp` — the same for `guard-udp:21090`, including the zero-length
  UDP datagram.
- `collector-peer-uid-mismatch` — a socket-owner mismatch (pre-connect
  defence-in-depth) and a post-connect `SO_PEERCRED` mismatch (the fixture binds
  as root, then drops the uid **before** `listen()`, so the latched credential is
  the transient uid; connection made, no handshake/frame). This case does not
  repeat the same-uid positive, which is proven by `collector-on-tcp`/`-udp`.
  Service bytes remain exact in both mismatch phases.
- `collector-negatives` — unauthenticated status rejected; approved destination
  and disabled policy created and audited; an **enabled** policy for an
  unapproved collector rejected with `collector_not_approved`; the unapproved
  destination remains unreferenced.

### Gate contract (`--phase collector`)

`collector-off`

| Gate | PASS means |
|---|---|
| `collector_case` | report identity matches the requested case |
| `collector_config_default_off` | TOML `enabled=false`, no `[mirror_trust]`, one service, `--check` exit 0 |
| `collector_allowlist_absent` | no `--operations` allowlist |
| `collector_no_engine` | `/system/guard` `connected=true`, `mirror_enabled=false` |
| `collector_status_not_applied` | `has_enabled_policy=false`, `applied_revision=0`, no resources |
| `collector_service_bytes_identical` | fixture TCP **and** UDP byte-exact |
| `collector_no_socket_connection` | a real lstat + `/proc` observation: no socket, no collector process, **0 collector-specific live refs** (`collector_fixture.py` + this socket path; Core/Guard/fixture-server argv is excluded and reported as a diagnostic only); an unreadable `/proc` is NOT RUN |
| `collector_host_unchanged` | every host digest equal |

`collector-on-tcp` / `collector-on-udp`

| Gate | PASS means |
|---|---|
| `collector_case` | report identity matches the requested case |
| `collector_config_enabled` | mirror on; trust root == mirror root; one private Unix collector; `expected_uid` present; `lab_mode=false`; no HMAC/TCP; `--check` exit 0 |
| `collector_allowlist_approved` | the operator `--operations` JSON parses to the actual DTO shape; exactly one private Unix collector; path ≤100 bytes; `expected_uid` present |
| `collector_destination_created` | POST 200; server id; `approved_collector`; collector id echoed |
| `collector_policy_created_disabled` | create response `enabled=false`, `applied_revision=null`; post-ACK per-policy `applied_revision==desired_revision`; global applied==desired; no collector connection |
| `collector_off_bytes_identical` | byte-exact for the case transport; no frames with the policy disabled |
| `collector_policy_enabled` | toggle 200 |
| `collector_apply_acked` | authoritative `applied_revision==desired_revision`; `has_enabled_policy=true`; bounded `/system/guard` readiness with `mirror_enabled=true`; `guard.instance_id` equals the **observed** typed value, which equals the non-empty TOML pin |
| `collector_on_bytes_identical` | byte-exact while mirroring |
| `collector_handshake` | `HYMCOL1\0` v1/0 handshake for the approved collector id; one accepted Guard connection; no peer-uid rejection |
| `collector_records_parse` | every `u32` frame decodes; ≥1; `instance_id` equals the observed Guard id; policy/service/transport/port match; both directions; unique observation ids |
| `collector_metadata_only_no_payload` | `payload_included=false`, `captured_len=0`, `redaction=metadata_only`; `original_len` truthful; source truncation truth preserved |
| `collector_completeness_truthful` | capture-scope truth: ≤128 `complete`, >128 `partial`+truncated; a truncated capture never claims complete |
| `collector_never_responds` | the normal fixture wrote **zero** bytes to Guard |
| `collector_peer_uid_positive` | socket owner == `expected_uid`; socket 0600, parent 0700; fixture observed the Guard peer uid; exactly one handshake |
| `collector_unavailable_service_ok` | a real lstat+pgrep observation shows no socket and no collector process; the service bytes stayed exact |
| `collector_slow_service_ok` | a slow reader accepted a connection and the service bytes stayed exact; no invented latency threshold |
| `collector_response_sentinel_service_ok` | a collector sentinel was written and the service response remained byte-exact; the sentinel was never the answer |
| `collector_disable_stops_writes` | toggle-off `enabled=false`; post-disable `applied_revision==desired_revision`, `has_enabled_policy=false`, and `applied_revision` strictly greater than the on-state; frame/record/byte counters stable over a ≥2 s quiet window; Guard identity unchanged; service exact |
| `collector_actor_audited` | `.destination.create`, `.policy.create`, `.policy.enable`, `.policy.disable` audited to the JWT subject (user); `success` is normalized from the SQLite INTEGER 1 (a string "1" is rejected) |
| `collector_no_out_of_scope_records` | the out-of-scope exchange ran; no port-21999/foreign record |
| `collector_binary_tcp_record` (tcp) | the 200-byte binary exchange round-tripped and metadata-only 200-byte records exist both directions |
| `collector_tcp_length_matrix` (tcp) | 127/128/129/200 in both directions |
| `collector_zero_length_udp_record` (udp) | a UDP record with `original_len=0` exists |
| `collector_udp_length_matrix` (udp) | 0/4/127/128/129/200 in both directions |
| `collector_host_unchanged` | every host digest equal |

`collector-peer-uid-mismatch`

| Gate | PASS means |
|---|---|
| `collector_case` | report identity matches |
| `collector_config_enabled` | same on-config gates |
| `collector_allowlist_approved` | same operations gates |
| `collector_destination_created` | same destination gate |
| `collector_policy_created_disabled` | same disabled-policy gate |
| `collector_policy_enabled` | toggle 200 |
| `collector_apply_acked` | same authoritative ACK/readiness gate |
| `collector_peer_uid_owner_mismatch_refused` | **defence in depth**: socket owner ≠ `expected_uid`; zero connections/handshakes/frames (no connection reached the wrong-owner socket) |
| `collector_peer_uid_peercred_mismatch_refused` | socket owner == `expected_uid` (pre-connect check passes); `listen_uid == process_uid != expected_uid` (the credential the kernel latched at `listen()`, which happens **after** the privilege drop); a connection was made but **zero** handshakes/frames |
| `collector_peer_uid_mismatch_service_ok` | service bytes exact during the owner-mismatch phase |
| `collector_peer_uid_mismatch_peercred_service_ok` | service bytes exact during the post-connect peercred phase (a negative collector outcome must not backpressure traffic) |
| `collector_peer_uid_mismatch_no_frames` | neither mismatch fixture parsed a frame/record |
| `collector_actor_audited` | the four actions audited to the JWT subject; `success` normalized from SQLite INTEGER 1 |
| `collector_host_unchanged` | every host digest equal |

`collector-negatives`

| Gate | PASS means |
|---|---|
| `collector_case` | report identity matches |
| `collector_config_enabled` | same on-config gates |
| `collector_allowlist_approved` | same operations gates |
| `collector_unauthenticated_rejected` | unauthenticated `/mirroring/status` returns 401 `authentication_failed` |
| `collector_approved_destination_created` | approved collector destination created |
| `collector_approved_policy_created` | approved collector policy created disabled |
| `collector_unapproved_policy_rejected` | unapproved destination is stored, but an **enabled** policy is rejected with `collector_not_approved` |
| `collector_unapproved_destination_unreferenced` | no policy references the unapproved destination |
| `collector_actor_audited_negative` | approved destination/policy creates audited to the JWT subject; `success` normalized from SQLite INTEGER 1 |
| `collector_host_unchanged` | every host digest equal |

`postflight` (every report)

| Gate | PASS means |
|---|---|
| `collector_lab_removed` | lab + marker gone; `pgrep -f "$LAB/"` empty |
| `collector_no_stale_lab_mount` | `/run/netns` matches the baseline |
| `host_<item>_unchanged` | listeners, containers, routes, bpf progs/links/pins, qdisc, counter-free iptables/nft, mounts |

**A gate that cannot be evaluated is `NOT RUN`.** It is never omitted and never
`PASS`.

---

## 2a. Stats snapshot freshness (the fixture's held descriptor)

The fixture opens its stats file **once**, as root, before the privilege drop,
and every snapshot — requested, periodic or final — is written through that
inherited descriptor (`lseek` + `ftruncate` + full `write` + `fsync`, mode
unchanged). That is what makes a stats write possible after `setuid`. The
consequence is a hard rule:

> **Nothing may unlink, rename, replace or reopen-close the stats path.** Doing
> so orphans the inode the fixture still holds and the file never reappears —
> the exact run-2 failure (`rm -f "$out"` in the driver, then a wait for the path
> to come back).

Freshness is therefore *measured*, through one helper (`collector_stats.py`,
used by every path — tcp, udp, off-owner, peercred):

1. `before` records the path's inode, device, size, `mtime_ns`, the currently
   serialized generation, and a `request_ns` wall clock.
2. The driver signals the fixture (`SIGUSR1`, at most one outstanding).
3. `wait` polls until **all** hold: same inode/device (a swapped path fails),
   the file parses as **complete** JSON (a torn write is never accepted),
   `stats_snapshot_generation` is strictly greater than the measured one, and
   `stats_observed_ns >= request_ns`.

Size and mtime are recorded as diagnostics and as the swap guard; the
**generation decides**, so a same-length payload or a coarse timestamp cannot be
mistaken for a fresh snapshot. A timeout returns non-zero and the case fails: the
harness never falls back to a previous snapshot, never invents a zero counter and
never treats "non-empty" as fresh.

`collector_wait_ready` is unchanged in intent: the ready file is written once,
after `listen()`, through a descriptor pre-opened as root, and readiness requires
a complete JSON document with `listen_uid` (an empty pre-created file is not
ready). The root-credential ordering (`bind → chmod/chown → pre-open → drop →
listen`) is untouched.

---

## 3. Exit codes

`driver.sh`: `0` all selected gates PASS; `1` a gate FAILed or a runtime step
failed; `2` refused (host/scope/bounds/path/pin); `3` a gate is NOT RUN or
evidence sanitisation failed.

`verify_collector.py`: `0` all PASS; `1` a gate FAILed; `3` a gate is NOT RUN;
`2` usage.

`collector_acceptance.py --phase collector`: `0` all five reports green; `1` a
contract violation or FAILed gate; `3` unproven (missing report/gate/NOT RUN).

`collector_fixture.py`: `0` after writing stats; `1` on a fatal protocol error;
`2` on invalid flags/path/parent mode.

---

## 4. Runbook (Team2, after independent review)

Prerequisites, verified at run start (the driver refuses otherwise):

1. Host owns exactly `10.58.57.3` and **not** `10.58.57.1`; vmid 722 recorded in
   a private root-owned attestation `/root/guard-mirror-collector-scope.txt`:
   ```
   scope=guard-mirror-collector
   team=team2
   address=10.58.57.3
   vmid=722
   authorized=yes
   operator=<name>
   ```
   mode `0600`/`0400`, owner root, not a symlink.
2. cgroup v2 scope `MemoryMax=2G`, `MemorySwapMax=0`, `CPUQuota=200%`.
3. `unshare`, `ip`, `ss`, `pgrep`, `bpftool`, `tc`, `python3` (3.11+), glibc
   ≥2.39, kernel ≥6.6, `MemAvailable` ≥1 GiB.
4. A free `/30` (default `10.213.77.0/30`); `--subnet` to change it.
5. Copy-only artifacts whose SHA-256 equals the **reviewed** pins. The
   `--guard-sha256/--core-sha256/--object-sha256` flags are accepted only when
   they equal the reviewed values (`6f835ffa…`, `89f41a8c…`, `013e95e4…`); any
   other value is refused. A legitimate re-pin needs a reviewed manifest bound
   into the attestation, not an argument.
6. A free loopback API port is allocated by the driver (`20000..39999`).
7. The access token lives 60 s. The lab password is memory-only; no token,
   password or key is written to argv/env/logs. The token file is `0600` inside
   the evidence root and is removed by the driver.

```bash
# read-only plan (no root, creates nothing)
bash driver.sh --dry-run --phase all

# preflight
HYDRA_GUARD_MIRROR_COLLECTOR_CONFIRM=yes systemd-run --scope --quiet \
  --unit=hydra-guard-mirror-collector-$(date +%s) \
  -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
  bash -- /root/hydra-mirror-collector-driver/driver.sh \
    --phase preflight \
    --approved-scope /root/guard-mirror-collector-scope.txt \
    --lab-root /root/hydra-mirror-collector-$(date -u +%Y%m%dT%H%M%SZ)-abcd1234 \
    --guard-bin /root/hydra-mirror-collector-artifact/bin/hydra-guard \
    --core-bin /root/hydra-mirror-collector-artifact/bin/hydra-core

# one case
... driver.sh --phase collector-on-tcp --lab-root ... --approved-scope ... --remove-lab

# all five cases
... driver.sh --phase all --lab-root ... --approved-scope ... --remove-lab

# acceptance over the five evidence directories
python3 collector_acceptance.py --phase collector --require-bindings \
  --bindings <off>/artifacts/run-bindings.json \
  --bindings <tcp>/artifacts/run-bindings.json \
  --bindings <udp>/artifacts/run-bindings.json \
  --bindings <uid>/artifacts/run-bindings.json \
  --bindings <neg>/artifacts/run-bindings.json \
  /root/hydra-mirror-collector-evidence-*/status.tsv
```

`--phase all` runs the five cases sequentially, each in its own lab/evidence
directory; it is **not** an acceptance phase. Acceptance is the five reports
through `collector_acceptance.py --phase collector`.

The runtime lab is removed after a completed case (the `collector_lab_removed`
gate requires it). `--keep-lab` keeps it for debugging and makes that gate FAIL
by design. Evidence is never deleted. A sanitisation failure keeps the lab and
skips verification/bindings (exit 3).

---

## 5. Token file format and secret boundary

The M1 `mirror_api.py` token format is reused **unchanged**: a bounded JSON
object `{"access_token": "<raw token>"}` with mode 0600, strict reader (no
symlink/FIFO/non-regular, no group/world bits, ≤64 KiB, one non-empty
header-safe value), validated before the `Authorization` header is built. The
CLI prints only a secret-scrubbed diagnostic and a catch-all exception **class**
name, never `str()`/args/traceback.

The lab password is supplied only through `bootstrap_user.py` stdin (pty, echo
off) and held in memory for the login; it is never in argv, env or a log. The
token file is `0600` inside the `0700` evidence root, removed by the driver.
`sanitize-evidence` runs after every case and again before export; it removes
token-named files and redacts `Bearer`/JWT/`access_token`/password patterns in
`logs/` only. It fails closed: an unlink/read/write failure returns `ok:false`
and the driver keeps the evidence and refuses verification/bindings.

---

## 6. Evidence layout

```
<evidence>/
  status.tsv
  artifacts/
    guard-config-check.json  operations-check.json  guard-check.rc
    destination.json  policy-create.json  toggle-on.json  toggle-off.json
    status-baseline.json  status-disabled.json  status-enabled.json
    guard-status-off.json  guard-identity.json  guard-identity-before.json
    guard-identity-after.json  audit.json  actor.json
    collector.json  collector-stats.json  collector-before-enable.json
    collector-stats-before-disable.json  collector-stats-after-quiet.json
    collector-slow-stats.json  collector-sentinel-stats.json
    collector-mismatch-owner-stats.json  collector-mismatch-peercred-stats.json
    collector-unavailable.json  collector-stream.bin
    negative-unauthenticated.json  negative-approved.json
    negative-unapproved.json  negative-status.json
    host-compare.json  lab.json  gates.json  sanitize.json  run-bindings.json
  guard/guard.toml  core/snapshot.json  core/operations.json
  fixture/*.jsonl  logs/
```

Never captured: the JWT signing key, the password, the access token, payload
bytes or any raw captured content. `collector-stream.bin` is a **metadata-only**
stream: the fixture refuses to write it if any record reports
`payload_included=true`. Summaries contain ids, direction, transport, endpoints,
completeness, `original_len`, `captured_len`, modes and truncation flags — no
payload and no payload digest.

---

## 7. Safety properties

- Refuses a host that does not own `10.58.57.3`, that also owns `10.58.57.1`, an
  out-of-prefix/existing/symlinked lab or evidence path, a non-private
  attestation, an out-of-bounds cgroup scope, or a binary hash mismatch.
- One fresh private mount namespace (`unshare --mount --propagation private`),
  one owned netns pair and veth on a free `/30`.
- The collector socket is a lab-owned `AF_UNIX` path ≤100 bytes, parent `0700`,
  socket `0600`, owner = the approved uid (or the explicit transient numeric uid
  for the mismatch case). No arbitrary host, outbound collector, packet
  injection, RCE or recursive capture.
- The collector fixture is a bounded transient child (one worker, bounded
  seconds/bytes/records), not a permanent service. It never writes a response
  except the explicit sentinel mode, whose purpose is to prove Guard ignores it.
- Signals only PIDs recorded with a start time and executable, after a re-check;
  never by name, never a production PID.
- Never changes routes, firewall, qdisc, Docker, production units or the
  production DB; never mounts over an existing `/run/netns`.
- Removes only its own lab, only with its marker and only when no process
  references it; never `rm -rf` on a broad path.
- Reads SQLite with `mode=ro`; never seeds rows.
- No Proxy, no mixed three-process, no `STRICT_RESPONSE`/`SHADOW`/`FAST`.

---

## 8. Deviations and actual product behavior (recorded, not silent)

1. **Unapproved collector rejection happens at policy-enable, not
   destination-create.** `create_destination` validates the collector id shape
   but does not consult the allowlist; `create_policy` with `enabled=true` calls
   `allowlist.authorize` and returns `collector_not_approved`. The gate records
   that actual behavior instead of inventing a destination-create rejection.
   A disabled policy for an unapproved collector is accepted by the product (it
   is never sent), which is why the negatives case creates a disabled approved
   policy for the audit proof.
2. **M3 counters are outside this contract.** Core HTTP exposes no
   `emitted/dropped/queue/filtered` counters; they exist only on Guard
   `GetMirrorStatus`. Queue/drop budget gates are **NOT RUN (M3)** and are never
   faked from SQL or an ACK. They do not block the basic collector M2 gates.
3. **The `SO_PEERCRED` ordering is implemented, not hoped.** The fixture
   creates/binds the socket as root, chmod/chown it to the approved owner 0600,
   pre-opens the root-owned ready/stats files, then drops groups/gid/uid, and
   **only then** calls `listen()` on the inherited FD, recording `listen_uid` at
   that call (a Unix peer credential is latched at `listen()`, not accept). The
   `listen()` is therefore never done as root for the negative case. The pure
   suite proves this order on a fake ops object; the real `getsockopt` exchange
   is still VM-only, so the runtime `collector_peer_uid_*` gates remain NOT RUN
   until Team2 executes them. An unreadable `/proc` or an absent `listen_uid`
   makes the gate NOT RUN, never PASS.
4. **Dedupe suppression through the real capture path is unit-only.** The
   adapter assigns a fresh `observation_id`, so a natural duplicate never occurs;
   the gate only proves no duplicate observation ids for one flow. No replay of
   production requests or secrets.
5. **HMAC/TLS and distinct-UID production collectors are not implemented.** HMAC
   is rejected as `collector_auth_unsupported`; TCP requires explicit
   `lab_mode`; the lab is same-uid and does not prove a production distinct-UID
   collector (TB-05).
6. **`[mirror_trust] workers` is validated but the engine uses `[mirror]
   workers`.** Both are set to 2 to avoid ambiguity; not a blocker.
7. **`applied_mirror_revision` is not in `/api/v1/system/guard`.** The harness
   uses Core's `/mirroring/status.applied_revision` (the stored Guard ACK) plus a
   bounded `/system/guard` readiness poll.
8. **Archive per-file `max_files` is engine-level**, not policy-configurable; M2
   uses the collector only, so this is not exercised.
9. **`--phase all` is not acceptance.** Acceptance is the five reports through
   `collector_acceptance.py --phase collector`.
10. **Guard identity is observed, not synthetic.** `guard-identity.json` is the
    real M1 **process** identity (pid/start/exe/netns), with no `instance_id`.
    The observed Guard id is read from the typed `/system/guard` response into
    `guard-observed-identity.json` and cross-checked against the non-empty TOML
    pin; the evaluator compares both the ACK view and every record to that
    observed value. A missing/wrong/empty id is NOT RUN/FAIL, never PASS.
11. **Audit `success` is the SQLite INTEGER 1.** The Core audit table stores
    `success INTEGER NOT NULL`; the collector reader (`collector_api.read_audit_strict`)
    normalizes only a real int 0/1 to a bool and keeps `success_raw`. The gate
    requires `success is True and success_raw == 1`; a string "1" or a
    JSON `true` that never came from the column is rejected.
12. **The disable gate requires a real ACK.** `collector_disable_stops_writes`
    reads `toggle-off.json` and `status-final.json` and requires
    `enabled=false`, `applied_revision==desired_revision`,
    `has_enabled_policy=false`, and a strict applied-revision advance; the
    driver no longer swallows the disable wait with `|| true`.
13. **Absence/unavailability are observed, not asserted.** The off case and the
    unavailable sub-step write `collector-socket-observe.json` /
    `collector-unavailable.json` from a real `lstat` + `pgrep` + fixture-stats
    observation (`source: lstat+pgrep`). A literal `{socket_exists:false}` with
    no provenance is NOT accepted.
14. **The peercred step is a bounded poll, not a fixed sleep.** After the
    owner-mismatch phase the driver toggles the policy off then on (a fresh sink
    has `next_attempt=0`) and polls for the fixture to record a connection up to
    a bounded deadline, generating short traffic bursts. The peercred fixture
    binds as root (socket owner == expected) then drops to a transient uid and
    reports its real `process_uid`; the gate requires `process_uid != expected`,
    a connection, and zero handshakes/frames.
15. **Bind/drop/listen order and `listen_uid` are the authoritative proof.**
    `collector_fixture.start_listener` does bind → chmod → chown → pre-open
    ready/stats → `setgroups`/`setgid`/`setuid` → `listen()` (recording
    `listen_uid` at that call). The negative gate requires
    `listen_uid == process_uid != expected_uid`, a real connection, and zero
    handshakes/frames. The owner-mismatch mode is labelled defence-in-depth, not
    an authoritative refusal. The `getsockopt(SO_PEERCRED)` round-trip itself is
    observed only on the VM.
16. **The transient uid/gid is checked, not assumed.** `collector_require_transient_uid`
    refuses a derived uid/gid that exists in passwd/group or owns a running
    process (read-only `getent`/`pgrep`); there is no random fallback.
17. **The socket/peer helpers are runtime checks.** `collector_socket_observe`,
    `collector_socket_path_decision` and `collector_peer_uid_decision` are called
    by the driver at collector start / Guard start, not dead code.
18. **The cleanup netns token was verified.** The delivered `collector_lab.sh`
    already assigned `netns_matlse` correctly; the fix round made it an explicit
    if/else and added a regression test that proves the finalizer normalizes the
    state to a boolean and never runs an undefined command.
19. **The verifier reads the evidence root, not the removed lab.** Every artifact
    is written under `$EVIDENCE_ROOT` (`artifacts/`, `fixture/`), while
    `$LAB_ROOT` is removed after the case. `collector_run_verification` therefore
    passes `--lab "$EVIDENCE_ROOT"`; a two-root regression test runs the driver's
    exact invocation and requires zero NOT RUN gates.
20. **The off-case live-ref check is collector-specific.** `scan_live_refs`
    matches `collector_fixture.py` **plus this exact socket path** in
    `/proc/<pid>/cmdline`, so Core/Guard/fixture-server argv (which always names
    the lab path) is never counted; `lab_process_count` is recorded as a
    diagnostic only. An unreadable `/proc` yields `error` and the gate is NOT RUN.
21. **Stats snapshots are freshness-measured, never unlinked.** The run-2 blocker
    was `rm -f "$out"` before signalling: the fixture writes through a descriptor
    it opened once at startup, so the write went to an unlinked inode and the
    path never reappeared. The driver now keeps the inode and requires a strictly
    greater `stats_snapshot_generation` plus `stats_observed_ns >= request_ns`
    (see §2a). The fixture bumped its own schema to
    `guard-mirror-collector-fixture-v2` and `Lab.stats()` rejects any stats
    artifact without that schema and a monotonic generation, so an old or
    hand-written snapshot can never satisfy a gate.
22. **`getent`/`pgrep` are fail-closed.** `getent`: 0 found, 2 not found, anything
    else `unknown`; `pgrep`: 0 in use, 1 none, anything else `unknown`. An
    `unknown` verdict refuses the transient uid. The Guard uid is read from
    `/proc/<pid>/status` (with start time, exe and netns), never `id -u <pid>`
    and never a numeric fallback.

---

## 9. NOT RUN in this file set

- Every runtime gate above: no Team2 contact, no lab, no socket, no listener, no
  Guard/Core run, no BPF attach, no capture, no network, no SSH.
- The `getsockopt(SO_PEERCRED)` round-trip: the bind/drop/listen order and the
  latched `listen_uid` are implemented and pure-proven, but the kernel exchange
  itself is observable only on the VM. A missing `listen_uid` or unreadable
  `/proc` is NOT RUN, never PASS.
- M3 saturation/queue/drop counters (Core HTTP gap; separate M3 decision).
- Dedupe suppression through the real capture path (unit-only).
- Remote HMAC/TLS collectors (rejected as unsupported).
- Distinct-UID production collector path (TB-05).
- Proxy, mixed three-process, `STRICT_RESPONSE`/`SHADOW`/`FAST`.
- Whole-mirror acceptance, release approval, production readiness.

---

## 10. Pure checks

```bash
bash -n tests/operator/guard-mirror-collector/*.sh
python3 -m py_compile tests/operator/guard-mirror-collector/*.py
python3 tests/operator/guard-mirror-collector/test_collector_frames.py
python3 tests/operator/guard-mirror-collector/test_collector_config.py
python3 tests/operator/guard-mirror-collector/test_collector_fixture.py
python3 tests/operator/guard-mirror-collector/test_collector_api.py
python3 tests/operator/guard-mirror-collector/test_verify_collector.py
python3 tests/operator/guard-mirror-collector/test_fix_round1.py
python3 tests/operator/guard-mirror-collector/test_fix_round2.py
python3 tests/operator/guard-mirror-collector/test_fix_round3.py
bash tests/operator/guard-mirror-collector/test_shell.sh
python3 tests/operator/guard-mirror-collector/collector_acceptance.py --phase collector --self-check
```

`test_collector_frames.py` parses the product sources
(`sink/collector.rs`, `record.rs`) and fails if the Python handshake/frame
constants drift. `test_collector_config.py` parses the actual Core DTO and Guard
trust source field names and cross-checks the off template against the read-only
M1 renderer. `test_verify_collector.py` runs the acceptance self-check against
the actual Core audit action strings. `test_fix_round1.py` is the first fix-round regression suite (C1–C4, I1, I2,
I4). `test_fix_round3.py` is the run-2 stats-freshness regression suite: it
drives the shipped `snapshot_collector_stats` against a real held-descriptor
writer (no socket, no fixture traffic, no privilege drop, no OS signal) and
proves the inode is not unlinked, a second snapshot is not satisfied by the
first, stale/torn/swapped/wrong-uid content is rejected, and the fixture
increments the generation on every flush. `test_fix_round2.py` is the
scoped-rereview regression suite: C5 (the
driver verified the removed lab root, two-root invocation), C6 (bind → drop →
`listen` ordering and `listen_uid`), C7 (collector-specific live refs), I5
(fail-closed `getent`/`pgrep`) and I8b (`/proc` Guard uid). Each failed against
the pre-fix tree and passes after the fix.
