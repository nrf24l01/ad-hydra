# Guard team1 acceptance driver — response to the independent review

**Date:** 2026-12-04
**Review addressed:** [`docs/guard-team1-acceptance-review.md`](guard-team1-acceptance-review.md)
(REQUEST CHANGES; I1–I4 plus 11 minors).
**Scope:** `tests/operator/guard-team1/**` and the two acceptance documents. No
approved product source, Cargo manifest/lock, wire contract, bundle, Core unit,
or mirror subtree was edited.
**Verdict sought:** delta re-review. This document is **source + pure-unit
evidence only**; every privileged/runtime check remains **NOT RUN** and this
document authorizes nothing on the VM.

## 1. Finding → fix → regression map

| Finding | Fix | Regression (pure, no runtime) |
|---|---|---|
| **I1** `verify.py` read `flow.get("id")`, so the decoded gate could never pass and several gates passed vacuously | `flow_id_of()` reads `flow_id` (legacy `id` only as fallback); `evaluate_api()` is a pure evaluator that fails on empty data and matches exact `body_bytes_seen` | `test_verify.py`: `flow_id` key, empty dataset fails, 200-byte row cannot satisfy 129, zero-byte record/flow, exact preview, coverage truthfulness, out-of-scope, epoch/sequence |
| **I2** a recorded preflight FAIL still executed the binaries (`\|\| true`, discarded results) | `preflight_record()` writes a status file; `preflight_verdict()` returns `ok`/`incomplete`/`fail`; `run_phases()` refuses unless `ok`; the driver records skipped phases as `NOT RUN` | `test_shell.sh`: wrong core/guard hash, old glibc, old kernel, route conflict → `fail`; missing bpftool → `incomplete`; a fail/incomplete verdict never calls the phase callback |
| **I3** cleanup signalled recorded PIDs with only `pid_alive`, vulnerable to PID reuse | `track_pid()` records `/proc/<pid>/stat` start time and executable; `signal_pid_checked()` re-checks both before every TERM/KILL; `decide_signal()` refuses on mismatch; `ip netns exec` launcher PID is separated from the real PID via a pidfile | `test_shell.sh`: same start time sends, reused/unknown/empty start refuses, executable change refuses, unowned PID refuses without a signal |
| **I4** bpffs was mounted in the host mount namespace | `load_only_inner.sh` runs under `unshare -m --propagation private`; mount, netns, load, unpin and unmount all live in that namespace; host `/proc/self/mounts` is baselined and compared | `test_shell.sh`: driver enters a private namespace, driver never mounts bpffs directly, inner script exists and unmounts; postflight `production_mounts_unchanged` + `no_stale_lab_mount` |

### Minors

| # | Fix | Regression |
|---|---|---|
| 1 | `should_remove_lab()`: removal only with explicit `--remove-lab`, no `--keep-lab`, green exit, marker-owned root; evidence preserved by default | `test_shell.sh` five `remove-lab` cases |
| 2 | Exact preview length `len(preview) == min(body_bytes_seen,128)`; no prefix matching | `test_verify.py` oversized-preview case |
| 3 | Out-of-scope is a separate client log with an explicit `sent` row; the in-scope log can no longer satisfy it | `test_verify.py` fixture gate fails without an out-of-scope send; `selftest.py` positive case |
| 4 | Out-of-scope datagram is echoed by an extra UDP socket on 21999, so the classic counter must advance in **both** directions | Driver gates `tcx_chain_out_of_scope_ingress` + `tcx_chain_out_of_scope_egress` |
| 5 | `bpftool` inspection runs inside the target netns; both `guard_ingress` and `guard_egress` program ids are recorded and must disappear; the dead host-netns clause is gone | Driver `tcx_attachment_baseline` + `sigkill_auto_detach`; `test_shell.sh` private-namespace assertions |
| 6 | `bootstrap_user.disable_echo()` clears ECHO/ECHONL **before** writing, in both parent and child; the password is written only to the pty | `test_secret.py` pty echo test + AST check that the password is never printed or written to a file |
| 7 | Approved scope must be a regular, non-symlink, root-owned file under `/root` with no group/world bits | `test_shell.sh` 0600/0644/0660/non-root cases |
| 8 | Counter-removal baseline uses `stable_count()` (two equal reads) and only then requires new rows | Driver `capture_after_counter_removal` |
| 9 | Stale P1 note removed: the repacked Core unit carries `SupplementaryGroups=hydra-guard`; the lab still does not prove the production `0660`/separate-uid path | `docs/guard-team1-acceptance.md` §4/§5, README |
| 10 | README instructs copying the whole directory (driver + lib + Python helpers) | README "Stage the driver" |
| 11 | Listener wording: no production listener; a transient loopback lab listener exists | README + acceptance doc |

### Additional review requirements

| Requirement | Where |
|---|---|
| Exact fixture identity (length/protocol/direction/ports/capture id) | `evaluate_api`: `body_bytes_seen`, `protocol_id`, `direction`, `upstream.port`, `client.ip`, `spool_epoch_id`, `capture_sequence` |
| 200-byte row must not satisfy the 129-byte gate | `body_bytes_seen == 129` exact; regression test |
| Truncated 128-byte previews for 129 vs 200 distinguished | `body_bytes_seen` (real `CaptureCounters.wire_bytes`), not a nonexistent API field |
| Zero-byte UDP record must exist, separate from "empty body" | `udp_len_0` (record, both directions, `wire_bytes == 0`) + `udp_zero_flow_distinct` (dedicated source port) |
| No Guard capture for the out-of-scope tuple, both directions | `no_out_of_scope_capture` over all flows/messages + both classic-counter deltas |
| Meaningful BPF check inside the target netns, both directions, target ifindex/program ids, no host-always-zero clause | `run_crash`: `bpftool prog show` inside `$NS_SRV`, `guard_ingress`/`guard_egress` ids, veth ifindex, `bpftool net show` before/after |
| No new `CAP_SYS_ADMIN` for production Guard | No Guard unit change; the mount is test-only inside the operator's private namespace |
| Static namespace/path assertions, no local mount | `test_shell.sh` |
| Password echo disabled and never retained/logged | `test_secret.py` |
| `--remove-lab` evidence-preserving semantics | `should_remove_lab()` + README |
| Mirror remains explicit NOT RUN | `run_mirror` |

## 2. RED → GREEN evidence (pure tests only)

Before the repair, the new probes failed as expected:

- `test_shell.sh`: `preflight_verdict`, `decide_signal`, `identity_matches`,
  `scope_file_permissions_ok`, `should_remove_lab` were undefined; the private
  mount namespace and `load_only_inner.sh` were absent.
- `test_verify.py`: `flow_id_of`/`evaluate_api` did not exist.
- `test_secret.py`: `disable_echo` did not exist.

After the repair (and the run-1 follow-up in §7), the same probes pass:

```text
bash tests/operator/guard-team1/test_shell.sh     -> 53 checks, all pass
python3 tests/operator/guard-team1/test_verify.py -> 11 tests, 26 checks, all pass
python3 tests/operator/guard-team1/test_secret.py -> 2 tests, 6 checks, all pass
python3 tests/operator/guard-team1/selftest.py    -> 4 checks, all pass
```

These are pure decision/parser/evidence tests. They do **not** exercise the
kernel, a real mount, a network namespace, Core, Guard or the fixture server.

## 3. Static validation performed

| Check | Result |
|---|---|
| `bash -n driver.sh lib.sh load_only_inner.sh test_shell.sh` | pass |
| `python3 -m py_compile *.py` | pass |
| `embed_object.py list hydra-guard` | one `EM_BPF` object, 171008 B, `56585906…3967f` |
| `config/guard.example.toml` | `d57660d2…` (unchanged) |
| Actual VM runtime | **NOT RUN** |

The object extraction is a static read of the approved release binary
(`16ca775f…`); it does not execute it.

## 4. Known limits (unchanged)

- **Every privileged/runtime gate is NOT RUN**: verifier load, TCX attach,
  `TCX_NEXT` chain proof, byte integrity, saturation/loss, SIGKILL detach,
  mirror collector/archive, and any team1 execution.
- `getconf GNU_LIBC_VERSION` on team1 is still **unobserved**; the driver
  observes and refuses below 2.39.
- The lab is same-uid (`0600` UDS, derived `allowed_core_uid`). It does not
  prove the production `0660`/separate-uid socket-group path, even though the
  repacked Core unit now has `SupplementaryGroups=hydra-guard`.
- The mirror stage is intentionally `NOT RUN`; `--phase all` exits `3` by
  design.
- No throughput, latency or RSS claim is made.
- `bpftool` output parsing is defensive: if the netns does not expose the veth
  or the program names, the gate is `NOT RUN`, not PASS.

## 5. File identity (this pass)

```text
6c7ef600a0135aee00898e79e4de3c947c7d64e82f6eaa6d380467e54c3d3ff2  bootstrap_user.py
25aac76d1fee645f1141deeee80571c46b1522850274beb00a69a8d7dc49f801  driver.sh
547ae5d5b45b1aea088659ae17548d4f29f9712955300046a723c2c2ab1a5eba  embed_object.py
7a1b293204218743be42cd2efc9b393a2bbdf298e8d6cf46e8cb4b5b1c3b118e  fixture.py
6789dba4dc4a222b4975b08424c2e393355c3f1cee3ab6b1bd8d01c4d178f330  lib.sh
b9c66a4c6f411bfe112775c7d9aabfd7fd141d08e4177130c9083b389c7c2e82  load_only_inner.sh
30267c2e0f1fb9070a85edbcae93a9dd97ba986fba3c959df254b7cc35da730b  load_report.py
fde4611035d68460f1f7b65fc18dd02c290491d953a46921f98377fea99549ed  README.md
ae87f1e2a0d05657d268dddb913da0db186077feb1e2f332c3655f279d45a806  selftest.py
61e7fb9eac879b8409b2b8eed7fb17df02650b56687f315c0aeb2e607056415b  test_load_report.py
63b5e28c0a4adb70add9d63df3d94a29401dc78ac0218d453dd181fa26a234da  test_secret.py
27f6ba5d7f0f87298e8fed300847fe6e8e50b0dfe1568e0ec58d643e9f79025a  test_shell.sh
3fdf459ae770469e213885741de65fb61ebba7c6259170cb3652de5a67b9986c  test_verify.py
891183241596ce16fd0b5121b1623ae62039ccc65a4be9bf9d7c7753cda8fa3f  verify.py
70c39af5f3bbed03d824af45ff6f3dcdfeaef13ec6c175560e00e9a5b26fd81d  docs/guard-team1-acceptance.md
feef8051189728fd04cc21222f7df4c92f504cdb91e0bc8a88006042098de0e9  docs/team1-guard-runtime-verification.md
```

`embed_object.py` is byte-identical to the reviewed copy (its static behaviour
did not change). `config/guard.example.toml` remains
`d57660d21a4776b8afdeedfc49fffa0ba98a424d5c0da0db170ac230737fcbea`.

## 6. Re-review instructions

1. Read this document and `tests/operator/guard-team1/README.md`.
2. Run the four pure test commands in §2; do not run `driver.sh` on the build
   host.
3. Check the four Important fixes against the mapping in §1.
4. Check the minors, especially `--remove-lab`, exact preview length,
   out-of-scope both directions, pty echo and scope-file permissions.
5. Confirm the runtime status remains **NOT RUN**; this document makes no
   runtime PASS claim.

## 7. Post-run narrow fix (team1 run 1)

Team1 executed the approved driver once. It stopped at the load-only gate:
libbpf refused to **open** the approved object because it uses legacy map
definitions (`docs/team1-guard-runtime-verification.md`). That is a
**loader-stage** refusal, not a verifier or kernel rejection, and it is the
kernel owner's diagnosis to make (Aya-vs-libbpf loader path). No object, BTF,
source, bundle or unit was changed here.

Two driver-owned defects surfaced and are fixed in this pass.

### 7.1 `production_iptables_unchanged` false positive (fixed)

`iptables-save` text carries a generation timestamp in its `#` header/footer and
packet/byte counters on every chain declaration. The digest compared raw text, so
an unchanged ruleset reported FAIL. `lib.sh` now has `normalize_iptables`,
applied to the raw text before hashing on **both** the baseline and the
postflight snapshot:

- drops only `#` comment lines;
- removes only the `[pkt:byte]` counter token on `:CHAIN POLICY` lines;
- never rewrites a rule line, so table, policy, rule identity/order, interfaces,
  ports, actions and bracketed rule payloads still contribute.

Raw `iptables-save` output is still stored in the private lab directory for
audit; only the normalised copy is hashed. On a ruleset without bracketed rule
payloads this is byte-identical to the existing prodcheck identity, so the run-1
proof digest `77bcbfdc…b4ed` is the expected value for that ruleset.

Regressions (`test_shell.sh`): different timestamps/counters with the same rules
compare equal; a rule change, policy change, order change or bracketed-comment
change compare different; the normalised digest equals the documented prodcheck
form; an `iptables-save unavailable` sentinel survives; the raw file is retained;
the baseline hashes the normalised file.

### 7.2 Load failure reported as "verifier refused" (fixed)

`run_load_only` reported every load failure as a verifier refusal. It now
classifies the stage with `classify_load_failure(logs/bpftool-load.log)`:

| Stage | `loader_opens_both_programs` | `verifier_accepts_both_programs` |
|---|---|---|
| loaded | PASS | PASS |
| `loader_open_refused` | FAIL | NOT RUN ("never reached the verifier") |
| `verifier_rejected` | PASS | FAIL |
| `unknown` | FAIL | NOT RUN (no stage claim) |

Regressions (`test_shell.sh`): the run-1 log classifies as
`loader_open_refused`; a verifier-style log classifies as `verifier_rejected`;
an empty log is `unknown`; the driver uses the classifier, records the loader
gate, and no longer contains a blanket "verifier refused" claim.

### 7.3 Status after this fix

- The run-1 outcome is **unchanged**: the object still cannot be loaded, so
  capture-chain, crash and mirror remain **NOT RUN**, and the verifier result is
  not claimed. This fix does **not** turn that FAIL into a runtime pass.
- First run remains: 0 Guard programs, cleanup verified, production unchanged.
- Static evidence this pass: `bash -n` clean; `py_compile` clean;
  `test_shell.sh` 59 checks, `test_verify.py` 11 tests/26 checks,
  `test_secret.py` 2 tests/6 checks, `test_load_report.py` 14 tests/44 checks,
  `selftest.py` 4 checks — all pass.
- **No SSH, operator runtime, network, BPF load, local Hydra, `--help`, Git
  write, subagent, or product/source edit was used.**

## 8. Load-only gate now uses the product loader (integration)

Root cause was resolved by the kernel owner in
[`docs/guard-loader-compatibility.md`](guard-loader-compatibility.md): the run-1
failure was a **test-loader** incompatibility. `bpftool`/libbpf 1.3.0 refuses
the object's legacy `maps` section in userspace, before any `BPF_PROG_LOAD`, so
the kernel verifier never ran. The production loader (Aya 0.16) supports the
object. **The object `56585906…` is unchanged and is not rebuilt.**

The driver is integrated against the approved test-only helper contract.

### 8.1 CLI

`guard-load-only <objectfile> <expectedsha>`

The driver invokes it through `load_only_inner.sh` inside `unshare -n`:

- `--load-helper <path>` (default: `guard-load-only` beside `--guard-bin`);
- `--load-helper-sha256 <hex>` — the approved pin, supplied by the parent
  handoff. **No default, no guess.** Absent ⇒ `load_helper_binary` is `NOT RUN`
  and the preflight verdict is `incomplete`, so every phase refuses;
- `--load-helper-glibc <x.y>` — optional; otherwise the requirement is read
  statically from the helper binary.

### 8.2 Preflight (all mandatory, before the helper executes)

| Gate | PASS means | Otherwise |
|---|---|---|
| `load_helper_present` | regular, non-symlink, executable | missing ⇒ `NOT RUN`; symlink/non-exec ⇒ `FAIL` |
| `load_helper_binary` | SHA-256 equals the approved pin | unpinned ⇒ `NOT RUN`; mismatch ⇒ `FAIL` |
| `load_helper_arch` | helper ELF machine == host arch | unreadable ⇒ `NOT RUN`; different ⇒ `FAIL` |
| `load_helper_glibc` | host GLIBC satisfies the requirement | lower ⇒ `FAIL` |

### 8.3 Report protocol and gates

`load_report.py` defines and strictly evaluates the helper report:

```json
{"protocol":"guard-load-only/1","object_sha256":"…","expected_sha256":"…",
 "stage":"ok|sha_mismatch|object_load|map_create|program_missing|program_type|program_load|internal",
 "maps_created":4,
 "programs":[{"name":"guard_ingress","loaded":true,"error":null},
             {"name":"guard_egress","loaded":true,"error":null}],
 "attached":false,"pinned":false}
```

| Gate | PASS condition | Failure behaviour |
|---|---|---|
| `load_report_protocol` | documented protocol, pin matches, helper exit agrees, object identity consistent | foreign/missing protocol, pin mismatch, rc contradiction ⇒ `FAIL`; unparseable ⇒ `NOT RUN` |
| `load_only_contract` | `attached:false` and `pinned:false` | otherwise `FAIL`, and no verifier claim |
| `loader_opens_both_programs` | real Aya object/map load (`maps_created >= 1`) | `sha_mismatch`/`object_load`/`map_create` ⇒ `FAIL`; zero maps ⇒ `FAIL` |
| `verifier_accepts_both_programs` | **both** programs `loaded:true` from the actual `SchedClassifier::load()` | typed `program_load` ⇒ `FAIL`; any other stage ⇒ `NOT RUN` |
| `load_only_no_residual_programs` / `_maps` | no guard program and no map remains after exit | leak ⇒ `FAIL` |

A foreign or unparseable report can never produce a verifier PASS: the gate
requires `stage == "ok"`, `helper_rc == 0`, both exact program names, and
`maps_created >= 1`. A log-only fallback (`classify_load_failure`) can only
produce `FAIL` + `NOT RUN`, never a pass.

### 8.4 Removed from the load phase

The private bpffs mount, the pin directory, the unpin and the unmount are gone.
`load_only_inner.sh` now only enters a private network namespace and executes
the helper; there is no mount, no pin, no attach and no netlink/qdisc change.
`BPFFS_MOUNT` state and the `mount`/`umount`/`mountpoint` requirements were
removed. The host mount table is still baselined and compared
(`production_mounts_unchanged`, `no_stale_lab_mount`), and the crash phase still
proves `/sys/fs/bpf` unchanged.

No `CAP_SYS_ADMIN` is introduced for production Guard; the helper is a test-only
artifact.

### 8.5 Pinned manifest — helper READY

Harness files are pinned above. The helper is now delivered and its identity is
recorded (§9).

| Item | State |
|---|---|
| harness files (16 entries above) | pinned, this document |
| `guard-load-only` helper binary | **READY** — `$HOME/.guard-build/artifact/guard-load-only/guard-load-only` |
| helper approved SHA-256 | `a611d897fd223d22dc773e225cb690a43c7428e71c4228e231af606c261ff2a2` |
| helper size / arch / max GLIBC | 966 784 B / `x86_64` / `2.34` |
| helper report protocol keys | **confirmed** against source and all six emitted fixtures (§9) |

### 8.6 Status after integration

- **NOT RUN**: the helper does not exist yet, so the load gate, TCX attach,
  capture chain, byte integrity, `TCX_NEXT` proof, `SIGKILL` detach and mirror
  remain **NOT RUN**. Run-1's result is unchanged; nothing here is a runtime
  pass.
- Static evidence this pass: `bash -n` clean; `py_compile` clean;
  `test_shell.sh` 59 checks, `test_load_report.py` 14 tests/44 checks,
  `test_verify.py` 11 tests/26 checks, `test_secret.py` 2 tests/6 checks,
  `selftest.py` 4 checks — all pass. Static reads of the approved Guard binary
  report `arch=x86_64`, `GLIBC_2.34`.
- No helper crate, Cargo file, binary, Core/Guard/kernel source, SSH, network,
  BPF load, local Hydra, `--help`, Git write or subagent was used.

### 8.7 Re-review after the helper lands

1. Read the helper source and confirm the report keys and stage names; reconcile
   `load_report.py` if they differ (the parser fails closed meanwhile).
2. Record the helper SHA-256 in the parent-routed manifest and pass it via
   `--load-helper-sha256`.
3. Re-run `--phase crash` on team1; only then can `loader_opens_both_programs`
   and `verifier_accepts_both_programs` carry a real result.

## 9. Helper protocol confirmation (source + real fixtures, no execution)

The helper source (`tests/operator/guard-load-only/`) and its released artifact
were read; the harness parser was run against the helper's own emitted fixtures.
**The helper was not executed** — no `--help`, no BPF syscall.

### 9.1 Artifact identity (static read only)

| Item | Value |
|---|---|
| path | `$HOME/.guard-build/artifact/guard-load-only/guard-load-only` |
| SHA-256 | `a611d897fd223d22dc773e225cb690a43c7428e71c4228e231af606c261ff2a2` |
| size | 966 784 B |
| arch (`load_report.py arch`) | `x86_64` |
| max GLIBC (`load_report.py max-glibc`) | `2.34` (team1 glibc 2.39 satisfies it) |
| CLI | `guard-load-only <object-path> <expected-sha256>` (exactly two args) |

### 9.2 Protocol: no shape drift

`load_report.py` and the helper agree on every field:

| Field | Helper (`ProtocolReport`) | Parser |
|---|---|---|
| `protocol` | `"guard-load-only/1"` | required exactly |
| `object_sha256` / `expected_sha256` | lowercase hex | compared to the driver's hashed object and pin |
| `stage` | `ok`, `sha_mismatch`, `object_load`, `map_create`, `program_missing`, `program_type`, `program_load`, `internal` | same closed set (`STAGES`) |
| `maps_created` | `usize` | integer, `>= 1` required for a loader PASS |
| `programs` | `[{name, loaded, error}]`, `error: null` when loaded | exact names `guard_ingress`/`guard_egress`, `loaded is True` |
| `attached` / `pinned` | always `false` | must both be `false` |
| stdout | exactly one JSON object; diagnostics on stderr | parsed as one object |

No invented stage exists in either direction. The helper's `stage → maps_created`
table (`docs/guard-aya-load-probe.md`) matches the parser's expectations,
including the pre-load `program_missing` case (`maps_created = 0`).

### 9.3 Real fixtures through the actual parser

All six emitted fixtures were evaluated with `load_report.py evaluate`:

| Fixture | stage | `loader_opens_both_programs` | `verifier_accepts_both_programs` |
|---|---|---|---|
| `report-ok` | `ok` | PASS (maps 4) | PASS (2/2) |
| `report-program-load` | `program_load` | PASS (maps 4) | FAIL (1/2) |
| `report-object-load` | `object_load` | FAIL (maps 0) | NOT RUN |
| `report-map-create` | `map_create` | FAIL (maps 0) | NOT RUN |
| `report-program-missing` | `program_missing` | FAIL (maps 0) | NOT RUN |
| `report-sha-mismatch` | `sha_mismatch` | FAIL (maps 0) | NOT RUN |

An empty/unreadable report yields `NOT RUN` on every gate (helper exit 2 emits no
stdout), so a missing report can never look like a pass. These six cases are now
also a committed regression (`test_load_report.py::test_real_helper_fixtures`,
which skips only when the artifact is absent).

### 9.4 Harness fix found by this confirmation (minimal)

The CLI path crashed when rendering an unparseable report (`detail` lacked
`maps_created`/`programs_loaded`). Since the driver consumes that TSV, a missing
report would have broken the fail-closed path instead of recording `NOT RUN`.
Fixed in `load_report.py` by rendering reasons with defaults; a regression test
covers the empty-report case. No approved product, helper, kernel or bundle code
was touched.

### 9.5 Frozen handoff

| Item | Value |
|---|---|
| `driver.sh` | `25aac76d1fee645f1141deeee80571c46b1522850274beb00a69a8d7dc49f801` (§10) |
| `lib.sh` | `425f5cb28865f045180791dafd535d01b5d181be34a8cef70c85739d0479bb74` (§10) |
| `load_report.py` | see §5 manifest (refreshed after the §9.4 fix) |
| helper artifact | `a611d897fd223d22dc773e225cb690a43c7428e71c4228e231af606c261ff2a2` |
| object pin | `56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f` (unchanged) |
| Core / Guard binary pins | `db59dfc9…`, `16ca775f…` (unchanged) |
| example config pin | `d57660d2…` (unchanged) |

Operator flags (exact):

```sh
--load-helper /root/hydra-guard-team1-driver/guard-load-only \
--load-helper-sha256 a611d897fd223d22dc773e225cb690a43c7428e71c4228e231af606c261ff2a2 \
--load-helper-glibc 2.34
```

### 9.6 Status

- Still **NOT RUN** on team1: helper execution, `BPF_PROG_LOAD`, map creation,
  TCX attach, capture, `TCX_NEXT` proof, SIGKILL detach, mirroring. Run-1's
  result is unchanged; this section is static confirmation only.
- Static evidence this pass: `bash -n` clean, `py_compile` clean,
  `test_shell.sh` 59 checks, `test_load_report.py` 16 tests,
  `test_verify.py` 11 tests/26 checks, `test_secret.py` 2 tests/6 checks,
  `selftest.py` 4 checks.
- No SSH, VM, helper execution, binary execution, BPF load, network, Git write or
  subagent was used.

## 10. Load-only sequencing fix (blocking review finding, static only)

`docs/guard-aya-load-probe-review.md` reported a real sequencing defect at the
next boundary: `driver.sh` filtered the status rows with `$2=="load-only"`, but
`record()` writes **phase in column 1** (`phase, gate, result, reason`). Both
counts were therefore always `0`, so `LOAD_ONLY_OK` became `1` even for a FAILed
load and the capture chain would start. The run still exited non-zero, so this
was a sequencing fail-open, not a false overall PASS.

### 10.1 Fix (narrow, one gate)

| Change | Detail |
|---|---|
| `phase_verdict` (lib.sh) | pure; reads column 1 (phase), 2 (gate), 3 (result); returns `pass`, `fail`, `missing`, `notrun` |
| missing rows | a required gate with no row yields `missing`, **never** `pass` — a helper pipe that records nothing cannot look like success |
| `phase_verdict_record` | maps verdict → recorded result; `missing` is recorded as `FAIL` |
| `load_phase_verdict` | the load-only verdict over `LOAD_ONLY_REQUIRED_GATES` (7 gates) |
| `phase_may_run_after_load` | the single sequencing predicate; only `pass` proceeds |
| `dispatch_phase` | `capture-chain` is gated on that predicate and records `load_only_prerequisite` when blocked |
| `run_capture_chain` | keeps a defensive check without duplicating the record |
| `record_load_report_gates` | the `load_report.py` loop moved into lib.sh, so the regression drives the **production** parser and TSV writer |

The old `LOAD_ONLY_OK` global was removed: the verdict is the single source of
truth, computed at dispatch time.

### 10.2 Column audit (no other instance)

| Filter | File | Columns | Correct? |
|---|---|---|---|
| `preflight_verdict` | preflight file | 2 (`gate,result`) | yes — `$2` is the result |
| `result_count` | status file | 4 | yes — `$3` is the result |
| `phase_verdict` | status file | 4 | yes — `$1` phase, `$2` gate, `$3` result |

No other status-file filter exists; the change is a gate fix, not a redesign.

### 10.3 Regression (RED → GREEN, production code only)

`test_shell.sh` gained 19 checks that write rows with the real `record()` and ask
the real gating functions. Stub helper reports are the only injected input; the
TSV format and the decision logic are production code.

| Case | Expected |
|---|---|
| real success (both programs loaded) | verdict `pass`, capture dispatch called |
| loader failure (`object_load`) | verdict `fail`, capture never dispatched |
| verifier failure (`program_load`) | verdict `fail`, capture never dispatched |
| helper emitted no report (`NOT RUN`) | verdict `notrun`, capture never dispatched |
| **zero recorded load rows** | verdict `missing`, capture never dispatched, recorded `FAIL` |
| unrelated phase PASS only | verdict `missing`, capture never dispatched |
| load PASS + unrelated FAIL | verdict `pass` (not misclassified), `result_count FAIL == 1` |
| verdict → recorded result | `pass→PASS`, `fail→FAIL`, `notrun→NOT RUN`, `missing→FAIL` |

RED first: `phase_verdict`, `load_phase_verdict`, `phase_may_run_after_load`,
`phase_verdict_record` and `record_load_report_gates` did not exist, and the old
column bug made the success case fail. All 19 checks now pass.

### 10.4 Preserved

`load_report.py` stays at the approved `30267c2e…` (missing-report render fix
intact); the helper protocol, defaults and compile pin `56585906…` are untouched.
No product, helper, kernel, Core, Cargo or bundle file was edited.

### 10.5 Frozen hashes (this fix)

| Item | Value |
|---|---|
| `driver.sh` | `25aac76d1fee645f1141deeee80571c46b1522850274beb00a69a8d7dc49f801` (was `70b73c21…`) |
| `lib.sh` | `425f5cb28865f045180791dafd535d01b5d181be34a8cef70c85739d0479bb74` (was `a7faefc5…`) |
| `test_shell.sh` | `7a7752e122c34541b850f44ca587cd00822cb1b29df6ce60101080fc6d5a6aaa` |
| `README.md` | `b6590f9c81649cd6ae37ddbbf33dd4995007f684d9333965cb36f4dc3d31dce0` |
| `load_report.py` | `30267c2e0f1fb9070a85edbcae93a9dd97ba986fba3c959df254b7cc35da730b` (unchanged) |
| helper artifact | `a611d897fd223d22dc773e225cb690a43c7428e71c4228e231af606c261ff2a2` (unchanged) |
| object / Core / Guard / example config | `56585906…`, `db59dfc9…`, `16ca775f…`, `d57660d2…` (unchanged) |

### 10.6 Status

Still **NOT RUN** on team1. Run-1's recorded result is unchanged and is not
restated here. Static evidence this pass: `bash -n` clean, `py_compile` clean,
`test_shell.sh` **78 checks**, `test_load_report.py` 16 tests/67 checks,
`test_verify.py` 11 tests/26 checks, `test_secret.py` 2 tests/6 checks,
`selftest.py` 4 checks — all pass. No SSH, VM, helper/binary execution, BPF load,
network, subagent or Git write was used.

## 11. nft baseline normalisation (run-2 finding, static only)

Run 2 (`docs/team1-guard-runtime-run2.md`) reported `production_nft_unchanged`
**FAIL** although the ruleset was structurally identical: only Docker chains'
runtime counters moved (`counter packets 683730 bytes 42075940` →
`683733 / 42076120`). Normalising those tokens made both snapshots identical
(156 lines, 0 residual diff). That FAIL is a harness artefact and is **not
re-scored or restated here**; run-2's table stands as observed.

### 11.1 Fix

`normalize_nft` (`lib.sh`) is applied to the raw `nft list ruleset` capture
**before** hashing, on both the baseline and the postflight snapshot:

| Aspect | Behaviour |
|---|---|
| rewritten | only the runtime expression `counter packets N bytes M` → `counter packets 0 bytes 0` |
| method | lexical character scan, **quote-aware** (tracks `"` with backslash escapes); no global regex on the line |
| preserved | tables, chains, `type`, `policy`, rule text, matches, actions, order, and every quoted `comment "…"` — including a comment whose text literally contains `counter packets 1 bytes 2` |
| audit | the raw `nft list ruleset` text stays in the private lab directory; only the normalised copy is hashed |
| comparison | baseline and postflight both hash `nft.normalized.txt`, with an explicit reason string so a PASS is not read as a raw match |
| unchanged | `iptables` normalisation (timestamp comments + chain counters; rule lines verbatim) and the load-phase 7-gate verdict (column 1, required gates) |

A structured `nft -j` snapshot is not collected today, so the quote-aware
lexical path is used rather than the JSON one.

### 11.2 Regression (RED → GREEN, synthetic nft grammar)

`test_shell.sh` gained 16 checks. RED first: `normalize_nft` did not exist, and
the non-vacuity assertions caught the empty-stream degenerate case.

| Case | Expected |
|---|---|
| same ruleset, different counters | **equal** |
| quoted comment containing `counter packets 1 bytes 2` | preserved verbatim |
| runtime counter expression | normalised to `counter packets 0 bytes 0` |
| tcp port / match change | different |
| chain `policy accept` → `drop` | different |
| action `jump DOCKER` → `jump OTHER` | different |
| rule order swap | different |
| change inside a quoted comment's counter text | different |
| `nft unavailable` sentinel | preserved |
| line count and table declaration | preserved (non-vacuity) |
| baseline hashes `nft.normalized.txt`; raw `nft.txt` kept | static assertions |
| `iptables` normalisation still wired | static assertion |

Verified additionally against a Docker-shaped synthetic ruleset
(`dnat to`, `masquerade`, `iifname != "docker0"`, counters adjacent to matches
and actions): counter-only edits hash equal; the normalised output keeps all 10
lines with quoted interface names intact.

### 11.3 Preserved

`load_report.py` `30267c2e…` (missing-report render fix), the helper protocol and
`guard-load-only/1` keys, the compile pin `56585906…`, and the approved load
phase sequencing (phase in column 1, 7 required gates) are unchanged. No product,
helper, kernel, Core, Cargo, bundle or FINAL tar file was edited.

### 11.4 Frozen hashes (this fix)

| Item | Value |
|---|---|
| `driver.sh` | `25aac76d1fee645f1141deeee80571c46b1522850274beb00a69a8d7dc49f801` (unchanged) |
| `lib.sh` | `6c0bbbeaf08be7c68a41c412e574ba7fc8f54f2469bee5040fe30247d6d91497` (was `425f5cb2…`) |
| `test_shell.sh` | `7896808ac3e80f4dff89c403ad6aefcfb95912436c31c016c0d50efea4fffa74` (was `7a7752e1…`) |
| `README.md` | `417096b0d273a6674b046f4e8fb239ce6e6c15623daa1f076ff9f9d386096fb3` (was `b6590f9c…`) |
| `load_report.py` | `30267c2e0f1fb9070a85edbcae93a9dd97ba986fba3c959df254b7cc35da730b` (unchanged) |
| helper artifact | `a611d897fd223d22dc773e225cb690a43c7428e71c4228e231af606c261ff2a2` (unchanged) |
| object / Core / Guard / example config | `56585906…`, `db59dfc9…`, `16ca775f…`, `d57660d2…` (unchanged) |

The driver and helper CLIs, and the report contract, are unchanged, so run-2's
command line stays valid; the helper's own logging revision is a separate
helper-owner change with its own forthcoming SHA, which the existing
`--load-helper-sha256` argument already accommodates (no new default, no
hardcoded guess).

### 11.5 Status

Still **NOT RUN** for the verifier, TCX chain, capture, byte integrity, preview,
ACK and `SIGKILL` detach. Run 2's recorded FAIL table is unchanged and is not
re-scored here. Static evidence this pass: `bash -n` clean, `py_compile` clean,
`test_shell.sh` **94 checks**, `test_load_report.py` 16 tests/67 checks,
`test_verify.py` 11 tests/26 checks, `test_secret.py` 2 tests/6 checks,
`selftest.py` 4 checks — all pass. No nft mutation, network, SSH, BPF, runtime,
local Hydra, binary execution, subagent or Git write was used.

## 12. nft manifest/lookup key fix (run-3 finding, static only)

Run 3 (`docs/team1-guard-runtime-run3.md`) confirmed the remaining nft defect is
a **key mismatch**, not the normaliser: both normalised snapshots were
byte-identical (`843395f2d7c6604c2248c3a5c2256b6c7ba5f989d68c43ecfff51fa8a9f38d4c`,
`diff` empty, 156 lines), yet `production_nft_unchanged` FAILed.

### 12.1 Root cause (exact)

| Site | Before | After |
|---|---|---|
| `capture_snapshot` digest list | hashed `iptables.normalized.txt nft.txt` (raw nft) | hashes exactly `snapshot_file_names` from `SNAPSHOT_FILES` |
| `compare_baseline` lookup | `grep "  nft.normalized.txt$"` (normalised nft) | iterates the same `SNAPSHOT_FILES` |

The lookup produced an empty `before`, so the gate always took the
`FAIL "digest changed"` branch: fail-closed but permanently unpasseable.
`iptables` was already correct (normalised name on both sides).

### 12.2 Fix

- One `SNAPSHOT_FILES` array (`<gate>:<file>`, 9 entries) in `lib.sh` is the only
  source of truth; both the manifest generation and the comparison read it, so a
  normalised file cannot be hashed under one name and looked up under another.
- A missing manifest entry is now an explicit `NOT RUN`
  ("digest entry missing from the snapshot manifest") with a non-zero return,
  instead of a silent fall-through comparison. `empty == empty` never matches.
- The normaliser (`normalize_nft`) and `normalize_iptables` are unchanged; raw
  `nft.txt` / `iptables.txt` are still written for audit and only normalised
  copies are hashed.
- `driver.sh` is unchanged (`25aac76d…`), so the run-2/run-3 command line stays
  valid.

### 12.3 Regression (RED → GREEN, production pipeline)

`test_shell.sh` gained 10 checks that stub the read-only collectors
(`nft`, `iptables-save`, `ss`, `bpftool`, `tc`, `pgrep` on `PATH`) and then call
the real `capture_snapshot` → `digests.txt` → `compare_baseline`:

| Case | Expected | RED (before fix) |
|---|---|---|
| counter-only nft difference | `PASS`, digest non-empty | FAIL, digest empty |
| manifest names `nft.normalized.txt` | present | absent |
| raw `nft.txt` retained / postflight normalised present | both | ok |
| real rule change | `FAIL` | ok |
| manifest entry deleted | `NOT RUN`, never PASS | (was generic FAIL) |
| `iptables.normalized.txt` key agreement | manifest + PASS | ok |

### 12.4 Preserved

`driver.sh` `25aac76d…` and the load-phase sequencing (phase in column 1, 7
required gates, 19 checks) are untouched; all 16 nft normaliser checks still
pass; `load_report.py` stays `30267c2e…`; helper protocol/report keys unchanged.

### 12.5 Frozen hashes (this fix)

| Item | Value |
|---|---|
| `lib.sh` | `6789dba4dc4a222b4975b08424c2e393355c3f1cee3ab6b1bd8d01c4d178f330` (was `6c0bbbea…`) |
| `test_shell.sh` | `27f6ba5d7f0f87298e8fed300847fe6e8e50b0dfe1568e0ec58d643e9f79025a` (was `7896808a…`) |
| `driver.sh` | `25aac76d1fee645f1141deeee80571c46b1522850274beb00a69a8d7dc49f801` (unchanged) |
| `load_report.py` | `30267c2e0f1fb9070a85edbcae93a9dd97ba986fba3c959df254b7cc35da730b` (unchanged) |
| helper v2 artifact | `b4e56d9703395a796062921eddcde8daeb97759c4f26808b81c53b5809222911` (run-3, unchanged) |
| object / Core / Guard / example config | `56585906…`, `db59dfc9…`, `16ca775f…`, `d57660d2…` (unchanged) |

### 12.6 Status

Run 1/2/3 statuses are unchanged and not restated. The verifier result remains
the run-3 **FAIL** (kernel owner fixing the object's stack-write bound); capture,
byte integrity, preview, ACK and `SIGKILL` detach remain **NOT RUN**. Static
evidence this pass: `bash -n` clean, `py_compile` clean, `test_shell.sh`
**104 checks**, `test_load_report.py` 16 tests/67 checks, `test_verify.py` 11
tests/26 checks, `test_secret.py` 2 tests/6 checks, `selftest.py` 4 checks — all
pass. No nft mutation, network, SSH, BPF, runtime, local Hydra, binary execution,
subagent or Git write; no Core/Guard/kernel/helper/FINAL bundle/Cargo change.
