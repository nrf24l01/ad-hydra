# Team1 Guard runtime run 7 — integrated capture fixes: load-only PASS, wire 4/4, TCP PASS, UDP FAIL

**Date:** 2026-12-05
**Status:** **EXECUTED.** Phase 1 (`--phase load-only`, object `013e95e4…`, probe v4)
**PASS 33/33**. Phase 2 (four UDS wire tests on `1a02740d…`) **PASS 4/4**.
Phase 3 TCP (`--phase crash --transport tcp`) **PASS 62/62**. Phase 3 UDP
(`--phase crash --transport udp`) **FAIL 61/1/0**. Machine acceptance over both
reports is **`ok: false`** (UDP `decoded_preview_and_coverage`). No retry, no
gate weakening, no source/pin/config change.
**Authorization:** standing explicit user authorization for **Team1 only**
(`10.58.57.1`, vmid721). No other host was contacted; nothing ran locally.
Credentials are not recorded in this file or any artifact.
**Inputs:** `/tmp/opencode/capture-fixes-integration-review-20261205/report.md`
(**APPROVE** for exactly this bounded sequence), the integration package
`/tmp/opencode/capture-fixes-integration-20261205/{report.md,artifact-manifest.json}`,
the current harness README, `docs/guard-team1-acceptance.md` (2026-12-05 pins) and
the run-5 contract.

## 1. Exact artifact identity (copy-only, re-hashed both ends)

| Item | SHA-256 | Size | GLIBC |
|---|---|---|---|
| kernel object | `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410` | 182 368 | — |
| Guard | `4438e6f0e9835f8c61fe57c8a070b0b0e6bb81f1c0c22451d76512e9664e556f` | 6 075 872 | 2.34 |
| Core | `89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd` | 23 741 976 | 2.39 |
| test binary | `1a02740d1a7b7e278f469ab02266b1ed30b84cfed8676b7a2d5dbc0295e43bed` | 484 423 872 | 2.39 |
| probe v4 | `6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2` | 967 560 | 2.34 |
| example config | `705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33` | 4 498 | — |

Fresh unique stage `/root/team1-run7-20261205-447f1307` (copy-only; the 484 MB
test binary was transferred zstd-compressed and re-hashed). No VM build (no Rust
toolchain). Team1 preflight: `team-1`, uid 0, `10.58.57.1/31`, kernel
`6.8.0-149-generic`, **GLIBC 2.39**, writable temp, 8.8 GB free, ~2.8 GB RAM
available. Static: `bash -n` ×4, `py_compile`, one embedded `EM_BPF` object
`013e95e4…` (182 368 B, offset 495278), crash contract = **62 rows**.

## 2. Phase 1 — `--phase load-only`: PASS

Lab `/root/hydra-guard-team1-20261205T121622Z-6a6f6a39`, driver exit 0,
`PASS=33 FAIL=0 NOT_RUN=0`. Object identity `013e95e4…`, `guard-load-only/1`
`stage=ok`, `attached=false`, `pinned=false`, `maps_created=4`, and
**`verifier_accepts_both_programs` 2/2** — the first verifier PASS for the new
object. No residual programs/maps; all nine `production_*_unchanged`,
`netns_dir_cleanup` and `no_stale_lab_mount` PASS. Helper stderr empty.

## 3. Phase 2 — four UDS wire tests: PASS 4/4

`1a02740d…` under `systemd-run --scope` (`MemoryMax=2G MemorySwapMax=0
CPUQuota=200%`) + `timeout -k 10 300`, `TMPDIR=/tmp/run7w` (short, avoiding the
`sun_path` trap). Each filter reported `1 passed; … 508 filtered out`:

- `guard_capture_session_ingests_guard_telemetry`
- `guard_capture_session_waits_when_spool_unavailable`
- `guard_capture_session_resumes_at_the_committed_epoch_and_cursor`
- `proxy_client::session::tests::proxy_capture_session_still_streams_proxy_telemetry`

The fresh-ingest and resume tests assert `capture_source.instance_id ==
"guard-wire-test"`, so the **persisted Guard instance identity is now proven at
the wire layer** as well as in the capture chain. UDS temp dirs cleaned.

## 4. Phase 3a — TCP: PASS 62/62

Lab `/root/hydra-guard-team1-20261205T121758Z-78eacef6`, driver exit 0. Both
historical blockers are fixed and measured:

- **F-A:** `capture_source.instance_id = "guard-team1-78eacef6"` (non-empty,
  equal to the Guard's advertised `last-good.json` id); ACK watermark 40;
  `no_capture_loss` true.
- **F-B:** 20 messages, **10 ClientToServer + 10 ServerToClient** (5 per
  direction per client run), byte-exact lengths, preview capped at 128 with
  truthful truncation, `complete_for_scope`/`partial` coverage correct.
- Spool `durable_seq 40` = ACK 40 = DB 40 records (20 events + 10 flows +
  20 messages) — exactly the pre-run prediction (40 vs the old 30). Crash gates
  (`tcx_attachment_baseline` ids 401/402, `sigkill_auto_detach`, no pin, Core
  survived) all PASS.

Kernel counters (read-only BPF map sampler): `payload_read_failed` **0**
(previously 0→10), `preview_truncated` 12 (**6 per client run**, previously 3 —
both directions now captured), `reserve_failed` 0.

## 5. Phase 3b — UDP: FAIL 61/1/0

Lab `/root/hydra-guard-team1-20261205T121908Z-2dd36e8f`, driver exit 1.
Failing gate: **`decoded_preview_and_coverage`** —
`udp_len_127/128/129/200` false (`udp_len_0`, `udp_len_4`, preview bound, zero-flow
distinctness, service scope, fixture identity, no out-of-scope capture all true).

Measured facts (root cause **not** established):

| Observation | Value |
|---|---|
| Client sent / server received (fixture logs) | 0, 4, 127, 128, 129, 200 — all six echoed exactly; round trip PASS |
| Core persisted | 16 messages (8 per direction), lengths **0, 4, 123, 1** per direction per run |
| Expected | 6 lengths per direction per run (24 total) |
| Identity / ACK | `guard-team1-2dd36e8f`, ACK 19 — identity correct for UDP too |
| `capture_loss` rows | none (`no_capture_loss` true) |
| Kernel `scope_matched` | 24 (12 per run = 6 lengths × 2 directions) |
| Kernel `payload_read_failed` | **0** |
| Kernel `preview_truncated` | 8 (4 per run = the 129/200 lengths in both directions) |
| Kernel `reserve_failed` | 0 |
| TCX directions | `tcx_ingress` prog 407, `tcx_egress` prog 408 |

The kernel matched and submitted both directions for every datagram and no
payload read failed, yet Core stored only four of six lengths per direction with
two wrong lengths (123, 1). That is a **UDP-specific record length/count
discrepancy**, distinct from the fixed TCP egress linearisation bug. Candidate
directions only (none verified): UDP datagram boundaries under GSO/GRO-coalesced
skbs, and UDP payload-length/offset computation.

## 6. Acceptance (machine-checked, no override)

```sh
python3 driver/case_config.py acceptance --phase crash \
  --status <tcp>/status.tsv --status <udp>/status.tsv
```

`ok: false`, exit 1: both reports have the full 62-row contract
(`required_gates_present: true`), TCP problems `[]`, UDP problems
`["gate decoded_preview_and_coverage is FAIL"]`, `both_cases_green: false`.
Acceptance is **NOT ACCEPTED**.

## 7. Host invariance and cleanup

Measured independently before/after each phase: host `/proc/self/mounts` digest
`8e303ff6…c685c` unchanged every time (`diff` empty); `/run/netns` mount absent
throughout; `ip netns list` empty; BPF 28 programs / 1 map (`hid_jmp_table`) /
1 link / 0 `guard_*` / 0 pins; qdisc digest unchanged; production `hydra-core`
684 and `hydra-proxy` 683 unchanged with no `hydra-guard`; listeners 31;
iptables `dc7db177…` and nft `843395f2…` identical after independent
normalisation. The driver's `production_*_unchanged` gates are its private-NS
view and are quoted only as such.

Cleanup: the driver released every owned PID and netns and kept its labs; the
only residue was the empty `/run/netns` directory (driver removes its own mount
and leaves the directory by design) — removed with `rmdir` (rc 0). `/tmp/run7w`
removed. Final mount digest equals baseline. Stage and three labs preserved.

## 8. Deferred review minors (recorded, not fixed)

M-1 stale `test_case_config.py` hash in `evidence/harness-new-sha256.txt`; M-2
contradictory "new pin MISSING" line in `final-identity-consistency.txt`; M-3
`manifest.sha256` not listed in the inventory; M-4 harness `README.md` has no
Phase-A wire-test/`testbin` handoff (confirmed absent); M-5 `docs/HANDOFF.md`
"current data plane" wording; M-6 `test_shell.sh` does not assert the exact Guard
pin. None affects a pin, artifact, gate or result.

## 9. Not run / not claimed

**NOT RUN:** Guard stale-epoch / restart recovery (no recovery claim), mirroring
runtime stage, saturation/loss, upgrade in place, distinct-UID socket path,
Core+Proxy and mixed three-process smoke, production readiness. This is a bounded
capture/crash slice, not whole-product completion or release approval. The
obsolete FINAL tarball remains obsolete and was neither used nor repacked.

## 10. Next exact task

A separate root-cause task for the **UDP record length/count discrepancy**
(Guard/kernel UDP capture: datagram boundaries vs GSO/GRO-coalesced skbs and the
payload-length/offset computation), with no gate weakening and no kernel/pin
change until the cause is established; then re-run the two-case contract on a
fresh stage. Evidence: `/tmp/opencode/team1-runtime-run7-20261205-447f1307/report.md`.