# Team1 Guard runtime run 8 — Guard `6f835ffa…`: TCP 62/62 PASS, UDP 62/62 PASS, acceptance `ok:true`

**Date:** 2026-12-05
**Status:** **EXECUTED.** TCP `--phase crash --transport tcp` **PASS 62/62**; UDP
`--phase crash --transport udp` **PASS 62/62**; machine acceptance over both
reports **`ok: true`** (exit 0). No retry, no gate weakening, no source/pin/config
change, no build, no repack.
**Authorization:** standing explicit user authorization for **Team1 only**
(`10.58.57.1`, vmid721). No other host; nothing local. Credentials are not
recorded in this file or any artifact.
**Inputs:** `/tmp/opencode/udp-epoch-integration-review-20261205/report.md`
(**APPROVE** for this bounded TCP/UDP crash validation, M1–M9 deferred, runtime
NOT RUN), the integration record
`/tmp/opencode/udp-epoch-guard-integration-20261205/{report.md,artifact-manifest.json}`,
and the current harness contract.

## 1. Artifact identity (copy-only, re-hashed both ends)

| Item | SHA-256 | Size | GLIBC |
|---|---|---|---|
| Guard (new TEST pin) | `6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd` | 6 075 760 | 2.34 |
| Core | `89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd` | 23 741 976 | 2.39 |
| test binary | `1a02740d1a7b7e278f469ab02266b1ed30b84cfed8676b7a2d5dbc0295e43bed` | 484 423 872 | 2.39 |
| probe v4 | `6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2` | 967 560 | 2.34 |
| config | `705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33` | 4 498 | — |
| kernel object (embedded) | `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410` | 182 368 | — |

`embed_object.py list` on the staged Guard reports exactly one `EM_BPF` object at
offset **495 225**, 182 368 B, sha `013e95e4…`; the config pin equals it.

**Review M2 handled:** the driver's `DEFAULT_CORE_BIN` still points at the
`capture-fixes-20261205` tree, so every artifact byte was staged into one fresh
tree and **all paths were passed explicitly** (`--core-bin`, `--guard-bin`,
`--load-helper`, `--load-helper-sha256`). Nothing relied on a driver default or a
build-host path. Fresh stage `/root/team1-run8-20261205-74464eb9`, copy-only, no
VM build (the 484 MB test binary was transferred zstd-compressed and re-hashed).

Team1 preflight: `team-1`, uid 0, `10.58.57.1/31`, kernel `6.8.0-149-generic`,
**GLIBC 2.39**, writable temp, 8.3 GB free, ~2.8 GB RAM available, scope file
`/root/guard-team1-scope.txt` `0600 root:root`. Stage static: `bash -n` ×4,
`py_compile`, crash contract 62 rows.

## 2. TCP: PASS 62/62

Lab `/root/hydra-guard-team1-20261205T131131Z-03c212cc`, driver exit 0, ≈8.5 s.
All 62 rows present once under their own phase, single ownership branch
(`netns_mount_owned` id 857 tmpfs), no FAIL/NOT RUN/duplicate. The cumulative
crash phase re-ran the load-only gates and PASS (`013e95e4…`, 2/2 programs).

Data: 20 messages (10 direction 1 + 10 direction 2), 10 flows, 20 events,
lengths 127/128/129/200/200 per direction per run, preview 128 cap with truthful
truncation, `complete_for_scope`/`partial` per message.
`capture_source.instance_id = "guard-team1-03c212cc"` (equal to the Guard's
advertised id); spool `durable_seq 40` = ACK 40; no loss. Crash gates:
`tcx_attachment_baseline` ids 413/414, `sigkill_auto_detach` (`net_seen 1→0`), no
pin, Core survived. **Identical to run 7 — no regression.**

## 3. UDP: PASS 62/62

Lab `/root/hydra-guard-team1-20261205T131207Z-973d3d91`, driver exit 0, ≈7.8 s,
same 62-row contract. The run-7 failure is fixed: `udp_len_127/128/129/200` now
**PASS** alongside `udp_len_0/4`, `udp_preview_bound` and `udp_zero_flow_distinct`.

Measured: **24 messages** (12 per direction), lengths
`{0:4, 4:4, 127:4, 128:4, 129:4, 200:4}` (each length × 2 directions × 2 runs),
**3 flows** (zero-byte dedicated-source-port flow + the two in-scope runs),
`body_bytes_seen` equal to the exact sent length for all 24, preview `min(len,128)`,
truncation only for 129/200, coverage `partial` **per message** (no flow-wide
complete claim), `entire_parse` false. Identity
`capture_source.instance_id = "guard-team1-973d3d91"` = Guard `last-good`;
spool `durable_seq 27` = `acked_floor 27` = Core ACK **27**; `holes_complete`;
no loss rows. Fixture: all six lengths echoed exactly, out-of-scope 21999 echoed
and never captured.

**Prediction vs actual, stated honestly.** The prediction was *24 messages /
3 flows / 27 events*. Messages (24) and flows (3) match; the **27 durable/spool
records** match at durable/ACK level (**3 `flow_opened` + 24 message
observations**), while `traffic_messages_zstd` holds **24** rows and the persisted
`traffic_events_zstd` table holds **19** rows (**3 `flow_opened` + 16
`capture_terminal`**). The 24 message observations are **16 final + 8 partial**;
only final states write a lifecycle marker, so the 8 messages lacking a terminal
row are exactly the 8 **partial-coverage** datagrams (129 ×4, 200 ×4) — a
`partial` state is not a producer terminal state, and the message row is retained
with its coverage detail. No loss: every message row exists with the correct
length, ACK equals durable, `capture_loss` empty. The historical "27 events"
prediction means *27 durable/semantic records*, not a SQL event-row count.

*Correction 2026-12-05:* an earlier revision said "27 = 3 `flow_opened` + 24
`capture_terminal`", mislabelling the 24 message observations as terminal rows.
Corrected after the independent evidence audit
(`/tmp/opencode/run8-evidence-audit-20261205/report.md`) and re-proved from the
preserved lab DB by read-only row export
(`/tmp/opencode/run8-accounting-correction-20261205/report.md`). No gate,
artifact or pass/fail result changed.

Kernel counters were **not** collected this run (optional; it would have required
repeating the case solely for the counter). Run-7's validated sampler measured
`payload_read_failed 0`, `preview_truncated 8` (4/run), `scope_matched 24` on the
same kernel object — prior context only, not a run-8 result.

## 4. Acceptance (machine-checked, no override)

```sh
python3 driver/case_config.py acceptance --phase crash \
  --status <tcp>/status.tsv --status <udp>/status.tsv
```

`ok: true`, exit 0: both reports 62 rows with `problems: []`,
`required_gates_present` / `required_gates_pass` / `both_cases_green` true, one
ownership branch each, `no_duplicate_cases` true.

## 5. Host invariance and cleanup

Independent host measurement before/after **each** case: host `/proc/self/mounts`
digest `8e303ff6…c685c` unchanged every time (`diff` empty); `/run/netns` mount
absent throughout; `ip netns list` empty; BPF 28 programs / 1 map
(`hid_jmp_table`) / 1 link / 0 `guard_*` / 0 pins; qdisc digest unchanged;
production `hydra-core` 684 and `hydra-proxy` 683 unchanged, no `hydra-guard`;
listeners 31; iptables `dc7db177…` and nft `843395f2…` identical after
independent normalisation; no lab route. Every driver run reported
`owned_resources_released`, `netns_dir_cleanup`, `no_bpf_pin_created`,
`no_stale_lab_mount` PASS. The only residue was the empty `/run/netns` directory
(driver removes its own mount, leaves the directory by design); removed with
`rmdir` (rc 0). Final digest equals baseline. Stage and both labs preserved; all
prior labs/stages untouched.

## 6. Deferred review minors (recorded, not fixed)

M1 stale `post/git-diff-tracked.patch` (live diff `5d7b83eb…`, not `eb5316c8…`);
M2 "consolidated" tree vs the driver Core default / load-report fixture path
(mitigated here by explicit paths and full staging); M3 residual "current" labels
in historical sections; M4 help text calls the Guard SHA default a release hash;
M5 report wording on `EMBEDDED_SHA256`; M6 toolchain 1.100.0 vs pinned 1.99.0;
M7 `__pycache__` hygiene; M8 stale-epoch approval scope vs the crash gate; M9
`test_shell.sh` does not bind the pin to the staged artifact. UDP/epoch P2–P7
also remain deferred.

## 7. Not run / not claimed

**NOT RUN:** TB-02b restart/upgrade (`guard_restart_same_epoch`,
`guard_restart_new_epoch`, `guard_restart_new_epoch_empty_spool`, `core_restart`,
`upgrade_in_place`), the concurrently written `guard-lifecycle` harness (not
reviewed, not executed), mirroring runtime stage, saturation/loss, distinct-UID
socket path, Core+Proxy and mixed three-process smoke, resource/soak
measurements, production readiness. The new Guard **contains** the stale-epoch
fix, but the crash phase performs SIGKILL detach with no restart, so **no
stale-epoch or restart-recovery behaviour is exercised or claimed**. This is a
bounded capture/crash slice — **not** whole-product completion and **not** a
production release approval. The obsolete FINAL tarball was neither used nor
repacked.

## 8. Next exact task

TB-02b restart/upgrade runtime gate — a separate task needing the reviewed
lifecycle harness (currently being written by another agent, not reviewed or run
here) and its own operator authorization. Mirroring, saturation/loss,
distinct-UID, optional Core+Proxy/mixed smoke, resource measurements and the
production release decision remain pending.

Evidence: `/tmp/opencode/team1-runtime-run8-20261205-74464eb9/report.md`.