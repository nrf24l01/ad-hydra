# Team1 Guard runtime run 6 — Core↔Guard ingest fix: wire tests PASS, TCP case 2 gates FAIL

**Date:** 2026-12-05
**Status:** **EXECUTED.** Phase A (four UDS wire tests) **PASS 4/4**. Phase B
TCP case **FAIL — 60 PASS / 2 FAIL / 0 NOT RUN**; UDP **NOT RUN**; acceptance
`ok: false`. No code, pin, config or harness change was made; no retry, no gate
weakening.
**Authorization:** the standing explicit user authorization for **Team1 only**
(`10.58.57.1`, vmid721). It does not lift the local-runtime restriction and does
not authorize any other host; gateway/team2/forcad were not contacted. Credentials
are not recorded here or in any artifact.
**Inputs:** new Core `0ab8fcb2…` (23 733 912 B), clean wire test binary
`04c90f6e…` (483 761 976 B), unchanged Guard `7c49999e…`, object `ff02c40c…`,
helper `7e2214ba…`, config `d57660d2…`.
**History:** run 5 (`docs/team1-guard-runtime-run5.md`) remains the authoritative
previous runtime record: load-only/attach/SIGKILL green, Core ingest empty.

## 1. Harness and artifact identity

Fresh stage `/root/team1-run6-20261205-139a32f3` (0700); the run-5 stage was not
reused. Every staged file was SHA-256 re-verified on the VM against the working
tree. `driver.sh` (`9acaa538…`) and `README.md` (`da105dd9…`) differ from run 5
**only** in the Core pin (`db59dfc9…` → `0ab8fcb2…`). The superseded test binary
`1b1e6759…` and the old Core `db59dfc9…` were not staged or used.

| Artifact | SHA-256 | Size | GLIBC |
|---|---|---|---|
| Core release | `0ab8fcb256ec8aa1ec0a01b309aa353d82219fb4fe8e20ddbc05ef272d2e9250` | 23 733 912 | 2.39 |
| Wire test binary (clean) | `04c90f6ea139e58e7a5b15c12f68f3f289005c58163bfdc2a0589bbdecbdaac9` | 483 761 976 | 2.39 |
| Guard (load-test) | `7c49999eb4d9a1618e3be4ebd0684139b00af78d4ce1614d9318111cb314c286` | 6 058 800 | — |
| Helper v3 | `7e2214ba67c64e6744d2bd040f0b3199ab69b55ea44a848bcdaadc7d3895e7b4` | 967 064 | 2.34 |
| Example config | `d57660d21a4776b8afdeedfc49fffa0ba98a424d5c0da0db170ac230737fcbea` | 4 442 | — |
| Embedded object | `ff02c40cd75917720ccc6d08aa2ccb334282710d837f7dc439357a8349fcc94d` | 172 408 | — |

Copy-only staging: the 483 MB binary was transferred zstd-compressed and
re-hashed to `04c90f6e…` on the VM; **no build on the VM** (no Rust toolchain).
Host `getconf GNU_LIBC_VERSION` = 2.39; temp dir and disk/memory were checked
before transfer (2 vCPU, ~2.8 GiB available, 9.3 G free).

## 2. Phase A — four UDS wire tests: PASS 4/4

Run on the approved clean binary under `systemd-run --scope` with
`MemoryMax=2G MemorySwapMax=0 CPUQuota=200%` and `timeout -k 10 300`, in a
dedicated temp dir. No root/BPF/netns/network was required.

| Filter (`--exact`) | Result |
|---|---|
| `…session_tests::guard_capture_session_ingests_guard_telemetry` | ok, 1 passed |
| `…session_tests::guard_capture_session_resumes_at_the_committed_epoch_and_cursor` | ok, 1 passed |
| `…session_tests::guard_capture_session_waits_when_spool_unavailable` | ok, 1 passed |
| `…proxy_client::session::tests::proxy_capture_session_still_streams_proxy_telemetry` | ok, 1 passed |

Regression groups on the same binary: `proxy_client::capture::tests` 59 passed,
`guard_client::session::tests` 2 passed,
`proxy_readiness_requires_the_durable_protocol_version` 1,
`the_proxy_session_stamps_proxy_source` 1.

**S1 — operator setup error (recorded).** A first attempt used a 44-char `TMPDIR`;
`$TMPDIR/hydra-guard-capture-<uuid>/guard.sock` exceeded `sun_path` (108 B) and
`UnixListener::bind` panicked (`path must be shorter than SUN_LEN`,
`session_tests.rs:217`). That is an environment error, not a test result. Re-run
with a 10-char `TMPDIR`, same binary/filters/scope → all four PASS. UDS temp dirs
and the leftover from the failed attempt were cleaned.

## 3. Phase B — TCP case: FAIL at two gates

Cumulative `--phase crash --transport tcp --keep-lab`, lab
`/root/hydra-guard-team1-20261204T224335Z-6eb89148`, driver exit 1, ≈8.5 s,
bounds `memory.max=2147483648 cpu.max=200000 100000`. **60 PASS / 2 FAIL / 0 NOT RUN.**

**The transport fix works.** The run-5 ingest blockers are gone:
`core_persisted_rows` **PASS** (10 messages / 10 flows / 20 events),
`capture_after_counter_removal` **PASS** (5 → 10), ACK **30**, a `guard` source
row present, no capture loss. Kernel path still green: verifier 2/2, TCX attach
ids 366/367, `sigkill_auto_detach` (`net_seen 1→0`), no pin, Core survived,
byte-exact `fixture_round_trip`.

**F-A — `core_capture_source_and_ack`.** `guard_capture_source_present` is false
because the `capture_source` row has `instance_id = ""`. `verify.py` requires a
non-empty `instance_id`; Core's Guard session is `CaptureSource::guard("")`
(`apps/hydra-core/src/infrastructure/guard_client/session.rs:48`, asserted empty
at `:123`). ACK advanced (30), rows exist and there is no loss, so this is a
**verifier↔product contract mismatch**, not an ingest failure. Decision needed:
carry the Guard `instance_id` into `capture_source` (it is on the reconcile
status path, `guard_client/reconcile.rs:345`), or accept `backend_kind`+`epoch`
as the guard identity in the verifier.

**F-B — `decoded_preview_and_coverage`.** `tcp_binary_direction` is false: all 10
stored messages are `direction: 1` (ClientToServer, `message_id <flow>:1:0`); no
ServerToClient message exists. This is not a Core drop — the Guard spool reached
`durable_seq 30` / `resolved_through 30` / `acked_floor 30` / `holes_complete`,
Core ACKed 30 and the DB holds exactly 30 records (20 flow events + 10 messages).
The missing direction is absent at the producer. The egress path did carry
traffic (isolated clsact egress counter 2 → 22), so the cause is on the **Guard
capture side** (eBPF egress emission or userspace normalize/flow emission) and is
**not established** by this run; `ScopeIndex::match_packet` does have a
ServerToClient branch (`config/scope.rs:205-220`), so the exact reason needs a
dedicated Guard-side investigation.

## 4. Acceptance (machine-checked, no override)

`case_config.py acceptance --phase crash --status <tcp-lab>/status.tsv` →
`ok: false`, exit 1, `required_gates_present: true` (62 rows),
`required_gates_pass: false` naming `core_capture_source_and_ack` and
`decoded_preview_and_coverage`, `tcp_case_present: true`,
`udp_case_present: false`. UDP was **NOT RUN** per the stop rule; acceptance is
**NOT ACCEPTED**.

## 5. Host invariance (independent, after the case)

Host `/proc/self/mounts` digest `8e303ff6…c685c` before and after (`diff`
empty); `/run/netns` mount absent throughout and the empty directory the driver
leaves was removed by the operator so the host matches the pre-run baseline;
`ip netns list` empty; BPF 28/1/1/0 unchanged; qdisc digest unchanged;
production `hydra-core` 684 and `hydra-proxy` 683 unchanged, no `hydra-guard`;
listeners 31; iptables `dc7db177…` and nft `843395f2…` rule sets byte-identical
after independent re-normalisation (raw digests differ only in counters, and equal
the run-5 rule identity). Owned PIDs and netns released; lab preserved.

## 6. Not run / not claimed

Mirroring runtime stage, saturation/loss, upgrade in place, distinct-UID socket
path, Core+Proxy / mixed three-process smoke, production readiness. The Guard
stale-epoch asymmetry (M8) remains a separate pending item; nothing here claims
restart recovery. This is a bounded capture/crash slice, not whole-product
completion.

## 7. Next exact task

A separate adjudication/root-cause task covering **F-A** (guard `capture_source`
identity contract) and **F-B** (Guard ServerToClient capture emission), with no
change to the kernel object, pins or the acceptance contract; then re-run this
exact two-case contract on a fresh stage. Evidence:
`/tmp/opencode/team1-runtime-run6-20261205-139a32f3/report.md`.
