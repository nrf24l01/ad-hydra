# Guard team1 acceptance — staged driver (reviewable, NOT RUN)

**Date:** 2026-12-04 (F1/F2/F3 harness fix; pin refresh 2026-12-04 after kernel delta review #4)
**Status:** driver repaired after the independent review
(`docs/guard-team1-acceptance-review.md`), then repaired again for the run-4
F1/F2/F3 findings (`PROCCESS.md` §18 and
`docs/team1-guard-runtime-run5.md`), and frozen for the next independent review. **Not executed** on the build host or team1. No SSH, no
network, no Git write, no subagent, no Guard process, no capture fixture, no
eBPF load/attach.
**Scope:** `tests/operator/guard-team1/**`, `tests/operator/guard-load-only/**`
(pin only) and this document. No approved product source, Cargo manifest/lock,
wire contract, bundle, Core unit, or mirror subtree was edited.

## 2026-12-05 TEST-pin refresh — consolidated UDP + stale-epoch Guard (supersedes the capture-fixes Guard pin only)

The reviewed UDP datagram-boundary fix (`flows/table.rs`, `flows/tests.rs`) and
the reviewed Guard stale-epoch fix (`grpc/telemetry.rs`, `grpc/tests.rs`) are
built into one new kernel-feature Guard for the **Team1 TCP/UDP crash
validation**. This is an **approved bounded-validation TEST artifact**, **not a
production release**; production release remains **BLOCKED** on TB-02b runtime.
The prior `capture-fixes` section below is preserved as historical identity.

| Item | Current TEST value |
|---|---|
| kernel Guard binary | `6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd` (6 075 760 B, GLIBC 2.34) |
| embedded kernel object | `013e95e4…` (182 368 B) — byte-for-byte identical to the promoted object; unchanged |
| reviewed sources | `flows/table.rs` `b9ebb8ea…`, `flows/tests.rs` `1e83624b…`, `grpc/telemetry.rs` `89dd4723…`, `grpc/tests.rs` `d00d3e3e…` |
| Core binary | `89f41a8c…` (unchanged, byte-identical copy) |
| test binary | `1a02740d…` (unchanged; wire tests compiled, NOT RUN) |
| load helper | `6c1d94da…` (unchanged v4) |
| example config | `705c8eda…` (unchanged) |
| staged TEST artifact root | `$HOME/.guard-build/artifact/udp-epoch-20261205/` (`bin/`, `config/`, `guard-load-only/`) |

The Guard pin is an approved bounded-validation test artifact; it is **not** a
release pin. Staging it for the Team1 test must not be read as production
release approval. Run-7 facts are preserved unchanged: TCP `62/62` PASS, UDP
`61 PASS / 1 FAIL` (`decoded_preview_and_coverage`), acceptance `ok:false`. The
new Guard has **no runtime evidence**: TCP/UDP on the new Guard are **NOT RUN**,
and TB-02b restart/upgrade remains **NOT RUN**.

| Harness file | SHA-256 (working tree) |
|---|---|
| `driver.sh` | `aca77f84c1658ce093e8c2e004ca928ee68ebe291b9f0e80d5b5872b0ff1eb29` |
| `README.md` | `9251bc5c5e0f43ccd2b91a39c09f0d1572bc091577728247427bf7c2a3151f63` |

All other harness files are unchanged from the capture-fixes table below.

## 2026-12-05 pin refresh — capture fixes consolidated (supersedes the 2026-12-04 pins below)

> Historical after the UDP+stale-epoch TEST-pin refresh above. Retained for the
> run-6/run-7 capture-fixes identity (Guard `4438e6f0…`); not current for the
> Team1 crash validation.

The kernel egress fix (delta review #5 **APPROVE_COMPONENT_FOR_LOAD_TEST**) and
the Core F-A identity fix (independent review **APPROVE**) are consolidated into
one staged artifact tree. This section is the capture-fixes acceptance identity
(historical after the TEST-pin refresh above); the 2026-12-04 tables below are
preserved as the historical run-4/run-6 identity and must not be used for a new
run.

| Item | Current value |
|---|---|
| reviewed kernel object | `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410` (182 368 B), approved **for a bounded load test only** |
| kernel Guard binary | `4438e6f0e9835f8c61fe57c8a070b0b0e6bb81f1c0c22451d76512e9664e556f` (6 075 872 B), embeds that object byte-for-byte |
| Core binary | `89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd` (23 741 976 B, GLIBC 2.39) |
| test binary (four wire tests compiled, NOT RUN) | `1a02740d1a7b7e278f469ab02266b1ed30b84cfed8676b7a2d5dbc0295e43bed` (484 423 872 B, GLIBC 2.39) |
| load helper | `guard-load-only-v4-6c1d94da3b30`, `6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2` (967 560 B), GLIBC 2.34, x86_64 |
| example config | `705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33` (4 498 B) |
| staged artifact root | `$HOME/.guard-build/artifact/capture-fixes-20261205/` (`bin/`, `config/`, `guard-load-only/`, `testbin/`) |

Static checks for this refresh (non-network, no runtime): probe **19** tests
(RED 18/1 before the pin refresh, GREEN after), probe fmt/clippy clean, kernel
host tests **43/0**, ABI **19/0**, `test_shell.sh` **166** checks,
case-config **15**, verify **18**, load-report **16/67**, secret **2**, selftest
**4**, embedded object extract + `cmp` identical, `check-ebpf-b3.py` /
`check-ebpf-copy.py` pass.

**Historical, not current:** object `ff02c40c…` (172 408 B, valid for run 4,
superseded and **not** verifier-rejected), Guard `7c49999e…`, helper v3
`7e2214ba…`, Core `0ab8fcb2…`, config `d57660d2…`. The verifier-rejected
`56585906…` and the earlier `673fcf7b…`/`ffd0ba2a…`/`732a71ce…` remain DO NOT
LOAD. Run 6 results are unchanged (TCP 60 PASS / 2 FAIL, UDP NOT RUN); the new
artifacts have **no runtime evidence**.

**Historical pins (2026-12-04, after kernel delta review #4 — superseded by the 2026-12-05 section above):**

| Item | Value |
|---|---|
| reviewed kernel object | `ff02c40cd75917720ccc6d08aa2ccb334282710d837f7dc439357a8349fcc94d` (172 408 B), approved **for a bounded load test only** |
| load-test Guard binary | `7c49999eb4d9a1618e3be4ebd0684139b00af78d4ce1614d9318111cb314c286` (6 058 800 B), embeds that object byte-for-byte |
| load helper | `guard-load-only-v3-7e2214ba67c6`, `7e2214ba67c64e6744d2bd040f0b3199ab69b55ea44a848bcdaadc7d3895e7b4` (967 064 B), GLIBC 2.34, x86_64 |
| Core binary | `db59dfc92724a09f6a7883f09141cc3ea83b487099e1c347eeeec0e9b0e0612a` (unchanged) |
| example config | `d57660d21a4776b8afdeedfc49fffa0ba98a424d5c0da0db170ac230737fcbea` (unchanged) |

**Harness file pins (working tree, 2026-12-05 capture-fixes refresh; no Git commit):**

| File | SHA-256 |
|---|---|
| `driver.sh` | `1af60c064dd268f072d981ffd1ca9f4525796c0f7bbb190e48ae6634faaf40ba` |
| `lib.sh` | `8a624be73ecd7a46f7b9dd8b1f12c31f96334a5b82f14f662f778024b7c159c9` |
| `case_config.py` | `355e778e69f791e74c7f895307bc4b6c8ec7a029b643a714240a889f3025c379` |
| `test_case_config.py` | `bc4e79b8ef018123f7b1b4f04a0c1e184774992f70c283cf54b4b9fa3dc66feb` |
| `verify.py` | `159a88e127cf238e492539302323322e8d894313a6b530e0cad8893ad6980be3` |
| `fixture.py` | `61b12150b97ae095ee9d2d120cbb32d7d499a7794e4fa6733d4fc1210669333e` |
| `test_verify.py` | `5648467d8c2c165ddb10bb628148cf4685884f1e706fe90f2ab6b761048d8d57` |
| `test_shell.sh` | `14b92a1c7a46f442e6710d4f57dafaf7c3df9f7b5a372593cd7866196d625af2` |
| `load_report.py` | `30267c2e0f1fb9070a85edbcae93a9dd97ba986fba3c959df254b7cc35da730b` |
| `test_load_report.py` | `fc351bd612f265971018afc942fc1031a7a00d771caef366c1ee6cbb7303f034` |
| `README.md` | `f3036a2cde0ac990c685aaf5a92d8be876613444f6748a1774c3763f058cf280` |

Re-run `sha256sum` on the staged copies before relying on these: the harness is
untracked, so the identity is the working-tree content, not a Git commit. The
kernel object, Guard/Core binaries and example config pins are unchanged.

**Superseded harness identities (historical).** The round-0 F1/F2/F3 values,
replaced by the review-round-1 fix, were: `driver.sh` `a5f47936…f14bd8`,
`lib.sh` `5e346a16…94f8918`, `case_config.py` `b131786b…99c40926`,
`test_case_config.py` `d3d64ac8…10cd64a7`, `test_shell.sh`
`75502136…4468adb3`, `README.md` `e1c37186…8a167650`. Only the table above is
current; `PROCCESS.md` §9/§18.1 records the same distinction.

The FINAL tarball `hydra-core-guard-candidate-FINAL-9127b193d699.tar.gz` is
**obsolete** for this gate: its `bin/hydra-guard` (`16ca775f…`) embeds the
rejected `56585906…` object. Superseded helper builds v1 (`a611d897…`) and v2
(`b4e56d97…`) are historical only.

`--phase crash --transport tcp|udp` is the first green deliverable, run once
per transport; `--phase all` also records the pending mirror stage, so it exits
`3` by design until that stage exists. Both case reports are required.

## 1. Files

| Path | Role |
|---|---|
| `tests/operator/guard-team1/driver.sh` | staged orchestrator and phase gating |
| `tests/operator/guard-team1/lib.sh` | identity, bounds, baseline, PID-reuse-checked cleanup, `/run/netns` ownership, status |
| `tests/operator/guard-team1/case_config.py` | per-case single-service renderer, one-service self-check, both-case acceptance |
| `tests/operator/guard-team1/test_case_config.py` | pure case-plan/one-service/acceptance tests (run-4 two-service RED fixture) |
| `tests/operator/guard-team1/load_only_inner.sh` | runs the hash-checked Aya helper inside `unshare -n`; no mount, no bpffs, no pin, no attach |
| `tests/operator/guard-team1/embed_object.py` | static embedded-object extraction and SHA-256 |
| `tests/operator/guard-team1/fixture.py` | bounded synthetic TCP/UDP fixture |
| `tests/operator/guard-team1/bootstrap_user.py` | pty-based lab admin creation with echo disabled |
| `tests/operator/guard-team1/verify.py` | DB, decoded-API, and fixture-log gates |
| `tests/operator/guard-team1/selftest.py` | pure unit checks |
| `tests/operator/guard-team1/test_shell.sh` | pure shell tests (I2/I3/scope/remove-lab, iptables/nft normalisation, load-stage classification, no bpftool load, **F3 netns mount ownership/private namespace**, F1 case config) |
| `tests/operator/guard-team1/load_report.py` | pure helper-report protocol parser/evaluator + static ELF/GLIBC screens |
| `tests/operator/guard-team1/test_load_report.py` | pure protocol tests (success, parse failure, loader failure, verifier failure, contract) |
| `tests/operator/guard-team1/test_verify.py` | pure decoded-API/fixture gate tests (per-case TCP/UDP, `service_id` scope, foreign/missing service, out-of-scope) |
| `tests/operator/guard-team1/test_secret.py` | pure pty echo/secret tests |
| `tests/operator/guard-team1/README.md` | operator usage and review focus |

## 2. Requirement → gate mapping

| Requirement | Gate(s) | Evidence |
|---|---|---|
| Observe GLIBC ≥ 2.39, never guess | `glibc_2_39_or_newer` | `getconf GNU_LIBC_VERSION` parsed; FAIL below 2.39 |
| Kernel ≥ 6.6 for TCX | `kernel_6_6_or_newer` | `uname -r` parsed |
| Approved binaries | `core_binary`, `guard_binary` | exact SHA-256 vs release manifest |
| Fixed example config | `guard_example_config` | exact SHA-256 `d57660d2…` |
| Fail closed before any execution | `preflight_gate` | any FAIL/unproven prerequisite blocks every phase |
| Baseline production PIDs/listeners/NAT/BPF/qdisc/mounts | `production_*_unchanged` | before/after digests; unavailable tool = NOT RUN |
| iptables baseline is time-stable | `production_iptables_unchanged` | normalised text (timestamp comments + chain counters discarded; rules/policy/order preserved) |
| nft baseline is time-stable | `production_nft_unchanged` | normalised text (only the runtime `counter packets N bytes M` expression; quote-aware, so comments survive) |
| Snapshot manifest and lookup cannot drift | `SNAPSHOT_FILES` in `lib.sh` | one `<gate>:<file>` list drives both digest generation and comparison; a missing entry is `NOT RUN`, never `empty == empty` |
| Load failure is classified by stage | `load_report_protocol` | typed report stage; a loader/object failure is FAIL + verifier NOT RUN, never a claimed verifier/kernel rejection |
| Fresh private lab, no overwrite | refusal + marker | `mkdir` fails if the root exists; marker checked on removal |
| Load-only first, product loader | `embedded_object_identity`, `loader_opens_both_programs`, `verifier_accepts_both_programs` | static extract + test-only Aya 0.16 `guard-load-only` helper in a private netns; no `bpftool` load, no mount/pin/attach |
| Helper identity proven before execution | `load_helper_present`, `load_helper_binary`, `load_helper_arch`, `load_helper_glibc` | exact approved SHA-256 `7e2214ba…5e7b4` (required on the CLI), same arch, GLIBC 2.34 screen |
| No load-phase residue | `load_only_no_residual_programs`, `load_only_no_residual_maps` | host-global BPF program/map counts before/after the helper |
| Isolated `10.213.77.0/30` only | `lab_subnet_free`, `isolated_netns` | route/addr conflict check; two private netns + veth |
| Real Guard config path | `guard_config_check` | `hydra-guard --config … --check` (no socket, no attach) |
| No host address/route/firewall/qdisc/prod changes | postflight gates + cleanup | only `ip netns exec` qdisc changes on the isolated veth |
| Nothing mounted or pinned | `no_stale_lab_mount`, `production_mounts_unchanged`, `no_bpf_pin_created` | the load phase mounts nothing; `/sys/fs/bpf` unchanged. `production_mounts_unchanged` is measured **inside the private mount namespace**, so host mount invariance is structural (nothing is mounted on the host), and the operator records an independent host before/after digest (`docs/team1-guard-runtime-run5.md` §5) |
| Derive/validate real Core uid | `core_uid_matches_allowed` | `/proc/<core-pid>/status` Uid equals `allowed_core_uid`; never assumes 995 |
| Private UDS, Core in host, Guard in netns | `guard_socket_ready`, `core_api_ready` | `0600` UDS on the shared filesystem; transient loopback lab listener |
| Bounded resources | `check_bounds` refusal | `memory.max ≤ 2 GiB`, `cpu.max` quota ≤ 200% |
| No wildcard kill; PID reuse safe | `owned_resources_released` + `test_shell.sh` | every signal re-checks start time and executable; mismatch refuses |
| Approved scope file is trusted | refusal | regular, non-symlink, root-owned, no group/world bits, under `/root` |
| Synthetic fixtures only | `fixture.py` | deterministic formula; no observed production secret |
| One-service case per transport | `case_config.py`, `guard_config_single_service`, `case_transport` | exactly one Guard/Core service per case; TCP then UDP sequentially; the run-4 two-service config is rejected before Guard starts |
| Both protocols still exercised | `case_transport`, `case_config.py acceptance` | a TCP-only or UDP-only report is **not** acceptance; both case status files are required |
| TCP binary + preview matrix | `decoded_preview_and_coverage` (TCP case) | exact `body_bytes_seen` 127/128/129/200 both directions, preview `min(len,128)`, truthful truncation, no full stream claim |
| UDP 0/4 + preview matrix | `decoded_preview_and_coverage` (UDP case) | exact `body_bytes_seen` 0/4/127/128/129/200 both directions, preview bound, truthful coverage, distinct zero-byte flow |
| Decoded rows belong to the case service | `service_scope`, `expected_services_present` | every returned flow/message `service_id` is in the expected set; a foreign or missing service fails; the flows fetch stays unfiltered |
| Original service bytes unchanged | `fixture_round_trip` | client send SHA-256 == server receive SHA-256; echo matched; zero-byte required only for UDP |
| Source completeness ≠ full stream | `decoded_preview_and_coverage` | complete ≤128, `partial` >128; no full TCP stream claim |
| Real Core persisted rows | `core_persisted_rows`, `core_capture_source_and_ack` | `traffic_*_zstd` rows for the case service, `capture_source` guard epoch with a non-empty producer `instance_id`, `capture_ack` watermark |
| Commit before ACK | `core_capture_source_and_ack` | durable ACK watermark advances only with committed rows; wire ordering is enforced by the consumer, the driver verifies the durable result |
| TCX chain survives observation | `tcx_chain_out_of_scope_{ingress,egress}`, `tcx_chain_{ingress,egress}_in_scope` | isolated `clsact` packet counter advances in both directions |
| Out-of-scope not recorded | `no_out_of_scope_capture` (inside `decoded_preview_and_coverage`) | no flow for port 21999 and no marker in any preview, even when a row carries the expected service id |
| Capture after counter removal | `capture_after_counter_removal` | stabilised case-service baseline, then new rows after `clsact` deletion |
| Private mount namespace | `mount_namespace_private` | re-exec under `unshare --mount --propagation private`; refuses a non-private/shared mount namespace before any `ip netns add` |
| `/run/netns` ownership | `netns_mount_owned` **or** `netns_mount_preexisting`, `netns_dir_cleanup` | exactly one truthful branch: `owned` only for a mount this driver created, `preexisting` for an inherited mount (never unmounted, identity re-verified); baseline captured first; foreign/changed state fails closed |
| Acceptance is not a manual gate list | `case_config.py acceptance --phase crash` | every required gate must be present exactly once, under its own phase, with `PASS`; missing/duplicate/mis-phased/non-PASS rows, empty or truncated reports and duplicate transports are rejected; both transports required |
| SIGKILL auto-detach, no pin | `tcx_attachment_baseline`, `sigkill_auto_detach`, `no_bpf_pin_created` | both program ids inside the netns before/after; host `/sys/fs/bpf` digest |
| Core survives Guard crash | `core_survives_guard_crash` | recorded Core PID still alive |
| Mirror extended stage | `mirror_off_on_metadata_archive_collector` | **NOT RUN** (explicit) |
| Truthful status | `status.tsv`, exit code | skipped/unknown = `NOT RUN`; exit 3, never 0 |
| Load gates sequencing | `load_only_gate`, `load_only_prerequisite` | `phase_verdict` reads column 1 (phase) + column 3 (result) and requires every gate present; a failed/unproven/unrecorded load never dispatches capture |

## 3. Static validation performed (2026-12-04 pass — current counts are in the 2026-12-05 section above)

| Check | Result |
|---|---|
| `bash -n driver.sh lib.sh load_only_inner.sh test_shell.sh` | **pass** |
| static ELF read of `hydra-guard` (`load_report.py arch` / `max-glibc`) | `x86_64`, `GLIBC_2.34` |
| `python3 -m py_compile *.py` | **pass** |
| `bash test_shell.sh` | **pass, 164 checks** (I2 fail-closed, I3 identity, scope perms, remove-lab, iptables **and nft** normalisation, load-stage classification, no bpftool load, residual checks, **load sequencing from the real status TSV**, **snapshot manifest↔lookup pipeline**, **artifact pin consistency**, **F3 netns mount ownership/private namespace**, **F1 case config**, **I2 ownership branches**, **I3 doc honesty**) |
| `python3 test_case_config.py` | **pass, 15 tests** (case plan, TCP/UDP render, run-4 two-service rejection, foreign service/port, Core mismatch, both-case acceptance, **required-gate contract vs driver source**, **sparse/truncated/empty/duplicate-conflicting report rejection**, **ownership-branch aggregation**) |
| `python3 test_load_report.py` | **pass, 16 tests / 67 checks** (protocol, parse failure, loader/verifier stages, contract, real helper fixtures) |
| `python3 test_verify.py` | **pass, 18 tests** (per-case TCP/UDP, service scope, foreign/missing service, out-of-scope, epoch, fixture transport) |
| `python3 test_secret.py` | **pass, 2 tests** (pty echo, no print/write) |
| `python3 selftest.py` | **pass, 4 checks** |
| `embed_object.py list` on the load-test Guard | **exactly one** `EM_BPF` object, size **172408**, SHA-256 **`ff02c40c…`**, offset 488390 |
| `guard-load-only` unit tests | **18 passed** (17 protocol/flow + the pin tripwire) |
| Actual VM runtime | **NOT RUN** |

The extractor was validated against the loose load-test Guard build
(`$HOME/.guard-build/artifact/guard-kernel-loadtest-7c49999eb4d9/hydra-guard`,
`7c49999e…`); the extracted bytes are byte-identical to
`target/generated/hydra-ebpf/guard-ebpf.o` (`cmp` clean). That is a static read,
not execution.

## 4. What is NOT RUN and why

- **team1 runtime** — the operator has not authorized execution of this driver.
  `getconf GNU_LIBC_VERSION` on team1 is still **unobserved**; the preflight
  reports it and refuses below 2.39. The corrected F1/F2/F3 harness is
  **NOT RUN**; no TCP or UDP case has been executed with it.
- **load-only verifier** — the helper artifact is now **READY** and its report
  protocol has been confirmed against the helper source and its six emitted
  fixtures (see `docs/guard-team1-acceptance-review-response.md` §9). The gate
  itself still requires the operator run; until then `loader_opens_both_programs`
  and `verifier_accepts_both_programs` remain **NOT RUN**.
- **TCX attach/capture, byte integrity, saturation/loss** — needs the VM run.
- **SIGKILL detach** — needs a live Guard attachment first.
- **Mirror stage** — collector/archive/slow/full/disable-while-active are not
  implemented in this driver. The gate is `NOT RUN`, not PASS.
- **Root workspace build / wire codegen** — integration owner.
- **Production `0660`/separate-uid path** — the lab runs Core and Guard as the
  same uid with a `0600` socket and the derived `allowed_core_uid`. It does not
  prove the production socket-group path; the repacked bundle Core unit now
  carries `SupplementaryGroups=hydra-guard` (P1 fixed by the integration owner),
  but this driver does not exercise it.

## 5. Handoff state

- `config/guard.example.toml` is fixed (P2/P3) at
  `d57660d21a4776b8afdeedfc49fffa0ba98a424d5c0da0db170ac230737fcbea`.
  The repacked bundle matches this hash; the driver's `guard_example_config`
  gate verifies it.
- The reviewed kernel object is `ff02c40c…` (172 408 B), approved by kernel delta
  review #4 for a **bounded load test only**. The driver pins it in the generated
  Guard config and verifies the embedded bytes. Superseded objects
  `673fcf7b…`, `ffd0ba2a…`, `732a71ce…` and the verifier-rejected `56585906…`
  must not load; `test_shell.sh` fails if any of them is pinned again.
- The load-test Guard binary is a loose build
  (`$HOME/.guard-build/artifact/guard-kernel-loadtest-7c49999eb4d9/hydra-guard`,
  `7c49999e…`), not the FINAL tarball's Guard. The tarball remains obsolete for
  this gate until the release owner rebuilds and repacks it.
- No production source, Cargo/lock, wire, bundle, Core unit, or mirror subtree
  was edited by this driver work.

## 6. Review instructions

1. Read `tests/operator/guard-team1/README.md` for the operator contract.
2. Run the static checks in §3. Do not run `driver.sh` on the build host.
3. Review refusal paths: wrong VM, missing/insecure scope file, unbounded
   cgroup, existing lab root, missing binary, occupied subnet.
4. Review the fail-closed preflight: a FAIL or unproven prerequisite never
   executes a phase.
5. Review cleanup: every signal is preceded by a PID start-time and executable
   check; there is no wildcard.
6. Review the load-only containment: `unshare -n` only — a private **network**
   namespace with a throwaway netns — and **no** mount, no bpffs, no pin and no
   attach (`load_only_inner.sh` creates maps and loads both programs, then drops
   them). The host mount table and `/sys/fs/bpf` stay unchanged because nothing
   is mounted or pinned; a `SIGKILL` of the driver therefore cannot leave a
   mount or a link behind.
7. Review the TCX chain assertions: out-of-scope advances the classic counter in
   both directions with no Core row; in-scope advances with rows; counter removal
   still captures.
8. Review the status semantics: `NOT RUN` is not PASS; exit 3 is not success.
9. Review secret handling: no password or JWT key in argv/env/logs/artifacts.
10. Review the two-case contract: `--transport` is required for the capture
    phases, each case renders exactly one service in both desired snapshots, and
    `case_config.py acceptance --phase crash` requires both a TCP and a UDP
    report **and** every required gate present exactly once with `PASS` (a
    sparse, truncated, duplicated or mis-phased report is rejected; the mirror
    stage and the conditional baseline row are not required).
11. Review `verify.py api --service`: every returned flow/message `service_id`
    must be in the expected set; a foreign or missing service fails; the flows
    fetch stays unfiltered so out-of-scope rows remain visible.
12. Review F3: the driver re-execs under `unshare --mount --propagation private`
    before any `ip netns add`, refuses a non-private/shared namespace, and only
    unmounts an empty tmpfs `/run/netns` it created after the ownership checks.
    Exactly one ownership gate is recorded: `netns_mount_owned` for a mount this
    driver created, `netns_mount_preexisting` for an inherited one (never
    unmounted; identity re-verified at cleanup). There is no `umount -l` and no
    `rm -rf` of a system directory.
13. Review the mount-measurement scope: `production_mounts_unchanged` is captured
    inside the private mount namespace, so host mount invariance is **structural**
    and the operator records an independent host before/after digest
    (`docs/team1-guard-runtime-run5.md` §5). No document claims the driver
    measured the host.

After independent review, the operator may run the `systemd-run` command in the
README on team1 with the approved scope file. This document does not authorize
that run.
