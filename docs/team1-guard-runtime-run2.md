# team1 Guard runtime — run 2 (fresh operator, approved Aya load probe)

**Date:** 2026-12-04
**Author:** new operational worker (replacement for the cancelled operator session)
**Scope:** actually execute the approved Guard acceptance driver `--phase crash --keep-lab`
on team1. This document records **observed** facts only. It is written by this run's
operator and does not modify any earlier operator-owned runtime document.

**Run status:** EXECUTED on team1, exit code **1** (a gate FAILed). Load-only verifier gate
**FAIL**; every downstream gate **NOT RUN** by the driver's fail-closed sequencing. The run-1
loader blocker (libbpf refusing the legacy `maps` section) is **resolved**: the Aya loader now
creates all four maps. The new, first blocked step is the **kernel verifier rejecting both
programs**, and the verifier diagnostic is **not localisable with the approved helper** because
its verifier log is truncated at ~8 KiB. No PASS is claimed for the verifier, TCX chain, byte
integrity, preview, ACK or `SIGKILL` detach.

## Access path

| Item | Value |
|---|---|
| transport | direct pinned native SSH2 (`ssh2` 1.16.0) to `10.58.57.1:22`, user `root` |
| host key pin | `SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` (enforced, never disabled) |
| ready timeout | 10 000 ms, bounded; every exec bounded 25–320 s |
| credential | obtained in memory from the existing authenticated OpenCode session message store; never written to argv/env/files/logs and not reproduced here |
| MCP bridge | **not used** (the previously stalled `ssh_connect` bridge on `127.0.0.1:44411` was left closed; the cancelled operator session was not resumed) |

## Host baseline (observed before the run)

| Item | Observed |
|---|---|
| kernel | `Linux 6.8.0-149-generic x86_64` |
| distro | Ubuntu 24.04.2 LTS |
| GLIBC | 2.39 (`getconf GNU_LIBC_VERSION`) |
| bpftool | v7.4.0, libbpf v1.4 (inventory only; never a load) |
| address | `10.58.57.1/31` on `ens18` (team1 identity check) |
| production Core | PID 684, started Thu Nov 26 09:32:26 2026, `active` |
| production Proxy | PID 683, started Thu Nov 26 09:32:26 2026, `active` |
| production Guard | `inactive` (no Guard running before this lab) |
| production listener | `127.0.0.1:8080` only (hydra-core) |
| `/sys/fs/bpf` | empty (0 entries) |
| `10.213.77.0/30` | not present as a local route or address → free for the lab |
| lab netns | none (`ip netns list` empty) |

No lab process from the cancelled operator was running: no Guard/probe process, no
`10.213.77.x` interface, no lab netns, no extra listener.

## Approved inputs (re-verified on team1 after upload)

Uploaded over SFTP on the same pinned connection into a **fresh private root**
`/root/guard-team1-run2-20261204T162243Z-d327096a` (0700). 16 uploaded files were
SHA-256 verified **after** transfer and **before** any extraction or execution.

| Input | SHA-256 | Verified |
|---|---|---|
| `hydra-core-guard-candidate-FINAL-9127b193d699.tar.gz` | `9127b193d6996ff20bee51181f9246a781c215ef88c748312f4c6987147c8673` | match (12 154 350 B) |
| `bundle/bin/hydra-core` (extracted) | `db59dfc92724a09f6a7883f09141cc3ea83b487099e1c347eeeec0e9b0e0612a` | match |
| `bundle/bin/hydra-guard` (extracted) | `16ca775f1c53d211d95c835a7b57abe45fbda92ada3c8679707e6d0b92ca7503` | match |
| `bundle/config/guard.example.toml` (extracted) | `d57660d21a4776b8afdeedfc49fffa0ba98a424d5c0da0db170ac230737fcbea` | match |
| `guard-load-only` helper | `a611d897fd223d22dc773e225cb690a43c7428e71c4228e231af606c261ff2a2` | match (966 784 B) |
| embedded kernel object | `56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f` | match (171 008 B, single `EM_BPF`) |

Driver directory (whole directory copied; `driver.sh` resolves siblings from its own path):

| File | SHA-256 |
|---|---|
| `driver.sh` | `25aac76d1fee645f1141deeee80571c46b1522850274beb00a69a8d7dc49f801` |
| `lib.sh` | `425f5cb28865f045180791dafd535d01b5d181be34a8cef70c85739d0479bb74` |
| `load_only_inner.sh` | `b9c66a4c6f411bfe112775c7d9aabfd7fd141d08e4177130c9083b389c7c2e82` |
| `load_report.py` | `30267c2e0f1fb9070a85edbcae93a9dd97ba986fba3c959df254b7cc35da730b` |
| `test_load_report.py` | `61e7fb9eac879b8409b2b8eed7fb17df02650b56687f315c0aeb2e607056415b` |
| `test_shell.sh` | `7a7752e122c34541b850f44ca587cd00822cb1b29df6ce60101080fc6d5a6aaa` |
| `README.md` | `b6590f9c81649cd6ae37ddbbf33dd4995007f684d9333965cb36f4dc3d31dce0` |
| `bootstrap_user.py` | `6c7ef600a0135aee00898e79e4de3c947c7d64e82f6eaa6d380467e54c3d3ff2` |
| `embed_object.py` | `547ae5d5b45b1aea088659ae17548d4f29f9712955300046a723c2c2ab1a5eba` |
| `fixture.py` | `7a1b293204218743be42cd2efc9b393a2bbdf298e8d6cf46e8cb4b5b1c3b118e` |
| `selftest.py` | `ae87f1e2a0d05657d268dddb913da0db186077feb1e2f332c3655f279d45a806` |
| `test_secret.py` | `63b5e28c0a4adb70add9d63df3d94a29401dc78ac0218d453dd181fa26a234da` |
| `test_verify.py` | `3fdf459ae770469e213885741de65fb61ebba7c6259170cb3652de5a67b9986c` |
| `verify.py` | `891183241596ce16fd0b5121b1623ae62039ccc65a4be9bf9d7c7753cda8fa3f` |

`driver.sh`, `lib.sh`, `load_only_inner.sh`, `load_report.py` and `test_load_report.py` are the
hashes approved in `docs/guard-aya-load-probe-review.md` (sequencing delta + load_report render
delta), so the executed orchestration is the reviewed one. No source, binary, contract or bundle
file was edited on team1.

## Lab layout

```
/root/guard-team1-run2-20261204T162243Z-d327096a/      staging root (0700)
  artifact.tar.gz                                      approved release archive
  guard-team1-scope.txt                                0600 root:root, approved scope
  driver/                                              whole reviewed driver dir + helper
  stage/bundle/{bin,config,systemd}/                   extracted, hash-verified
/root/hydra-guard-team1-run2-20261204T162243Z-d327096a/  lab root (created by driver)
```

Scope file content (0600, `root:root`, under `/root/`):

```
scope=guard-team1
host=team1
address=10.58.57.1
operator=user-authorized-opencode-team1-guard
authorized=yes
```

## Command

```sh
HYDRA_GUARD_TEAM1_CONFIRM=yes timeout -k 10 280 systemd-run --scope --quiet \
  --unit=hydra-guard-team1-run2-<epoch> \
  -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
  <stage>/driver/driver.sh \
    --approved-scope <stage>/guard-team1-scope.txt \
    --lab-root /root/hydra-guard-team1-run2-20261204T162243Z-d327096a \
    --core-bin <stage>/stage/bundle/bin/hydra-core \
    --guard-bin <stage>/stage/bundle/bin/hydra-guard \
    --load-helper <stage>/driver/guard-load-only \
    --load-helper-sha256 a611d897fd223d22dc773e225cb690a43c7428e71c4228e231af606c261ff2a2 \
    --load-helper-glibc 2.34 \
    --phase crash --keep-lab
```

`--dry-run` with the identical arguments was executed first and created nothing; it confirmed
bounds `memory.max=2147483648 cpu.max=200000 100000`, team1 identity, approved scope, and all
approved hashes.

## Result

**Exit code 1. `PASS=29 FAIL=3 NOT_RUN=2 SKIP=0`.** Verdict: load-only FAILed, so the capture
chain, crash and mirror stages never started (correct fail-closed behaviour — the sequencing fix
approved in `docs/guard-aya-load-probe-review.md` works; a FAILed load cannot proceed to capture).

### Preflight — all PASS (13/13)

`glibc_2_39_or_newer` (2.39), `kernel_6_6_or_newer` (6.8.0-149), `bpftool_present` (v7.4.0),
`unshare_present`, `core_binary`, `guard_binary`, `guard_example_config`,
`load_helper_present`, `load_helper_binary` (pin matched), `load_helper_arch` (x86_64),
`load_helper_glibc` (2.34 ≤ 2.39), `lab_subnet_free`, `preflight_gate`.

### Load-only — the run-1 blocker is fixed, a new one appears

| Gate | Result | Evidence |
|---|---|---|
| `embedded_object_identity` | **PASS** | `56585906…c3967f`, 171 008 B, single `EM_BPF` |
| `load_report_protocol` | **PASS** | `protocol=guard-load-only/1 stage=program_load`, helper rc 1 agrees with report |
| `load_only_contract` | **PASS** | `attached=false pinned=false` |
| `loader_opens_both_programs` | **PASS** | **`aya maps_created=4`** — `EbpfLoader::load` parsed the object and created every map; libbpf's legacy-`maps` refusal is gone |
| `verifier_accepts_both_programs` | **FAIL** | `programs_loaded=0/2`; both programs `loaded=false` |
| `load_only_no_residual_programs` | **PASS** | guard programs before 0 / after 0 |
| `load_only_no_residual_maps` | **PASS** | maps before 1 / after 1 |
| `load_only_gate` | **FAIL** | `verdict=fail` |

Per-program error (identical for `guard_ingress` and `guard_egress`):

```
the BPF_PROG_LOAD syscall returned Permission denied (os error 13).
Verifier output: func#0 @0
func#1 @8
func#2 @663
func#3 @671
0: R1=ctx() R10=fp0
; #[classifier]
...
…[truncated]
```

- `EACCES` (13) is the kernel verifier's generic rejection code — this is a **real verifier
  rejection**, not a capability problem: the same process created 4 maps through the same
  syscall family, the process ran with full capabilities (`CapEff 000001ffffffffff`), the host
  supports BPF (systemd itself keeps 20 BPF programs loaded: 13 `sd_devices`, 3
  `sd_fw_ingress`, 3 `sd_fw_egress`, 1 `hid_tail_call`), `/sys/kernel/security/lockdown` is
  `[none]` and `unprivileged_bpf_disabled=2` does not affect a privileged root load.
- **The fatal verifier line is lost.** Each captured log is 8 205 bytes and ends with the
  kernel's `[truncated]` marker, so only the first ~60 instructions plus `mark_precise` traces
  are visible.
- Cause, verified statically against the exact crate versions the helper pins
  (`aya 0.16.0`, `aya-obj 0.6.0`):
  - the helper requests `VerifierLogLevel::VERBOSE | VerifierLogLevel::STATS`
    (`tests/operator/guard-load-only/src/backend.rs:41`), i.e. kernel log level 3 + stats;
  - `aya`'s `retry_with_verifier_logs` (`aya-0.16.0/src/sys/bpf.rs:1628-1655`) performs the
    first attempt with an empty log and **exactly one** retry with
    `MIN_LOG_BUF_SIZE = 10 KiB`, then stops retrying for any error other than `ENOSPC`.
  A level-3 log of a 731-instruction program exceeds 10 KiB long before the verifier reaches
  its verdict, so the failing instruction/message is cut off by construction.

### Determinism check (bounded, same pinned bytes)

The same hash-pinned helper (`a611d897…a2a2`) was run once directly (no `unshare -n`, 30 s
timeout, no attach, no pin, handles dropped at exit) against the same extracted object
(`56585906…c3967f`) to rule out the private-netns wrapper as the cause:

- identical result: `stage=program_load`, `maps_created=4`, both programs `loaded=false`,
  same `EACCES`/truncated log;
- `bpftool prog show` count 28 → 28 and `/sys/fs/bpf` 0 → 0 afterwards, i.e. nothing leaked.

Conclusion: the rejection is the kernel verifier itself, deterministic, independent of the
lab network namespace.

### Crash / postflight

- `sigkill_auto_detach` — **NOT RUN** (no live Guard process; the capture chain never started).
- `production_pids_unchanged`, `production_listeners_unchanged`,
  `production_bpf-progs_unchanged`, `production_bpf-links_unchanged`,
  `production_bpf-net_unchanged`, `production_qdisc_unchanged`,
  `production_mounts_unchanged`, `production_iptables_unchanged`,
  `no_stale_lab_mount`, `owned_resources_released` — **all PASS** (before/after digests
  byte-identical; see the digest table below).
- `production_nft_unchanged` — **FAIL, and it is a harness counter artefact, not a production
  change.** The raw `nft list ruleset` snapshot differs only in the Docker chains'
  packet/byte counters that advance with unrelated host traffic:

  ```
  < fib daddr type local counter packets 683730 bytes 42075940 jump DOCKER
  > fib daddr type local counter packets 683733 bytes 42076120 jump DOCKER
  ```

  Normalising every `counter packets N bytes M` token makes both snapshots **identical**
  (156 lines each, 0 residual diff lines, verified by re-comparing the saved files). So the nft
  *ruleset* — tables, chains, rule text, order — is unchanged; only volatile counters moved.
  `iptables` is already normalised by `lib.sh:213-220`; `nft` is not, which is the harness gap.

### Production state after the run (re-observed, not inferred)

| Item | Before | After |
|---|---|---|
| `hydra-core` | PID 684, started Thu Nov 26 09:32:26 2026, active | identical PID/start time, active |
| `hydra-proxy` | PID 683, started Thu Nov 26 09:32:26 2026, active | identical PID/start time, active |
| `hydra-guard` | inactive | inactive (never started) |
| listeners | `127.0.0.1:8080` only | identical (`pids.txt`/`listeners.txt` digests equal) |
| `/sys/fs/bpf` pins | 0 | 0 |
| bpf progs / links / net | snapshot digest | identical digest |
| qdisc, mounts, iptables(normalised) | snapshot digest | identical digest |
| nft ruleset | — | structurally identical (counters only) |
| lab netns / lab process / lab addr | none | none (`ip netns list` empty, no `10.213.77.x`, no lab PID) |

No production service was stopped, restarted, upgraded or reconfigured; no host address, route,
firewall, qdisc or BPF pin was created or changed; no production or game port was touched.

### Lab retention and evidence paths

`--keep-lab` was passed and the lab is preserved (no `--remove-lab`):

| Path | sha256 |
|---|---|
| `/root/hydra-guard-team1-run2-20261204T162243Z-d327096a/status.tsv` | `9463c1029650c7de79f1d951654d3f413fd63706d835c27757953f6eb4a8a747` |
| `…/logs/load-report.json` | `a5871663e2371c60ed0709bacc9a575486f2fa25bcc7700bde60dc29b5718432` |
| `…/logs/load-helper.rc` | `4355a46b19d348dc2f57c046f8ef63d4538ebb936000f3c9ee954a27460dd865` |
| `…/preflight/baseline/digests.txt` | `360e5690888639175e3923f9f4f7565f3ee1ba1331eb0e0b7a9c59ced62f0ee3` |
| `…/preflight/postflight/digests.txt` | `ead02c5cd6ce7ec5bf7a86c3af715c4c80c40e00a30453bf1762baa07838cc39` |
| staging root `/root/guard-team1-run2-20261204T162243Z-d327096a/run-console.log` | full driver console |

Lab marker `.hydra-guard-team1-lab` = `hydra-guard-team1-acceptance 2026-12-04T16:23:21Z
pid=1298745`. The earlier operator's run-1 lab
(`/root/hydra-guard-team1-20261204T121657Z-e33644bf`) and every earlier staging root were left
untouched.

## Gates actually executed vs. not executed

| Area | Status |
|---|---|
| preflight (identity, libc, kernel, binary/example/helper hashes, subnet, bounds) | **PASS** |
| Aya loader opens object + creates maps | **PASS** (`maps_created=4`) |
| kernel verifier accepts both programs | **FAIL** (`loaded=false` both, `EACCES`) |
| capture chain (netns/veth, fixture, Guard, Core, TCX, preview, ACK, bytes) | **NOT RUN** |
| `SIGKILL` detach / no BPF pin | **NOT RUN** |
| mirror stage | **NOT RUN** (not implemented in this driver) |
| mirror saturation, Core/Guard upgrade, separate-UID path | **NOT RUN** |

## First blocked step

`guard_ingress` and `guard_egress` are rejected by the kernel verifier on
`6.8.0-149-generic` with `EACCES`, and the approved load-only helper cannot show **why**:
its `VERBOSE|STATS` log level plus Aya's single 10 KiB log retry truncates the capture at
8 205 bytes before the verifier's failing-insn message.

Nothing was hot-patched and no approved artifact was modified. The two consequent options both
need a reviewed change, not an ad-hoc edit:

1. A reviewed revision of `tests/operator/guard-load-only` that either lowers the verifier log
   level (so the fatal line fits the 10 KiB retry budget) or issues the load through a
   large-log-buffer path, then re-run `--phase crash` unchanged; or
2. product-side analysis of the approved object (`56585906…`) against the 6.8 verifier, since a
   rejection here means the shipped `hydra-guard` would also fail to load this object on an
   Ubuntu 24.04/6.8 host.

Because the load-only gate FAILed, the TCX chain, capture, byte-integrity, preview, ACK and
`SIGKILL`-detach gates have **no result at all** — they are NOT RUN, not PASS and not FAIL.

