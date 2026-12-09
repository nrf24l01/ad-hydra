# team1 Guard runtime — run 3 (verifier-only diagnostic with probe v2)

**Date:** 2026-12-04
**Author:** operational worker (run-2/run-3 operator)
**Scope:** execute the **approved** V2 logging probe on team1 to obtain the fatal kernel
verifier reason that run 2 lost. Verifier-only: `--phase load-only`. No capture, no crash
gate, no product change.

**Run status:** EXECUTED. Driver exit **1**. The diagnostic **succeeded in its purpose** —
the fatal verifier line was captured for both programs. The underlying load still FAILs, so
this is **not** a PASS for Guard and not a runtime acceptance result.

Approval reference: `docs/guard-aya-load-probe-review.md` §"Diagnostic probe v2 (bounded
verifier log)" — **APPROVE_V2_FOR_TEAM1_DIAGNOSTIC**.

## Access path

| Item | Value |
|---|---|
| transport | direct pinned native SSH2 (`ssh2` 1.16.0) → `10.58.57.1:22`, user `root` |
| host key pin | `SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` (enforced, never disabled) |
| timeouts | readyTimeout 10 s; each exec 15–200 s; connection closed on every path |
| credential | retrieved in memory from the existing authenticated OpenCode session; never in argv/env/files/logs; not reproduced here |
| MCP bridge | **not used**; the stalled `127.0.0.1:44411` bridge stayed closed and the cancelled session was not resumed |

## Approved inputs (re-verified on team1 before execution)

Observed host: `Linux 6.8.0-149-generic`, GLIBC **2.39**, hostname `team-1`.

New helper and updated harness were uploaded to a **fresh** root
`/root/guard-team1-diag3-20261204T164211Z-6a32a2ba` (0700). **All 18 files were SHA-256
verified on the VM after transfer and before any execution.**

| Input | SHA-256 | Verified |
|---|---|---|
| `guard-load-only-v2-b4e56d970339` | `b4e56d9703395a796062921eddcde8daeb97759c4f26808b81c53b5809222911` | match, 967 064 B, GLIBC 2.34 |
| `driver.sh` | `25aac76d1fee645f1141deeee80571c46b1522850274beb00a69a8d7dc49f801` | match |
| `lib.sh` (nft-normalisation) | `6c0bbbeaf08be7c68a41c412e574ba7fc8f54f2469bee5040fe30247d6d91497` | match |
| `load_report.py` | `30267c2e0f1fb9070a85edbcae93a9dd97ba986fba3c959df254b7cc35da730b` | match |
| `hydra-core` | `db59dfc92724a09f6a7883f09141cc3ea83b487099e1c347eeeec0e9b0e0612a` | match (retained bundle copied, not re-uploaded) |
| `hydra-guard` | `16ca775f1c53d211d95c835a7b57abe45fbda92ada3c8679707e6d0b92ca7503` | match |
| `guard.example.toml` | `d57660d21a4776b8afdeedfc49fffa0ba98a424d5c0da0db170ac230737fcbea` | match |
| embedded object | `56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f` | match, 171 008 B, unchanged |

The FINAL archive `9127b193d6996ff20bee51181f9246a781c215ef88c748312f4c6987147c8673`
(12 154 350 B) was **not** re-transferred: the run-2 staging bundle was copied from
`/root/guard-team1-run2-…/stage/bundle` and its three members re-hashed on the VM to the
approved values above. V2 source manifest (`source-manifest-v2-b4e56d970339.txt`) matches the
six repo source files byte-for-byte, confirmed locally before staging.

## Command

```sh
HYDRA_GUARD_TEAM1_CONFIRM=yes timeout -k 10 175 systemd-run --scope --quiet \
  --unit=hydra-guard-team1-diag3-<epoch> \
  -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
  <stage>/driver/driver.sh \
    --approved-scope <stage>/guard-team1-scope.txt \
    --lab-root /root/hydra-guard-team1-diag3-20261204T164211Z-6a32a2ba \
    --core-bin <stage>/stage/bundle/bin/hydra-core \
    --guard-bin <stage>/stage/bundle/bin/hydra-guard \
    --load-helper <stage>/driver/guard-load-only-v2 \
    --load-helper-sha256 b4e56d9703395a796062921eddcde8daeb97759c4f26808b81c53b5809222911 \
    --load-helper-glibc 2.34 \
    --phase load-only --keep-lab
```

Scope file: private `0600 root:root` under `/root/`, content
`scope=guard-team1 / host=team1 / address=10.58.57.1 / operator=user-authorized-opencode-team1-guard / authorized=yes`.
Bounds proven by the driver: `memory.max=2147483648 cpu.max=200000 100000`. Subnet
`10.213.77.0/30` re-checked free immediately before the run.

## Result — the fatal verifier reason (this is the deliverable)

**Exit 1, `PASS=29 FAIL=3 NOT_RUN=0 SKIP=0`.**

Report: `protocol=guard-load-only/1`, `stage=program_load`, `maps_created=4`,
`attached=false`, `pinned=false`, `object_sha256 == expected_sha256 == 56585906…c3967f`.
Helper rc = 1, consistent with the report.

The V2 bound worked: the helper received the **whole** log and kept the tail —
**436 244 bytes** total for ingress, **425 899 bytes** for egress, tail-limited to 8 192 bytes
with an explicit `[truncated <total> bytes; showing tail, limit 8192]` marker.

### `guard_ingress` — exact fatal lines

```
678: (73) *(u8 *)(r5 +0) = r0
invalid write to stack R5 off=0 size=1
processed 7511 insns (limit 1000000) max_states_per_insn 19 total_states 242 peak_states 137 mark_read 78
```

### `guard_egress` — exact fatal lines

```
678: (73) *(u8 *)(r5 +0) = r0
invalid write to stack R5 off=0 size=1
processed 7401 insns (limit 1000000) max_states_per_insn 19 total_states 236 peak_states 131 mark_read 73
```

Both programs fail on the **same instruction, same reason, same register** — a genuine
out-of-bounds stack write, not a capability, policy or loader problem.

### Preceding context and register/offset evidence

The fatal access is the last iteration of a byte-by-byte copy loop in **frame2** (callee
subprogram `#2 @663`). The verifier walks the loop and the destination register marches
upward one byte per iteration until it leaves the slot:

```
673: (bf) r5 = r1                     ; R1=fp[1]-136 R5_w=fp[1]-136
674: (0f) r5 += r4                    ; R4_w=136 R5_w=fp[1]0
675: (bf) r0 = r2                     ; R0_w=fp[1]-288 R2=fp[1]-288
676: (0f) r0 += r4                    ; R0_w=fp[1]-152 R4_w=136
677: (71) r0 = *(u8 *)(r0 +0)         ; R0_w=scalar(... 0xff)
678: (73) *(u8 *)(r5 +0) = r0         ; <-- rejected here
invalid write to stack R5 off=0 size=1
```

Earlier iterations are accepted and show the same shape with `R5_w=fp[1]-7 … fp[1]-1`; the
failing iteration is the one where `r4` reaches **136** so `r5 = fp[1]-136 + 136 = fp[1]+0`,
i.e. `off=0`, which is outside the callee's stack slot. The loop's exit test is

```
680: (2d) if r3 > r4 goto pc-8        ; R3=scalar(smin=umin=smin32=umin32=137,
                                      ;   smax=umax=smax32=umax32=0xffff,var_off=(0x0; 0xffff))
```

so the verifier's range for the copy length `r3` is **`[137, 65535]`** — it does **not** know
the count is bounded by the destination size. The destination buffer starts at `fp[1]-136`
and is therefore 136 bytes, so any length above 136 is provably out of bounds.

### Source correspondence (read-only analysis, nothing edited)

The loop is the preview copy in
`ebpf/hydra-ebpf/src/classify.rs:404-410` (`build_event`):

```rust
let captured = captured_len
    .min(MAX_CAPTURE_BYTES)
    .min(usize::from(packet.payload_len));
let mut index = 0;
while index < captured {
    if let (Some(slot), Some(byte)) = (event.bytes.get_mut(index), payload.get(index)) {
        *slot = *byte;
    }
    index += 1;
}
```

`event.bytes` is `[u8; MAX_CAPTURE_BYTES]` with `MAX_CAPTURE_BYTES = 128`
(`crates/hydra-ebpf-common/src/lib.rs:105`). The verifier's observed upper bound of
`0xffff` (= `u16::MAX`) is exactly `usize::from(packet.payload_len)`, i.e. the
`.min(MAX_CAPTURE_BYTES)` clamp is **not preserved** in the range the verifier reasons with,
and the loop is emitted bottom-tested (write → increment → compare), so it can execute one
past the bound. Result: the kernel correctly rejects a would-be out-of-bounds stack write.

**This is a real defect in the shipped object `56585906…`.** It is not a lab artefact: the
same object is embedded in the approved `hydra-guard` binary, so `hydra-guard` cannot load
its classifier on this 6.8 kernel either. Had the verifier accepted it, the loop would be a
kernel-side stack out-of-bounds write. No hot-patch, rebuild or object change was made — that
needs a reviewed source change, which is outside this diagnostic's authority.

## Gate table

| Gate | Result | Note |
|---|---|---|
| preflight (13 checks) | **PASS** | incl. `load_helper_binary` = V2 pin, `load_helper_glibc` 2.34 ≤ 2.39, `lab_subnet_free` |
| `embedded_object_identity` | **PASS** | `56585906…`, 171 008 B |
| `load_report_protocol` | **PASS** | `guard-load-only/1`, rc agrees with report |
| `load_only_contract` | **PASS** | `attached=false pinned=false` |
| `loader_opens_both_programs` | **PASS** | `aya maps_created=4` |
| `verifier_accepts_both_programs` | **FAIL** | `0/2` — fatal line captured (above) |
| `load_only_no_residual_programs` / `_maps` | **PASS** | 0 / 0; map count 1 → 1 |
| `load_only_gate` | **FAIL** | fail-closed |
| `owned_resources_released` | **PASS** | |
| `production_pids/listeners/iptables/bpf-progs/bpf-links/bpf-net/qdisc/mounts_unchanged` | **PASS** | digests identical |
| `production_nft_unchanged` | **FAIL** | **harness bug, see below — the ruleset is unchanged** |
| `no_stale_lab_mount` | **PASS** | |

### `production_nft_unchanged` FAIL is a harness defect, not a production change

Proof the production nft ruleset is untouched — the **normalised** snapshots are byte-identical:

```
843395f2d7c6604c2248c3a5c2256b6c7ba5f989d68c43ecfff51fa8a9f38d4c  preflight/baseline/nft.normalized.txt
843395f2d7c6604c2248c3a5c2256b6c7ba5f989d68c43ecfff51fa8a9f38d4c  preflight/postflight/nft.normalized.txt
diff → identical
```

The raw files differ in 32 lines, every one a Docker chain counter advancing with unrelated
host traffic (e.g. `counter packets 155 bytes 9300` → `counter packets 163 bytes 9780`).

The gate FAILs because `lib.sh` is internally inconsistent after the nft-normalisation delta:

- `capture_snapshot` writes the digest list hashing **`nft.txt`** (raw):
  `sha256sum … iptables.normalized.txt nft.txt …` (`lib.sh:433-434`);
- `compare_baseline` looks up **`nft.normalized.txt`** (`lib.sh:459`) and reads
  `grep "  nft.normalized.txt$" digests.txt`, which never matches.

Observed directly on the VM: the lookup yields an empty string, so `before` is empty and the
gate takes the `FAIL "digest changed"` branch **unconditionally**, whatever the host state.
It is fail-closed (it can never falsely PASS) but it also can never PASS. `iptables` is
correct because its digest entry does name the normalised file. This is a one-line harness
fix for a future reviewed revision; **no file was edited during this run**, and the review's
claim that the normalised file is hashed on both snapshots is inaccurate in that one detail.

## Determinism / provenance

- Run 2 (helper v1 `a611d897…`, `VERBOSE|STATS`) → same instruction rejected, reason lost.
- Run 3 (helper v2 `b4e56d97…`, `DEBUG`) → same instruction, **reason recovered**.
- Object bytes identical in both runs (`56585906…`), same kernel, same errno class.
  The rejection is the kernel verifier and is reproducible; only the log verbosity differed.

## Production state (re-observed after the run)

| Item | Before | After |
|---|---|---|
| `hydra-core` | PID 684, Thu Nov 26 09:32:26 2026, active | identical |
| `hydra-proxy` | PID 683, Thu Nov 26 09:32:26 2026, active | identical |
| `hydra-guard` | inactive | inactive |
| listener `:8080` | 1 | 1 |
| bpf programs / links | 28 / 1 | 28 / 1 (13 `sd_devices`, 3 `sd_fw_ingress`, 3 `sd_fw_egress`, 1 `hid_tail_call`) |
| guard programs / maps resident | 0 / 0 | 0 / 0 |
| `/sys/fs/bpf` pins | 0 | 0 |
| nft / iptables / qdisc / mounts | — | unchanged (nft normalised identical) |
| lab netns / lab addr / lab units / lab procs | none | none |

No production service, route, firewall, qdisc, interception or game port was touched; no
kernel object was rebuilt or patched.

## Evidence

Lab kept (`--keep-lab`), marker `.hydra-guard-team1-lab` =
`hydra-guard-team1-acceptance 2026-12-04T16:42:23Z pid=1310722`.

| Path | sha256 |
|---|---|
| `/root/hydra-guard-team1-diag3-20261204T164211Z-6a32a2ba/status.tsv` | `5a2520fcafcc78491fc901473dc77f8dc5fe4dc536755d1275dfd115eba6f9c7` |
| `…/logs/load-report.json` | `3ba97eb2e758a19e7fbbdefb75da65935b7548857f098f9850898861171c9ce9` |
| `…/logs/load-helper.rc` | `4355a46b19d348dc2f57c046f8ef63d4538ebb936000f3c9ee954a27460dd865` |
| `…/evidence3.tar.gz` (5 091 B) | `22ddf7fa9445e7b93550a90ba68e24532d1ff5e411d531ce0980f4d8e1822a86` |

The bundle holds `status.tsv`, `load-report.json`, `load-helper.rc`, the two normalised nft
snapshots, `run-console.log` and a synthetic `METADATA.txt` only. Secret scan over the
extracted bundle (`BEGIN … PRIVATE`, `password=`, `secret=`, `token=`, JWT-shaped strings):
**0 hits**. No JWT, key, password or auth material is present.

Prior evidence preserved untouched: run-2 lab
`/root/hydra-guard-team1-run2-20261204T162243Z-d327096a`, run-1 lab
`/root/hydra-guard-team1-20261204T121657Z-e33644bf`, and both staging roots. Run-2's
`status.tsv` was not restamped; run-2 remains **FAIL** and run 1 remains as recorded.

## Gate status summary across runs

| Run | Helper | Object | Loader | Verifier | Capture/crash/mirror |
|---|---|---|---|---|---|
| 1 (prior operator) | libbpf/bpftool | `56585906…` | FAIL (maps refused) | NOT RUN | NOT RUN |
| 2 | v1 `a611d897…` | `56585906…` | PASS (maps 4) | **FAIL** (reason lost) | NOT RUN |
| 3 (this run) | v2 `b4e56d97…` | `56585906…` | PASS (maps 4) | **FAIL** (`invalid write to stack R5 off=0 size=1` at insn 678) | NOT RUN |

## Conclusion and next boundary

The diagnostic is complete: the fatal verifier reason is known, reproducible and traceable to
a source-level unclamped preview copy (`build_event`, `ebpf/hydra-ebpf/src/classify.rs:404-410`).

Nothing in the product was changed, so `hydra-guard` still cannot load this object on kernel
6.8. The next step is a **reviewed source change** to make the copy bound verifier-visible
(for example clamping `captured` to `event.bytes.len()` in a form the verifier keeps, or
replacing the byte loop with a fixed-size copy), followed by a new object build and re-run of
`--phase load-only` — then `--phase crash` only if the verifier passes.

Because the load-only gate FAILed, the TCX chain, capture, byte integrity, preview, ACK and
`SIGKILL`-detach gates remain **NOT RUN** — not PASS and not FAIL. Mirror saturation, upgrade
and separate-UID remain **NOT RUN**.
