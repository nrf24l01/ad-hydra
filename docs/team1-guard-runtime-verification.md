# team1 Guard runtime verification — run 1 (load-only gate failed at ELF open)

Date: 2026-12-04. **Executed on team1 under the approved driver, bounded scope.**
Result: **STOPPED at the load-only gate.** Preflight passed; `bpftool` could not **open**
the object. Capture-chain and crash phases were **NOT RUN** by design.

**Classification (corrected 2026-12-04):** the failure is a **userspace libbpf
ELF-open/compatibility failure that occurred before `BPF_PROG_LOAD`**. It is **not** a
kernel verifier rejection, and it is **not** proof of a defect in the production Aya
object. The Aya load path was **not tested** — this run exercised `bpftool`/libbpf only.
Kernel-owner static diagnosis is pending (expected: `aya-ebpf` legacy map format vs the
Aya 0.16 native parser; likely the test loader, not the shipped object).

This is a **scoped gate result**, not a product verdict. Mirroring remains NOT RUN.
Further VM runs are **on hold** until a reviewed loader/harness fix and hash handoff.

## 1. Artifact identity (verified locally, then on the VM after transfer)

| Item | SHA-256 |
|---|---|
| release tar.gz | `9127b193d6996ff20bee51181f9246a781c215ef88c748312f4c6987147c8673` (12 154 350 B, 12 entries) |
| `hydra-core` | `db59dfc92724a09f6a7883f09141cc3ea83b487099e1c347eeeec0e9b0e0612a` (23 691 672 B) |
| `hydra-guard` | `16ca775f1c53d211d95c835a7b57abe45fbda92ada3c8679707e6d0b92ca7503` (6 057 344 B) |
| embedded object | `56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f` (171 008 B) |
| `config/guard.example.toml` | `d57660d21a4776b8afdeedfc49fffa0ba98a424d5c0da0db170ac230737fcbea` |
| `driver.sh` (approved) | `eb863fef0928cd3e1c56cd70ba0c77f5d8cd9d01d09784065542d8e85c0a4bc0` |

All matched the approved values; transfer SHA was re-verified on the VM **before**
extraction, and binaries re-hashed after extraction. The old `673cf/ffd0/732` objects
were not used.

## 2. VM prerequisites — observed

| Check | Result |
|---|---|
| `getconf GNU_LIBC_VERSION` | **glibc 2.39** (Core needs ≥ 2.39, Guard ≥ 2.34) |
| kernel | `6.8.0-149-generic` (≥ 6.6, TCX) |
| arch | `x86_64` |
| systemd | 255 (255.4-1ubuntu8.18) |
| BTF | `/sys/kernel/btf/vmlinux` 6 113 929 B |
| tools | bpftool 7.4.0, iproute2-6.1.0 (libbpf 1.3.0), unshare, ss, pgrep, python3 3.12.3, mountpoint, timeout, sha256sum — all present |
| cgroup v2 | yes |
| `10.213.77.0/30` | free (0 route conflicts) |
| existing TC/XDP/clsact | none; netns 0 |

Driver dry-run preflight: `DRY_RUN_OK`, nothing created.

## 3. What ran

```
HYDRA_GUARD_TEAM1_CONFIRM=yes systemd-run --scope -p MemoryMax=2G \
  -p MemorySwapMax=0 -p CPUQuota=200% \
  .../guard-team1/driver.sh --approved-scope /root/guard-team1-scope.txt \
  --core-bin <stage>/bundle/bin/hydra-core --guard-bin <stage>/bundle/bin/hydra-guard \
  --phase crash --keep-lab
```

Scope file `0600` root-owned under `/root/`, `operator=user-authorized-opencode-team1-guard`.
Staging and lab were fresh private roots; no existing lab was adopted or overwritten.

### Gate results (`status.tsv`)

| Phase | Gate | Result |
|---|---|---|
| preflight | glibc / kernel / bpftool / unshare | PASS ×4 |
| preflight | core_binary / guard_binary / guard_example_config | PASS ×3 |
| preflight | lab_subnet_free / preflight_gate | PASS |
| load-only | embedded_object_identity | **PASS** (`56585906…`) |
| load-only | verifier_accepts_both_programs | **FAIL** (libbpf could not *open* the object — not a kernel verifier verdict) |
| capture-chain | load_only_prerequisite | NOT RUN |
| crash | sigkill_auto_detach | NOT RUN |
| postflight | owned_resources_released, no_stale_lab_mount | PASS |
| postflight | production pids/listeners/nft/bpf-progs/bpf-links/bpf-net/qdisc/mounts | PASS |
| postflight | production_iptables_unchanged | **FAIL (false positive — see §5)** |

Summary: `PASS=20 FAIL=2 NOT_RUN=2`. Exit 1.

This table is the raw run-1 status and is preserved unchanged. Under the
corrected driver labels (§11) the same failure is recorded as
`loader_opens_both_programs` **FAIL** plus `verifier_accepts_both_programs`
**NOT RUN**: the loader never reached the verifier, so no verifier result is
claimed. (Exact gate names and statuses preserved as
the audit record; only the interpretation below is corrected.)

## 4. Load gate failure — libbpf ELF open, before the kernel verifier

```
libbpf: elf: legacy map definitions in 'maps' section are not supported by libbpf v1.0+
Error: failed to open object file
```

The failure is at **`bpf_object__open`** in userspace libbpf. No `BPF_PROG_LOAD` syscall
was reached, so **the kernel verifier never evaluated these programs**. The gate name
`verifier_accepts_both_programs` is the driver's label for "both programs load and pin";
it did not get that far.

Static inspection of `guard-ebpf.o` (read-only, no load):

- `machine=EM_BPF`, 24 sections.
- A **`maps`** PROGBITS section (112 B) exists; **no `.maps`** (BTF-defined) section.
- 4 maps, each **28 bytes** (legacy `struct bpf_map_def`), symbols:
  `COUNTERS` (off 0), `EVENTS` (off 28), `SCOPES` (off 56), `SCOPE_COUNT` (off 84).
- Programs `guard_ingress` and `guard_egress` are 64-byte symbols in `classifier`.

`bpftool gen skeleton` fails at the same point. What this proves: **libbpf v1.3.0 (as used
by bpftool 7.4.0) cannot open this object.** What it does **not** prove: that the
production **Aya 0.16** loader would also refuse it. `aya-ebpf` emits its own legacy map
format and Aya's native parser may accept it — the two parsers are different. The Aya
load path was **not tested** in this run.

Fix is **not** an operator action and **not** an approved kernel rebuild yet. The kernel
owner is doing static diagnosis first: `aya-ebpf` legacy map format vs the Aya 0.16
native parser, with the working hypothesis that the **test loader (`bpftool`) is the wrong
tool** for an Aya object, not that the shipped object is defective. No rebuild, no
driver/object/production hotpatch was applied by this operator.

## 5. The iptables FAIL is a driver false positive, not a production change

`production_iptables_unchanged` compares `iptables-save` digests. That output includes a
**header timestamp** and **per-chain packet/byte counters**, which change from unrelated
host traffic. Counter-free, timestamp-free rule text is **byte-identical**:

```
before: 77bcbfdcf1187862f0f098d48f4be973b27085a95357f9102dfbb125f44fb4ed
after : 77bcbfdcf1187862f0f098d48f4be973b27085a95357f9102dfbb125f44fb4ed
hydra_rule_lines: 0
```

No iptables rule was added, removed or reordered. The **harness owner** is fixing this
normalisation (counter-free, timestamp-free) with tests. Reported here, not patched.

## 6. Production — unchanged (counter-free)

Before/after **IDENTICAL**: binaries, units, listeners (31), counter-free NAT
(`156e8422…`), **0** Hydra rules, PIDs **684 / 683**, `NRestarts=0`. No interception
restored, no qdisc, no rules, no unrelated BPF. All prior run roots and fixtures kept.

## 7. Cleanup

Own lab resources released: netns **0**, no lab mount, `/sys/fs/bpf` empty, **0** guard
programs loaded, **0** clsact qdiscs, no `hydra-guard-team1*` units. The lab root
`/root/hydra-guard-team1-20261204T121657Z-e33644bf` is **retained** as evidence. No
secrets created (capture-chain never ran, so no JWT key). Own SSH bridge closed; auth
context retained, not re-created.

## 8. Not run / not claimed

- **Load of both programs: FAILED at ELF open (libbpf), before the kernel verifier.**
  TCX attach, capture chain, byte integrity, `TCX_NEXT` proof, SIGKILL auto-detach:
  **NOT RUN**.
- **Aya load path: NOT TESTED.** No kernel verifier verdict exists for this object.
- **Mirroring: NOT RUN** (separate stage; `--phase all` was not used).
- Saturation/upgrade/separate-UID `0660` path: **NOT RUN**.
- No whole-product readiness claim; no performance claim; no object-defect claim.
- **Further VM runs are on hold** pending a reviewed loader/harness fix and hash handoff.

## 8a. Prerequisite now OBSERVED (carry forward)

`getconf GNU_LIBC_VERSION` on team1 is **glibc 2.39** — observed, no longer unknown. Core
requires ≥ 2.39 (boundary met), Guard ≥ 2.34. Kernel `6.8.0-149-generic`, `x86_64`,
bpftool 7.4.0, libbpf 1.3.0, cgroup v2, BTF present, `10.213.77.0/30` free.

## 9. Evidence

`/home/Technik12345/.guard-build/team1-preflight/team1-guard-run1-evidence.tar.gz`
SHA-256 `4ff214b783025ce69af452e7698e2e62c6ac5298bdda1c1a12137cf551b89972` (5 408 B):
`status.tsv`, `driver.out`, `bpftool-load.log`, `extract.log`, baseline/postflight
digests, object section/symbol dumps, counter-free iptables proof, production
before/after, VM baseline recheck. Synthetic metadata only — no JWT/password/private key,
no real traffic.

## 10. Next (owner action, not this operator)

1. **Kernel owner:** static diagnosis of the Aya object vs the loader path first.
   Working hypothesis: the object is fine for **Aya 0.16**, and `bpftool`/libbpf is the
   wrong loader for it. No kernel rebuild unless a real root cause is established.
2. **Harness owner:** make `production_iptables_unchanged` counter-free and
   timestamp-free, with tests.
3. **Then** a reviewed loader/harness fix + hash handoff, and only then a re-run of
   `--phase crash`, the capture chain and the SIGKILL proof on team1.

**Status: HOLD.** No further VM mutations until that handoff. This document records one
executed run and its exact audit trail; it does not authorise a re-run.

## 11. Driver follow-up (post-run, static only — NOT RUN)

Date: 2026-12-04. One narrow, driver-owned fix after this run. No kernel object,
BTF, production source, bundle, unit, Core or Guard binary was changed, and the
driver was not executed again.

### 11.1 `production_iptables_unchanged` false positive (fixed)

`iptables-save` output is not time-stable: its header/footer comments carry a
generation timestamp and every chain declaration carries packet/byte counters.
`tests/operator/guard-team1/lib.sh` now has `normalize_iptables`, applied to the
raw `iptables-save` text **before** hashing, on both the baseline and the
postflight snapshot:

- drops only `#` comment lines (iptables-save's own timestamped header/footer);
- removes only the `[pkt:byte]` counter token on `:CHAIN POLICY` declaration
  lines;
- never rewrites a rule line, so rule identity, table, policy, actions, order,
  interfaces, ports and any bracketed rule payload (`--comment "keep [5:6]"`)
  still contribute to the digest.

The raw `iptables-save` text is still written to the private lab directory for
audit; only the normalised copy is hashed. On a ruleset without bracketed rule
payloads this reproduces the documented prodcheck counter-free identity byte for
byte, so the run-1 proof digest `77bcbfdc…b4ed` is the expected identity for that
ruleset.

Pure regressions (`bash tests/operator/guard-team1/test_shell.sh`): identical
rules with different timestamps/counters compare equal; a rule change, a policy
change, an order change, or a change inside a bracketed rule comment compare
different; the normalised digest matches the documented prodcheck form on a
plain ruleset; an `iptables-save unavailable` sentinel is preserved.

### 11.2 Load failure classification (fixed)

The driver previously reported any `bpftool prog loadall` failure as
"verifier refused". It now classifies the stage from `logs/bpftool-load.log`
(`classify_load_failure`):

- `loader_open_refused` (libbpf could not open the object, e.g. legacy map
  definitions) → `loader_opens_both_programs` **FAIL**,
  `verifier_accepts_both_programs` **NOT RUN** ("the loader never reached the
  kernel verifier");
- `verifier_rejected` → loader **PASS**, verifier **FAIL**;
- `unknown` → loader **FAIL**, verifier **NOT RUN** (no stage claim).

Applied to this run's log (`legacy map definitions in 'maps' section …`,
`Error: failed to open object file`) the classification is
`loader_open_refused`.

### 11.3 What this changes and what it does not

- It changes **labels and the baseline comparison only**. The run-1 outcome is
  unchanged: the approved object still cannot be loaded, capture-chain and crash
  are still **NOT RUN**, and the first run still has **0 Guard programs**,
  cleanup verified, production unchanged.
- It does **not** turn the load failure into a pass, and it does not diagnose or
  fix the object. The Aya-vs-libbpf loader question belongs to the kernel owner.

### 11.4 Load gate now uses the product loader (integration pending artifact)

`docs/guard-loader-compatibility.md` established that the run-1 failure was a
**test-loader** incompatibility: the gate used `bpftool`/libbpf 1.3.0, which
refuses the object's legacy `maps` section, while the production loader
(Aya 0.16) supports it. The object (`56585906…`) is unchanged.

The driver's load-only phase no longer calls `bpftool prog load`:

- it runs the test-only `guard-load-only <object> <expected-sha>` helper (same
  `aya = "0.16"` loader, no attach/pin/netlink) inside `unshare -n`;
- it hashes the helper against an operator-supplied approved SHA-256 **before**
  executing it, checks the ELF architecture and the GLIBC requirement, and
  refuses every phase when the pin is absent (never a guessed hash);
- it evaluates a typed JSON report so `loader_opens_both_programs` and
  `verifier_accepts_both_programs` are separate, non-vacuous results, and it
  counts guard programs/maps before and after to prove nothing leaked;
- the private bpffs mount, pinning and unmount are **removed** from this phase.

**Helper artifact: READY (not executed here).** The integration owner built it;
the parent routed its identity:

| Item | Value |
|---|---|
| path | `$HOME/.guard-build/artifact/guard-load-only/guard-load-only` |
| SHA-256 | `a611d897fd223d22dc773e225cb690a43c7428e71c4228e231af606c261ff2a2` |
| size / arch / max GLIBC | 966 784 B / `x86_64` / `2.34` |

Its report protocol was confirmed against the helper source and its six emitted
fixtures (`docs/guard-team1-acceptance-review-response.md` §9). The gate itself
has still not run on team1, so the status remains **NOT RUN** — the run-1 result
is unchanged and this section claims no runtime pass.

### 11.5 Driver sequencing fix (load gate) — post-review, static only

The independent delta review found a real sequencing defect in the driver:
`driver.sh` counted the load-only phase with `$2=="load-only"`, but `record()`
writes **phase in column 1** (`phase, gate, result, reason`). Both counts were
therefore always `0`, so `LOAD_ONLY_OK` became `1` even when the load FAILed and
the capture chain would start. The run still exited non-zero, but that is a
sequencing fail-open.

Fixed narrowly:

- `phase_verdict` (lib.sh) reads column 1 (phase), column 2 (gate) and column 3
  (result), and returns `pass | fail | missing | notrun`;
- a **missing** required row is `missing`, never a pass — a helper pipe that
  records nothing cannot look like success;
- `phase_verdict_record` maps the verdict to the recorded result, so `missing`
  is recorded as `FAIL`;
- `dispatch_phase` gates `capture-chain` on `phase_may_run_after_load`, and
  `run_capture_chain` keeps a defensive check;
- the `load_report.py` gate loop is now the shared `record_load_report_gates`,
  so the pure regression drives the production parser and TSV writer.

No other status filter was wrong: `preflight_verdict` reads the separate
two-column preflight file (`$2` = result) and `result_count` reads `$3`.

Regression (`test_shell.sh`, 19 new checks) uses the real `record()` and the
real gating functions against stub helper reports: a successful load dispatches
capture; loader failure, verifier failure, a missing report and **zero recorded
rows** never do; an unrelated phase PASS cannot satisfy the load gates; an
unrelated phase FAIL is not misclassified as a load-gate failure while the final
non-zero exit is preserved.

Status unchanged: **NOT RUN** on team1. This is a harness sequencing fix only.

### 11.6 nft baseline normalisation (run-2 false positive) — static only

Run 2 (`docs/team1-guard-runtime-run2.md`) recorded
`production_nft_unchanged` **FAIL** while the nft ruleset was structurally
identical: the only differences were Docker chains' runtime counters, e.g.

```
< fib daddr type local counter packets 683730 bytes 42075940 jump DOCKER
> fib daddr type local counter packets 683733 bytes 42076120 jump DOCKER
```

Normalising every `counter packets N bytes M` token made both snapshots
identical (156 lines, 0 residual diff). The run-2 FAIL is a harness artefact and
**is not restated or re-scored here**; it stays as observed.

Fix (driver-owned, narrow): `normalize_nft` in `lib.sh`, applied to the raw
`nft list ruleset` capture **before** hashing, on both the baseline and the
postflight snapshot.

- Only the runtime counter expression is rewritten (`counter packets 0 bytes 0`).
- The scan is **lexical and quote-aware**: it tracks `"` with backslash escapes
  and rewrites the token sequence only outside a quoted string. A rule comment
  that literally contains `counter packets 1 bytes 2` is preserved and still
  contributes to the digest. No global regex rewrites the line.
- Tables, chains, `type`/`policy`, rule text, matches, actions and order are
  untouched; the raw ruleset stays in the private lab directory for audit.
- `iptables` normalisation is unchanged (timestamp comments and chain counters,
  rule lines verbatim).

Pure regressions (`test_shell.sh`, 14 new checks, synthetic nft grammar):
counter-only differences compare equal; a port/match change, chain policy change,
action change, rule-order change, or a change inside a quoted comment's counter
text compare different; a quoted comment is preserved verbatim; the table
declaration and line count survive (non-vacuity); an `nft unavailable` sentinel is
preserved; the baseline hashes the normalised file while keeping the raw one.

Status unchanged: **NOT RUN** for the load gate and everything downstream.

### 11.7 nft snapshot manifest key mismatch (run-3 finding) — static only

Run 3 (`docs/team1-guard-runtime-run3.md`) confirmed the remaining nft defect is
in the **manifest/lookup keys**, not in the normaliser: the normalised snapshots
were byte-identical (`843395f2…f38d4c`, `diff` empty, 156 lines) yet the gate
FAILed unconditionally.

Cause (exact):

| Site | Before |
|---|---|
| `capture_snapshot` digest list | `sha256sum … iptables.normalized.txt nft.txt …` — hashed the **raw** nft text |
| `compare_baseline` lookup | `grep "  nft.normalized.txt$" digests.txt` — looked up the **normalised** name |

The lookup therefore always produced an empty `before`, so the gate took the
`FAIL "digest changed"` branch whatever the host state: fail-closed, but it could
never PASS. `iptables` was correct because its digest entry did name the
normalised file.

Fix (driver-owned, one key):

- a single `SNAPSHOT_FILES` list (`<gate>:<file>`) in `lib.sh` is now the **only**
  source of truth; `capture_snapshot` hashes exactly `snapshot_file_names` from
  it, and `compare_baseline` iterates the same list. The two cannot drift again.
- a missing manifest entry is now reported explicitly as `NOT RUN`
  ("digest entry missing from the snapshot manifest") instead of falling through
  to a comparison; `empty == empty` is never a match, and the item still sets the
  non-zero return.
- the normaliser is unchanged; the raw `nft.txt` and `iptables.txt` are still
  written for audit, and only the normalised copies are hashed.

No other snapshot item had the defect: `iptables` already used the normalised
name on both sides, and every remaining item uses its raw file name on both
sides (now guaranteed structurally by the shared list).

Regression (`test_shell.sh`, 10 new checks) drives the **production**
`capture_snapshot` → `digests.txt` → `compare_baseline` pipeline with stubbed
read-only collectors (nft, iptables-save, ss, bpftool, tc, pgrep on `PATH`), not
the helper in isolation:

| Case | Expected |
|---|---|
| counter-only nft difference | `production_nft_unchanged` **PASS**, digest non-empty |
| manifest names `nft.normalized.txt` | present |
| raw `nft.txt` retained, postflight normalised file present | both |
| real rule change (`dport 22` → `2222`) | **FAIL** |
| manifest entry deleted | **NOT RUN**, never PASS (no `empty == empty`) |
| `iptables.normalized.txt` in manifest and gate PASS | key agreement |

RED first: the counter-only case FAILed and the digest was empty before the fix.

Status unchanged: **NOT RUN** for capture, byte integrity, preview, ACK and
`SIGKILL` detach; the verifier result is the run-3 **FAIL** recorded there, not a
NOT RUN. Run 1/2/3 statuses are not restated or re-scored here.
