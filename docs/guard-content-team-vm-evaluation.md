# Guard content filtering: Team1 / Team2 exploratory evaluation

Date: 2026-12-09. **Bounded dependency/engine probes, not product acceptance.**

## Outcome

Following the operator's reboot with improved CPU exposure, all four matcher
strategies were executed on **both** VMs at **1 / 10 / 100 / 1,000 patterns**:
Rust byte Regex, RegexSet, direct regex-automata, and Vectorscan.
Their limited synthetic fixtures passed. **No production backend was selected.**
The existing production rule/regex/node limits were not changed.

The pre-reboot CPU profile did not meet this package's declared SSE4.2
prerequisite; that limitation is no longer present. Vectorscan was not executed
before reboot. Optional extension isolation still has concrete
blockers: Team1's unprivileged bubblewrap invocation fails under AppArmor;
Team2 has no bubblewrap. **wasmi/Wasmtime comparison and real INLINE tests
remain NOT RUN.**

## 1. Scope and authority

Operator requested checks on Team1 (`10.58.57.1`) and Team2 (`10.58.57.3`),
then rebooted both with better CPU exposure. Only those two hosts were accessed.
Gateway, ForcAD and checker credentials were not used or copied into evidence.

No Hydra deployment/start, replay, capture fixture, NFQUEUE binding, nft/BPF
mutation, package installation, service stop, container stop or sysctl/AppArmor
change was performed. Existing legacy Proxy on Team1 was left running; this was
not a Proxy test or revival.

Short Python namespace/sandbox probes and standalone matcher processes were
run in temporary systemd units. All matcher inputs were generated locally in
the probe from a fixed seed; there were **no network listeners or traffic**.
The benchmark code is throwaway experimental tooling, not a second Guard
filtering engine or a shared-engine implementation.

## 2. Refreshed host facts: post-reboot only

| Fact | Team1 | Team2 |
|---|---|---|
| Boot ID | `41ded5aa-e0c1-4ade-8c75-c0c70d35d956` | `4676e4c3-30f7-4f09-bfd0-772dc2b2d4c7` |
| Kernel | `6.8.0-155-generic` | `6.8.0-151-generic` |
| CPU model reported | Xeon X5690 @ 3.47 GHz | Xeon X5690 @ 3.47 GHz |
| Logical CPUs | 2 | 2 |
| SSSE3 / SSE4.2 / POPCNT | present / present / present | present / present / present |
| AVX / AVX2 | absent / absent | absent / absent |
| Physical VM RAM | ~3.82 GiB | ~3.82 GiB |
| Swap | 0 | 0 |
| Actual temporary 2-GiB preflight cap | `memory.max=2147483648` | same |
| Actual preflight CPU cap | `cpu.max=200000 100000` | same |
| Actual preflight swap cap | `memory.swap.max=0` | same |
| NFQUEUE / nft queue / IPv4 defrag kernel config | all `=m` | all `=m` |
| Python | 3.12.3 | 3.12.3 |
| bubblewrap | 0.9.0 installed | missing |
| Wasmtime executable at inspected normal paths | not found | not found |
| Native build tools / Rust toolchain on VM | not found | not found |
| Standing workload after reboot | Core/Proxy + 8 CTF containers | 8 CTF containers; no Hydra processes |

Kernel module configuration is **necessary evidence only**; no NFQUEUE attach,
hook-order, defragmentation-path or enforcement guarantee follows from `=m`.
The 2-GiB/2-CPU cap was verified by reading the process's actual cgroup files,
not inferred from hierarchy-root files or requested systemd properties.

Before reboot both hosts reported `Common KVM processor`, without SSSE3,
SSE4.2, POPCNT or AVX2, and ran kernel `6.8.0-149-generic`. Earlier Rust probe
results are preserved separately and are **not reused as current measurements**.
Historical eBPF/M3 runtime evidence also does not qualify these new kernels.

## 3. Executed matcher experiments

### Tooling and artifact identity

Build host only:

```text
Rust 1.100.1, x86_64-unknown-linux-gnu, -C target-cpu=x86-64
regex 1.13.1
regex-automata 0.4.18
regex-syntax 0.8.12 (experimental lockfile, not the repository lockfile)
serde_json 1.0.154
```

The initial static-musl build attempt failed because the build host lacks that
Rust standard-library target. Nothing was installed to repair it. The GNU
binary requires at most GLIBC_2.34 and successfully executed on both VMs.

| Experimental artifact | SHA-256 |
|---|---|
| Rust matcher probe | `efc7051ab7b3cdaa2eedd55d8311b34f4b8a60b76ab4f5872e738591bcf38c63` |
| Rust source `src/main.rs` | `7cdc1df13ab34be79eccdb66f56cf9256c46fffc6a87c73ad5946e3ec4474c43` |
| Experimental Cargo.lock | `09cc4a5135191c5409aae9fb16b5ec13b8d5ff2cc9707a25d9d0824164aa0d0a` |
| Rust probe runner | `f9ac819dcf4f8e72d300c2619d05371ea89803f884286d69bf4258754a7ab782` |
| Vectorscan C probe | `623bf0ef18710ee94a02a68908fb2186f97f1254b52d84896bf479a11e651966` |
| Vectorscan private `libhs.so.5` | `98969bdd8ac7abe568c20dcd69faec8a185263c31df367da27cf69f31b84f567` |

Vectorscan **5.4.11-2+b1**, not Intel Hyperscan, was extracted privately from
Debian trixie packages. No `dpkg -i`, apt install, ldconfig mutation or system
library replacement occurred. Candidate library requires GLIBC_2.38 and
GLIBCXX_3.4.29; the native runtime calls succeeded on both upgraded CPU profiles.
The package declares `sse4.2-support`.

Downloaded package SHA-256:

- runtime: `413426123bed984e9dbb292a64dbff841dc9ca40b849c2b2f9347d7f1e6040e0`;
- development headers: `8a8e97e39760259a4fbf72c20de0764b7be8ab278b7b5602741815d6fa54f211`.

Downloads were checked against the HTTPS Debian Packages index; **GPG release
verification was not performed**. This and the older candidate version must be
addressed before a production dependency decision. It is an experiment, not
approval to ship those exact package bytes.

### Inputs and execution limits

- Each strategy attempted 1/10/100/1,000 patterns from the same family:
  `TOKEN_<four-digit-index>_[A-Z0-9]{8}\x00`.
- Same seeded binary corpus, including NUL and non-UTF-8 values; positive input
  contains pattern 0's token. Correctness sizes 64/512/1,500/16,384/65,507 bytes
  plus empty input. Timed size **1,500 bytes**; positive and negative separately.
- Rust fixtures also check overlapping IDs for `\x00\xFF` and `\xFF`, and malformed
  regex rejection. Vectorscan's probe does **not** implement that extra syntax/
  overlap suite; its successful fixtures are not a full differential corpus.
- RegexSet and regex-automata return all matching IDs. Direct meta uses
  `MatchKind::All`, a reset/sufficiently sized pattern set and explicit cache.
  Vectorscan uses block mode and per-pattern SINGLEMATCH for Boolean results.
- Every probe child checks its expected result. The timed loops include
  result checking, clock overhead and harness-specific allocation/callback cost.
- Temporary benchmark units: **256 MiB**, swap 0, **25% of one CPU**, Nice 19,
  low CPU weight, NoNewPrivileges, 90-second deadline. This deliberately avoided
  taking both CPUs from the standing CTF services.
- The Rust job includes its sequential correctness phase plus 12 timed cells.
  Vectorscan includes 4 timed cells and its per-count fixture checks.
- Only **one short run**, fixed order, 8 warmup scans and at most
  4,096 iterations / ~30 ms wall per sign/cell. **Not** the design's long,
  randomized, repeated qualification protocol.

### Selected post-reboot measurements

Observed **per-call p50**, microseconds, at **1,000 patterns / 1,500 bytes**:

| Strategy | Team1 negative / positive | Team2 negative / positive |
|---|---:|---:|
| Separate Rust byte Regex per pattern | 237.408 / 254.011 | 257.129 / 299.338 |
| Rust RegexSet | 5.003 / 5.400 | 5.063 / 5.398 |
| Direct regex-automata meta | 4.926 / 5.345 | 4.930 / 5.347 |
| Vectorscan block | 0.240 / 0.692 | 0.237 / 0.659 |

Vectorscan database/scratch at 1,000 patterns: **296,808 / 5,802 bytes** on
each host for this family.

Measured **complete probe cgroup memory peaks**, including Python orchestrator,
fixture checking and children, not intrinsic engine memory:

| Probe job | Team1 | Team2 |
|---|---:|---:|
| Three Rust strategies | 30,089,216 B | 30,208,000 B |
| Vectorscan | 18,755,584 B | 18,710,528 B |

Both jobs on both hosts recorded zero OOM/max-limit events. They were materially
CPU-throttled; e.g. Rust job `nr_throttled` 40/35, Vectorscan 25/25.
Means, compile wall times and tail latency in the raw files include throttling
and external scheduling. **Do not extrapolate Mbps, packet-path latency or
whole-deployment capacity from these per-call medians.**

The C and Rust harnesses have different result-reporting overhead; the corpus is
one highly shared-prefix family, positive only at ID 0, and no policy AST,
incomplete-input semantics, extensions or packet IO is involved. These numbers
make Vectorscan worth the required broader comparison; they do **not** satisfy
the production selection criteria or justify an automatic backend choice.

### Consequence for current limits

The experiments show 1,000 patterns can compile/run for these engines on the
actual CPUs under this small fixture. They do **not** use the repository's
`CompiledSnapshot`, 512-node budget or 16-regex limit; the probe reports this
explicitly. The old 256/16 limits remain current product behavior. A profile
change requires full shared-policy correctness, mixed-pattern compile peaks,
scratch budgets, replacement memory and deployment benchmarks.

## 4. Optional runtime / sandbox checks

Post-reboot Team1 root-launched bubblewrap probe:

- 65,536-byte binary serialization/roundtrip fixture succeeded.
- All five capability sets reported zero; NoNewPrivs = 1.
- Core DB directory, Guard state/socket directory and BPF mount were absent
  from the constructed mount namespace.
- Python high-water RSS **11,520 KiB** for this one-shot fixture, under
  RLIMIT_AS=96 MiB. This is **not** persistent worker memory/latency acceptance.

The same probe launched through `runuser -u nobody` failed:

```text
bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted
```

Current-boot kernel audit identifies the boundary: bubblewrap transitions into
AppArmor `unprivileged_userns`; `setpcap` and `net_admin` are denied.
`apparmor_restrict_unprivileged_userns=1`. This is a concrete deployment blocker,
not a reason to run untrusted filters as root or disable AppArmor globally.
No profile/sysctl changes were attempted.

Team2 sandbox probes: **NOT RUN**, bubblewrap missing. Neither root success on
Team1 nor package presence proves the future unprivileged Guard service can
launch properly isolated workers.

wasmi vs Wasmtime comparison, persistent CPython scheduling/deadline/isolation,
WASM fuel/trap/memory tests: **NOT RUN**. Wasmtime is not currently installed;
there is no new filter-worker ABI implementation to qualify. The root sandbox
probe did not execute an uploaded extension.

## 5. Operational boundaries and postflight

After reboot, Team1's observed Core/Proxy PIDs remained 681/680 through postflight;
Team2 had no Hydra process before or after the new probes. Both retained the
same eight CTF container names. Named netns list was empty and no
`hydra-content-*` transient unit remained on either VM. nft table identities
matched the post-reboot preflight listing; no mutative nft command was issued.

This is a **limited postflight**, not a full packet/BPF/firewall/production
attestation. The operator's reboot naturally changed kernels and process IDs;
it is not attributed to probe cleanup. The probes did not remove the earlier
Team2 lab processes/namespaces; they were gone when the rebooted host was first
inspected.

Evidence and binaries are retained under the private (0700) directory
`/var/tmp/hydra-content-eval-20261209-native-r1-9c2a` on each VM, approximately
11.5 MB per host before the final metadata files. No system binary/configuration
was replaced. Do not treat retained benchmark binaries as delivery artifacts.

## 6. Evidence index and remaining qualification

Local experimental source/binaries/lockfile and downloaded raw evidence:
`/tmp/opencode/guard-content-vm-probe-20261209/`.

| Raw file under local `evidence/` | SHA-256 |
|---|---|
| `team1-native-pre-reboot.txt` | `539b5beb08cf4bd4d005318117198167250d6f53fb011e3c94f02e486b99a27f` |
| `team2-native-pre-reboot.txt` | `51c4f39fd835c68fb866f1b4a4e77b2643d7b7f2bcf8631eb45ec72099521e56` |
| `team1-native-post-reboot.txt` | `a892af5db96cb71ac7949bcb7bd4737c3c68c8087c25ad71cbc256cd4d3d33bc` |
| `team2-native-post-reboot.txt` | `80eb80b409d1701559f3fb0388be642934a8587fe777a8677c5b6d610f93d1dc` |
| `team1-vectorscan-post-reboot.txt` | `75274241a91541d727fbe04af1015d5ef05e573fb1fcabc3c346faada3d7c9ea` |
| `team2-vectorscan-post-reboot.txt` | `c64d68192e834b173eab577764580532350307f99f7db56da348f09c4a6c7430` |
| `team1-preflight-post-reboot.txt` | `671c9dca189e261c5fdd8eec65e7ddbb31a7d15bdcb4381cd74313f36dcda02e` |
| `team2-preflight-post-reboot.txt` | `c09e337ff4f88be8503dc814800abf8505c5a2ec935f1665d199aa1ff1d694fd` |
| `team1-postflight.json` | `47a7a146d7a299ad7db3d9e9e501642152948a62f3aaea0a75295b5c66ea0b6e` |
| `team2-postflight.json` | `9873aa40817faadcd2052a3acd843359bcc5c88e06d93af482f8ee9ce7535993` |

Remaining **NOT RUN / not complete**:

1. Full native differential corpus and repeated benchmark suite, including
   adversarial/heterogeneous patterns, syntax compatibility and compiler peaks.
2. wasmi/Wasmtime comparison and persistent CPython qualification; unprivileged
   sandbox deployment remediation needs a narrowly reviewed packaging change.
3. NFQUEUE runtime/hook ordering, defrag/offload, process-death and failure modes.
4. Shared-policy integration, lifecycle/migration/API/UI: design only.
5. Isolated 2-vCPU/2-GiB full deployment matrix and unchanged M3 regression on
   these exact new kernels/artifacts. Standing CTF workloads are not an isolated
   benchmark environment; none were stopped by this task.

No M3 threshold, acceptance result, current production capability or release
status was promoted by these exploratory checks.
