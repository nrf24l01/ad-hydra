# team1 Guard acceptance driver

**Status:** reviewable harness, **NOT executed** on the build host or team1.
This directory is the first real gate for the approved Guard release candidate:
it loads the embedded eBPF object with the **same Aya 0.16 loader the product
uses**, exercises the isolated TCX capture chain, and proves `SIGKILL`
auto-detach. It is **VM-only** and must be run by the operator under a transient
cgroup scope after independent review.

**F1/F2/F3 harness correction (2026-12-04, static only).** The documented first
Guard slice attaches **one service on one interface**, so the harness now runs
**two sequential single-service cases**: TCP (`guard-tcp:21080`) and UDP
(`guard-udp:21090`). Each case generates exactly one Guard service and one Core
service, uses a case-scoped fixture/DB/API check, and both case reports are
required for acceptance. `verify.py api --service` now proves `service_id`
scoping, and the driver runs in a private mount namespace so host `/run/netns`
is never touched. No product source, kernel object or binary pin changed. The
corrected harness is still **NOT RUN** on team1.

**The load-only gate needs a separate test-only helper.** The approved object
carries legacy `maps` definitions, which libbpf v1.0+ (and therefore `bpftool`)
refuses to open (`docs/guard-loader-compatibility.md`). The driver therefore
runs `guard-load-only <object> <expected-sha>` — the Aya 0.16 tool from
`tests/operator/guard-load-only/` — and never calls `bpftool prog load`.

**Helper artifact (READY, v4):**

| Item | Value |
|---|---|
| path | `$HOME/.guard-build/artifact/capture-fixes-20261205/guard-load-only/guard-load-only-v4-6c1d94da3b30` |
| SHA-256 | `6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2` |
| size | 967 560 B |
| arch | `x86_64` |
| max GLIBC | `2.34` |
| approved object pin | `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410` |

v4 differs from v3 only in the compiled approved-object pin (kernel delta review
#5). The report protocol is unchanged (`guard-load-only/1`). v3
(`7e2214ba…`) is **historical**: it pinned `ff02c40c…`, which was valid for its
own run 4 but is superseded and is no longer the current approved object. v1
(`a611d897…`) and v2 (`b4e56d97…`) pin the rejected `56585906…` object. None of
the historical helpers may be used for a new run.

The SHA-256 is **required** on the command line: there is no default and no
guessed value. If it is omitted, `load_helper_binary` is `NOT RUN` and every
phase refuses.

`--phase crash --transport tcp|udp` is the first green deliverable (load-only,
capture chain, SIGKILL detach), run once per transport with a fresh lab.
`--phase all` additionally records the mirror stage as `NOT RUN`, so it exits
`3` by design until that stage exists. Both case reports are required.

## What is in this directory

| File | Purpose |
|---|---|
| `driver.sh` | Staged orchestrator: preflight → load-only → capture-chain → crash → mirror(NOT RUN). |
| `lib.sh` | Shared safety helpers: identity, bounds, baseline, PID-reuse-checked cleanup, `/run/netns` ownership, status. |
| `case_config.py` | Pure per-case renderer + one-service self-check + both-case acceptance helper. |
| `test_case_config.py` | Pure tests for the case plan, one-service rejection (including the run-4 two-service config) and both-case acceptance. |
| `load_only_inner.sh` | Runs **inside** `unshare -n`; executes the Aya helper. No mount, no pin, no attach. |
| `load_report.py` | Pure parser/evaluator for the helper's JSON report, plus static ELF arch and GLIBC screens. |
| `test_load_report.py` | Pure tests for the report protocol (success, parse failure, loader failure, verifier failure, contract violations). |
| `embed_object.py` | Statically extracts the embedded `EM_BPF` object from `hydra-guard` and verifies its SHA-256. |
| `fixture.py` | Bounded synthetic TCP/UDP server and client; deterministic payloads, no real traffic. |
| `bootstrap_user.py` | Creates a lab-only Core admin via a pty with echo disabled, so the password never enters argv/env/logs. |
| `verify.py` | Read-only DB, decoded-API, and fixture-log gates. |
| `selftest.py` | Pure unit checks (payload formula, evidence parsing, ELF locator). |
| `test_shell.sh` | Pure shell tests for preflight fail-closed, PID identity, scope perms, `--remove-lab`, private-namespace assertions. |
| `test_verify.py` | Pure tests for the decoded-API gates (non-vacuity, exact lengths, out-of-scope). |
| `test_secret.py` | Pure pty test that echo is disabled and the password is never printed/written. |

The driver does **not** edit any approved product source, Cargo manifest, lock
file, wire contract, bundle, or production unit. It writes only under one fresh
private lab root.

## Prerequisites (observed on the VM, never guessed)

- team1 owns `10.58.57.1` on a local interface (operator attestation).
- `getconf GNU_LIBC_VERSION` is **2.39 or newer** (`hydra-core` is at the 2.39
  boundary; `hydra-guard` needs 2.34). **This is NOT RUN until the VM run**;
  the driver observes it and refuses below 2.39.
- kernel **6.6 or newer** (TCX), `bpftool` (inventory/capture only, never a
  load), `unshare` (both `-n` for the load helper and `--mount` for the capture
  chain), `ip`, `tc`, `ss`, `pgrep`, `python3` (3.11+; the one-service self-check
  uses `tomllib`), `timeout`, `sha256sum`.
- cgroup v2 with the lab running under a **2 GiB / 200%** transient scope.
- the approved Core binary and **kernel** Guard binary in the consolidated
  **TEST** staging tree (`udp-epoch-20261205`):
  `$HOME/.guard-build/artifact/udp-epoch-20261205/bin/hydra-core` (unchanged
  `89f41a8c…`) and
  `$HOME/.guard-build/artifact/udp-epoch-20261205/bin/hydra-guard`
  (built with `--features kernel` from the reviewed UDP datagram-boundary and
  Guard stale-epoch fixes; SHA-256
  `6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd`; embeds the
  unchanged review-#5 object `013e95e4…`), plus
  `$HOME/.guard-build/artifact/udp-epoch-20261205/config/guard.example.toml`
  at the fixed hash
  `705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33`.
  This Guard pin is an **approved bounded-validation TEST artifact**, not a
  production release; production release remains blocked on TB-02b runtime.
  The prior capture-fixes Guard (`4438e6f0…`) is preserved as historical. The
  obsolete FINAL tarball's `bin/hydra-guard` (`16ca775f…`) embeds the rejected
  `56585906…` object and is **obsolete** for this gate.
- an explicit approved-scope file (see below).
- the **test-only load helper** and its approved SHA-256:
  - `--load-helper <path>` — staged copy of the helper,
  - `--load-helper-sha256 <hex>` — **required to run**; the approved value is
    `6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2`,
  - `--load-helper-glibc <x.y>` — the helper's manifest value, `2.34`; if
    omitted the requirement is read statically from the binary.

No toolchain is installed on the VM. The driver never runs `cargo`, `rustc`,
`clang`, `sudo`, `systemctl`, `iptables`, or `nft` as a mutation.

## Stage the driver (copy the whole directory)

The driver is not a single file: `driver.sh` sources `lib.sh` and calls the
Python helpers beside it. Copy the **entire** directory:

```sh
scp -r tests/operator/guard-team1 /root/hydra-guard-team1-driver
```

`driver.sh` resolves its siblings from its own path, so the directory layout
must be preserved.

## Approved scope file

Create a private root-owned file (`0600`) with exactly these lines, replacing
`operator` with a real name:

```text
scope=guard-team1
host=team1
address=10.58.57.1
operator=<name>
authorized=yes
```

The driver refuses a symlink, a non-root owner, or any group/world permission
bit, and requires the path to live under `/root/`.

## Run (operator, on team1 only)

Layout on the VM: the staged artifact tree stays intact (so `guard_example_config`
still resolves as `<artifact>/config/guard.example.toml`), and the helper is
copied — never symlinked — beside the driver:

```text
/root/hydra-guard-team1-driver/                 driver.sh, lib.sh, *.py, guard-load-only
/root/hydra-guard-team1-artifact/bin/           hydra-core
/root/hydra-guard-team1-artifact/bin/           hydra-guard   (kernel TEST build, 6f835ffa…; not a release)
/root/hydra-guard-team1-artifact/config/        guard.example.toml
/root/guard-team1-scope.txt                     0600, root-owned
```

```sh
HYDRA_GUARD_TEAM1_CONFIRM=yes systemd-run --scope --quiet \
  --unit=hydra-guard-team1-$(date +%s)-tcp \
  -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
  /root/hydra-guard-team1-driver/driver.sh \
    --approved-scope /root/guard-team1-scope.txt \
    --core-bin /root/hydra-guard-team1-artifact/bin/hydra-core \
    --guard-bin /root/hydra-guard-team1-artifact/bin/hydra-guard \
    --load-helper /root/hydra-guard-team1-driver/guard-load-only \
    --load-helper-sha256 6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2 \
    --load-helper-glibc 2.34 \
    --phase crash --transport tcp --keep-lab
```

Run the UDP case **sequentially afterwards**, with a fresh lab (omit
`--transport tcp` and use `--transport udp`; the unit name should end `-udp`).
One green case is not acceptance: both case status files are required.

```sh
HYDRA_GUARD_TEAM1_CONFIRM=yes systemd-run --scope --quiet \
  --unit=hydra-guard-team1-$(date +%s)-udp \
  -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
  /root/hydra-guard-team1-driver/driver.sh \
    --approved-scope /root/guard-team1-scope.txt \
    --core-bin /root/hydra-guard-team1-artifact/bin/hydra-core \
    --guard-bin /root/hydra-guard-team1-artifact/bin/hydra-guard \
    --load-helper /root/hydra-guard-team1-driver/guard-load-only \
    --load-helper-sha256 6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2 \
    --load-helper-glibc 2.34 \
    --phase crash --transport udp --keep-lab
```

Every flag above is exact: the two approved binary hashes are the built-in
defaults (Core `89f41a8c…`, kernel Guard TEST pin `6f835ffa…`), the helper hash
is the approved artifact hash, and `2.34` is the helper's manifest GLIBC
requirement. The Guard pin is an approved bounded-validation test artifact; it
is **not** a production release approval (TB-02b runtime remains NOT RUN).
Omitting `--load-helper-sha256` makes the driver refuse to execute any phase (the
helper identity would be unproven).

The driver refuses to run if it is not inside a cgroup whose `memory.max` is at
most 2 GiB and whose `cpu.max` quota is at most 200%. It also refuses a host that
does not own `10.58.57.1` or lacks the approved scope.

`--dry-run` performs only the read-only preflight (identity, libc, kernel,
binary hashes, route-conflict check) and prints the plan. It creates nothing.

## Phases (cumulative)

| `--phase` | Runs |
|---|---|
| `preflight` | identity, libc, kernel, binary/example hashes, baseline, route check |
| `load-only` | + extract embedded object, run the hash-checked Aya `guard-load-only` helper in a private netns |
| `capture-chain` | + isolated netns/veth `10.213.77.0/30`, fixture, Guard, Core, TCX chain, capture gates; **requires `--transport tcp|udp`** |
| `crash` | + `SIGKILL` only the Guard PID, inspect TCX auto-detach, no BPF pin; **requires `--transport`** |
| `mirror` | + mirror stage (**intentionally NOT RUN**); **requires `--transport`** |
| `all` | everything above; **requires `--transport`** |

`capture-chain`, `crash`, `mirror` and `all` refuse without `--transport` (exit
2); the transport is never guessed. `load-only` and `preflight` do not need it.
Each capture invocation is one case and needs a fresh lab. Run TCP and UDP
sequentially; the acceptance helper requires both reports:

```sh
python3 tests/operator/guard-team1/case_config.py acceptance \
  --status <tcp-lab>/status.tsv --status <udp-lab>/status.tsv
```

Each phase is a superset of the previous one. A preflight FAIL or an unproven
prerequisite blocks **every** phase: the driver records the phases as `NOT RUN`
and never executes an approved binary.

## Gates (what is actually proven)

### Preflight / postflight
- `glibc_2_39_or_newer`, `kernel_6_6_or_newer`, `bpftool_present`, `unshare_present`.
- `core_binary` / `guard_binary` exact approved SHA-256.
- `guard_example_config` exact fixed SHA-256.
- `lab_subnet_free` (`10.213.77.0/30` unused).
- `preflight_gate` — the single fail-closed verdict over the checks above.
- `production_{pids,listeners,nft,bpf-progs,bpf-links,bpf-net,qdisc,mounts}_unchanged`
  by before/after digest. A tool that is unavailable is `NOT RUN`, never PASS.
  **Scope of the measurement:** the baseline and postflight snapshots are taken
  inside the private mount namespace (F3), so
  `production_mounts_unchanged` proves the driver did not change *its own view*
  of the mount table. Host mount invariance is **structural** — `ip netns add`
  happens in the private namespace, so the host mount table is never mounted,
  unmounted or edited — not a before/after measurement made by the driver. The
  runtime operator must measure the host mount table independently before and
  after the run (`docs/team1-guard-runtime-run5.md` §5) and record the digests;
  that external measurement is what verifies the host invariant. The same
  namespace caveat applies to `production_pids/listeners/bpf*/qdisc`: those are
  host-global views read from inside the namespace, and the operator's
  host-side record remains the authoritative one.
- `production_iptables_unchanged` compares **normalised** `iptables-save` text:
  the generated timestamp comments and chain `[pkt:byte]` counters are discarded,
  while table, policy, rule identity/order, interfaces, ports, actions and any
  bracketed rule payload are preserved. The raw text is kept for audit.
- The snapshot manifest and the comparison share one `SNAPSHOT_FILES` list in
  `lib.sh` (`<gate>:<file>`), so the file hashed and the key looked up cannot
  drift apart. A missing manifest entry is recorded `NOT RUN` with an explicit
  reason; `empty == empty` is never a match.
- `production_nft_unchanged` compares **normalised** `nft list ruleset` text: only
  the runtime `counter packets N bytes M` expression is rewritten, by a
  quote-aware lexical scan. Everything else — tables, chains, `type`/`policy`,
  rule text, matches, actions, order and every quoted `comment "…"` string — is
  preserved, so a comment that literally contains `counter packets 1 bytes 2`
  still contributes to the digest. The raw ruleset is kept for audit.
- `no_stale_lab_mount` — no lab path in the host mount table.
- `netns_dir_cleanup` — a pre-existing `/run/netns` mount is verified untouched
  (mount id and fstype must still match the baseline; a changed or vanished
  mount is a FAIL) and is never unmounted. Only an empty tmpfs mount this driver
  created (matching mount id/fstype, no surviving tracked netns, no other
  entries) is unmounted. A changed id, foreign entry, surviving netns or
  non-empty directory is a FAIL; the driver never force-unmounts or recursively
  deletes a system directory.
- `owned_resources_released` — every recorded PID/netns was released.

### Load-only

The helper runs inside `unshare -n` (private network namespace, containment
only). There is **no mount, no pin, no attach and no netlink/qdisc change** in
this phase, so a `SIGKILL` of the driver cannot leave a mount or a link behind.

Preflight (all mandatory, before anything executes the helper):
- `load_helper_present` — regular, non-symlink, executable file.
- `load_helper_binary` — SHA-256 equals the operator-supplied approved pin. No
  pin supplied ⇒ `NOT RUN` (never PASS, never guessed).
- `load_helper_arch` — helper ELF machine equals the host architecture.
- `load_helper_glibc` — host GLIBC satisfies the helper's requirement, taken from
  `--load-helper-glibc` or read statically from the binary.

Phase gates:
- `embedded_object_identity` — exactly one `EM_BPF` object, SHA-256
  `013e95e4…`, size 182368.
- `load_report_protocol` — the helper emitted the documented
  `guard-load-only/1` report, its pin matches, and its exit status agrees with
  the report.
- `load_only_contract` — the report says `attached: false` and `pinned: false`.
- `loader_opens_both_programs` — PASS only on a real Aya object/map load
  (`maps_created >= 1`). An object-load, map-create or SHA failure is `FAIL`;
  an unparseable report is `NOT RUN`.
- `verifier_accepts_both_programs` — PASS only when **both** `guard_ingress` and
  `guard_egress` report `loaded: true` from the actual `SchedClassifier::load()`
  call. A typed `program_load` failure is `FAIL`; any other stage leaves it
  `NOT RUN` (no verifier claim from a parse or a log).
- `load_only_no_residual_programs` / `load_only_no_residual_maps` — after the
  helper exits, no `guard_ingress`/`guard_egress` program and no map may remain
  (BPF ids are host-global, so the private netns cannot hide a leak).
- `load_only_gate` — the phase verdict over the seven gates above. It is `PASS`
  only when every one is present and `PASS`; a missing row (for example a helper
  pipe that produced nothing) is recorded as `FAIL`, never as a pass.

**Sequencing.** The capture chain runs only when `load_only_gate` is `PASS`.
Otherwise `load_only_prerequisite` is recorded as `NOT RUN` and the capture
chain, crash and mirror stages do not run. A failed load therefore cannot be
followed by capture work, and an unrelated phase's `PASS` cannot satisfy the
load gates.

The report protocol is documented in `load_report.py`. It is **pending
confirmation against the helper's source** when the helper lands; a different
shape fails closed (`NOT RUN`/`FAIL`) rather than being guessed.

### Capture chain
- `case_transport` — records the case (`transport=tcp|udp`, service, port); the
  acceptance helper reads exactly one PASS row per case report.
- `mount_namespace_private` — the driver re-execs once under
  `unshare --mount --propagation private` before any `ip netns add`, and refuses
  if `/proc/self/ns/mnt` equals `/proc/1/ns/mnt` or any mount is shared.
- `isolated_netns` — two private netns and one veth pair on `10.213.77.0/30`.
- `netns_mount_owned` / `netns_mount_preexisting` — exactly one of two truthful
  `/run/netns` ownership branches. `netns_mount_owned` is recorded only when the
  driver's own `ip netns add` created a tmpfs mount (its mount id and fstype are
  recorded for the cleanup proof). `netns_mount_preexisting` is recorded when a
  `/run/netns` mount already existed (inherited into the private namespace); it
  is valid, but it is **not** ours, so it is never unmounted and is never
  labelled owned. Neither branch is a `NOT RUN`, and an unattributable state is
  a `FAIL`, never a PASS.
- `case_config_render`, `guard_config_single_service` — the tested helper writes
  **exactly one** Guard `[[snapshot.services]]` and one Core `snapshot.json`
  service for the case; the self-check parses both and rejects the run-4
  two-service shape before Guard starts.
- `guard_config_check` — the real `hydra-guard --config … --check` accepts the
  generated config without binding or attaching.
- `fixture_server_ready`, `guard_socket_ready` (private 0600 UDS),
  `core_api_ready` (transient loopback lab listener only).
- `core_uid_matches_allowed` — the started Core's real uid equals the
  `allowed_core_uid` written to the Guard config (derived from `id -u`; never a
  guessed 995, no privilege bypass). The lab is same-uid; it does **not** prove
  the production `0660`/separate-uid path.
- `tcx_chain_counter_installed`.
- `out_of_scope_client` + `tcx_chain_out_of_scope_ingress` +
  `tcx_chain_out_of_scope_egress` — an out-of-scope datagram and its echo both
  advance the isolated classic counter, proving Guard returned `TCX_NEXT` in
  both directions and did not terminate the chain.
- `in_scope_client`, `core_persisted_rows`, `tcx_chain_ingress_in_scope`,
  `tcx_chain_egress_in_scope`.
- `fixture_round_trip` — the service received the exact bytes sent and every
  in-scope exchange round-tripped; the UDP case also requires the zero-byte
  datagram, the TCP case does not; the out-of-scope exchange really happened and
  never entered the in-scope log.
- `tcx_chain_counter_removed`, `capture_after_counter_removal` — capture still
  works after the counter is removed, measured from a stabilised baseline and
  filtered to the case service.
- `core_capture_source_and_ack` — Core's DB has a `guard` capture source, an
  advanced durable ACK watermark, rows for the **case service**, and no capture
  loss.
- `decoded_preview_and_coverage` — via the loopback API, case-aware:
  - TCP case: exact `body_bytes_seen` 127/128/129/200 in both directions,
    preview `min(len,128)`, truthful truncation, `no_full_stream_claim`;
  - UDP case: exact `body_bytes_seen` 0/4/127/128/129/200 in both directions,
    preview bound, truthful `complete_for_scope`/`partial`, and the distinct
    zero-byte flow;
  - both cases: `service_scope` (every returned flow/message carries the case
    `service_id`), `expected_services_present`, real ports/protocol/capture
    epoch, and **no captured out-of-scope tuple**. The flows fetch is
    unfiltered, so a foreign/out-of-scope row cannot be hidden by a service
    filter.

### Crash
- `tcx_attachment_baseline` — both `guard_ingress` and `guard_egress` program
  ids are observed **inside the target netns** before the kill.
- `sigkill_auto_detach` — `SIGKILL` only the recorded Guard PID (after a PID
  start-time/executable identity check); both program ids disappear and the
  veth has no TCX entry.
- `no_bpf_pin_created` — host `/sys/fs/bpf` unchanged.
- `core_survives_guard_crash`.

### Mirror
- `mirror_off_on_metadata_archive_collector` — **NOT RUN** in this driver. The
  extended stage (collector, archive, slow/full sink, disable-while-active) is
  not implemented here and is never reported as PASS.

## Exit codes and status

- `0` — every selected gate PASS.
- `1` — a gate FAILed.
- `2` — refused (wrong host, missing scope, unbounded, missing binary).
- `3` — at least one gate is `NOT RUN`.

`NOT RUN` is not PASS. A green subset does not imply the whole gate passed.
The status file is `$LAB_ROOT/status.tsv`; artifacts are JSON files under
`$LAB_ROOT/artifacts/`.

## Lab retention and cleanup

The driver creates one fresh root under `/root/hydra-guard-team1-*` and never
adopts or overwrites an existing one. **Evidence is preserved by default.** On
exit it:

- kills only PIDs it recorded (TERM, then KILL), and only after re-checking each
  PID's start time and executable; a changed identity is refused, never killed;
- deletes only the netns it created;
- runs the capture phases inside a **private mount namespace**, so host
  `/run/netns` is never mounted or unmounted; a `SIGKILL` of the driver cannot
  leave host mount residue (the namespace and its mounts die with the last
  process in it);
- inside that namespace, a pre-existing `/run/netns` mount is inherited and
  left untouched (its mount id/fstype are re-verified at cleanup); only an empty
  tmpfs mount this driver created is removed, after the ownership checks in
  `netns_dir_cleanup`; a failed check leaves the mount for the operator and
  records FAIL;
- removes the JWT signing key (a lab secret, never evidence);
- keeps the lab on any FAIL/NOT RUN, on `--keep-lab`, and by default on green;
- removes the lab only with an explicit `--remove-lab` **and** a fully green
  run **and** a marker-owned root.

It never stops, restarts, or reconfigures `hydra-core`, `hydra-proxy`, or
`hydra-guard`; never touches host addresses, routes, firewall, qdisc, or the
production DB; and never restores or changes production interception.

## Secrets

- The Core JWT signing key is created by Core under the lab root and removed on
  cleanup. It is never printed, exported, or copied into artifacts.
- The lab admin password is generated in memory, sent to `create user` over a
  pty whose echo is disabled before the write, and sent to the login helper over
  stdin. It is never in argv, the environment, a log, or an artifact.
- The fixture payloads are synthetic; no observed production secret is used.

## Static review checks

```sh
bash -n tests/operator/guard-team1/driver.sh
bash -n tests/operator/guard-team1/lib.sh
bash -n tests/operator/guard-team1/load_only_inner.sh
bash -n tests/operator/guard-team1/test_shell.sh
python3 -m py_compile tests/operator/guard-team1/*.py
bash tests/operator/guard-team1/test_shell.sh
python3 tests/operator/guard-team1/test_case_config.py
python3 tests/operator/guard-team1/test_verify.py
python3 tests/operator/guard-team1/test_secret.py
python3 tests/operator/guard-team1/test_load_report.py
python3 tests/operator/guard-team1/selftest.py
python3 tests/operator/guard-team1/embed_object.py list \
  "$HOME/.guard-build/artifact/udp-epoch-20261205/bin/hydra-guard"
```

The last command is a static read of the load-test Guard binary; it must report
exactly one object, size 182368, SHA-256 `013e95e4…`.

## Review focus

1. **Refusal paths**: wrong VM, missing/insecure scope file, unbounded cgroup,
   existing lab root, missing binary, occupied `10.213.77.0/30`.
2. **Fail-closed preflight**: a FAIL or unproven prerequisite never executes a
   phase.
3. **Owned-resource cleanup**: every signal is preceded by a PID start-time and
   executable check; no wildcard.
4. **Load-only containment**: `unshare -n` only, no mount/pin/attach, the Aya
   helper is hash-checked before it runs, and residual programs/maps are counted
   after it exits.
5. **TCX chain proof**: out-of-scope traffic advances the classic counter in
   both directions and produces no Core row; in-scope does both.
6. **Truthful status**: skipped/unknown gates are `NOT RUN`, never PASS.
7. **Secret handling**: no password or JWT key in argv/env/logs/artifacts.
8. **Report protocol**: a foreign or unparseable helper report fails closed; the
   verifier gate never passes on a parse or a log alone.
9. **F1 one-service cases**: TCP and UDP run sequentially, each with exactly one
   service in both desired snapshots; a TCP-only or UDP-only report is not
   acceptance.
10. **F2 service scoping**: `api --service` is a real gate over every returned
    flow/message `service_id`, not just a parsed flag; the flows fetch stays
    unfiltered so out-of-scope rows remain visible.
11. **F3 mount ownership**: the capture phases run under a private mount
    namespace; a pre-existing/shared `/run/netns` is never unmounted and no
    recursive system-directory deletion exists.
