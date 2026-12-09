# Guard/Core restart lifecycle evidence harness (TB-02b)

**Status: harness implemented and statically tested; every runtime case is NOT RUN.**
This directory is the isolated TB-02b stage for the reviewed Guard stale-epoch fix.
It is **not** a product release, **not** a restart-recovery claim, and **not** a
green runtime result. The actual team1 execution is a separate, independently
reviewed step after the TCP/UDP capture chain is green.

**Fix round 1 (2026-12-05, static only).** An independent review requested
changes (C1, I1, I2, I3). The fixes are in this directory only: the restart now
proves a fresh, live, owned child before registering it (C1); the staged-identity
gate compares artifact/manifest identity fields and excludes the audit timestamp
(I1); read-only snapshots run inside one read transaction (I2); and the pure
suite now exercises the real CLI producers and the pidfile logic (I3). The reused
team1 helpers, product code, kernel object, probe, config and pins are unchanged.
All runtime cases remain NOT RUN.

**Fix round 2 (2026-12-05, static only).** A scoped re-review found that the C1
netns reader used `readlink` on `/run/netns/<name>`, which is a bind-mount
regular file, so it returned empty and would fail every real start. The readers
now use `stat -L -c '%i'` and the resolver compares numeric nsfs inodes (fail
closed on empty/unproven). Positive regular-file and live-child tests plus
source-contract checks were added; I1/I2 are unchanged. All runtime cases remain
NOT RUN.

**Fix round 4 (2026-12-05, static only).** Team1 run 2 accepted cases 1–3 and
blocked case 4 on a harness reader defect: `guard/spool/state.json` is a
checksummed v2 **envelope** (`{"version":2,"checksum":N,"state":{...}}`) and the
shell helper read `durable_seq` at the top level, so it always returned 0 and the
"capture continued while Core was down" wait could never pass. Both readers (the
shell helper and `lifecycle.py read_spool_state`) now read `state.durable_seq`
with schema validation and fail closed on missing/malformed/unsupported/boolean/
negative/oversize values instead of a quiet 0; the `core_restart` baseline now
fails closed rather than degrading the advance predicate to "> 0". The product
behaviour in run 2 was correct (durable 40, ACK 20); only the measurement was
wrong. All runtime cases remain NOT RUN pending a fresh case 4.

**Fix round 3 (2026-12-05, static only).** A real Team1 run-1 executed case 1
safely with every substantive gate PASS but could never be accepted because of
two harness defects: (F1) `no_unowned_lab_process` was a lifecycle-phase gate
recorded by the missing-gate filler before its producer ran, producing a
`NOT RUN` + `PASS` duplicate; it is now a **postflight** producer invoked by
`lifecycle_finalize_postflight` after cleanup and before the postflight fill.
(F2) `host_hygiene_operator` compared two argv digests that could not include a
truthful post-run value; the driver now records it once as a **pending external
attestation** and a separate `lifecycle.py finalize` step binds the raw-status
hash, before/after evidence files and timestamps for `acceptance`/`matrix`. The
run-1 raw status is kept and is **not** reinterpreted as a pass. All runtime
cases remain NOT RUN.

**Fix round 6 (2026-12-05, static only).** Team1 run 4 executed case 5 safely
with the upgrade behaving correctly, but `upgrade_ack_advances_within_durable`
failed by comparing **Core's committed DB ACK (40)** against the **Guard REST
cached `durable_sequence` (20)** instead of the spool's durable watermark (40) in
the same snapshot. The gate now compares two readings of one producer generation
— DB `capture_ack` after vs the **same-epoch spool `durable_seq`** from the same
after-snapshot — with strict epoch binding and fail-closed handling of missing,
malformed, boolean, negative or wrong-epoch evidence. The REST API pair is
reported as a **diagnostic only** and never drives the inequality. The genuine
invariant is unchanged: a real `ack > spool durable` still FAILs even if the
cached API value is larger. The run-4 status is kept and is **not** reinterpreted
as a pass. Cases 1–4 and the case-5 gate count (68) are unchanged. All runtime
cases remain NOT RUN pending a fresh case 5.

The existing `tests/operator/guard-team1/` driver, its `capture-chain`/`crash`
gate contract, `verify.py db` (service-scoped loss query), and all product,
contract, migration, kernel and frontend sources are **unchanged**. This stage
has its own status file, its own required-gate table and its own acceptance.

---

## 1. Cases (one per invocation; TCP only; no `all`)

**Delivery scope: Core + Guard/eBPF only.** Proxy is deprecated for this delivery.
This stage builds, deploys and starts **no Proxy** and requires **no Proxy
artifact**. It does, however, preserve any **existing production Proxy process**:
the host-hygiene gate and the baseline snapshot observe `hydra-proxy` alongside
`hydra-core`/`hydra-guard` and never signal it. Core's `--socket` argument (its
Proxy control-plane UDS) is pointed at a lab-only path
(`$LAB_ROOT/run/core-proxy-plane.sock`) so Core never contacts a production
socket; that argument is not a Proxy test, deployment or build requirement, and
the Guard path is independent of it.

| Case | What it proves | Build requirement |
|---|---|---|
| `guard_restart_same_epoch` | a clean Guard restart with the same spool/state resumes at the committed cursor, preserves epoch/instance/ACK/revision, and adds no duplicate rows | build-independent (current or historical Guard) |
| `guard_restart_new_epoch` | a new spool epoch is served from sequence 0, Core records exactly one explicit `spool_epoch_change` marker, the old epoch is never ACKed, and no data is silently merged | requires the reviewed post-fix Guard |
| `guard_restart_new_epoch_empty_spool` | a new **empty** spool connects without error, stays idle with durable/acked 0 and no source/ack/reset row, then the first event is sequence 1 and the reset row is durable with the first batch | requires the reviewed post-fix Guard |
| `core_restart` | Core restarts from the persisted epoch/cursor, Guard keeps capturing while Core is down, ACK advances, and no duplicate rows/epoch change appear | build-independent |
| `upgrade_in_place` | a distinct approved old→new Guard pair preserves state/config/spool, applied revision stays truthful, capture still works with **no duplicate capture sequences, no extra loss (and no `spool_epoch_change` marker for the same-epoch upgrade), and ACK advancing but never above the durable watermark**, and a bad config is refused without replacing the live socket/state. The ACK/durable invariant is **same-source**: Core DB `capture_ack` after vs the **same-epoch spool `durable_seq`** in the same after-snapshot; the Guard REST cached `durable_sequence` is reported as a diagnostic only and never used for the inequality | requires a distinct approved pair and an approved manifest; otherwise **NOT RUN**. Approved pair for the bounded TCP same-epoch case: old `4438e6f0…` → new `6f835ffa…` (manifest `3e1a6c0f…`) |

**There is no same-artifact "upgrade".** Without `--guard-new-bin` and a distinct
`--guard-new-sha256` that matches an approved manifest, `upgrade_in_place` writes
an explicit NOT RUN report and exits `3`; it never relabels a restart as an
upgrade.

**UDP is out of scope.** The known UDP defect is a separate failure and must not
be entangled with the restart/epoch evidence. `--transport tcp` is mandatory.

---

## 2. Approved artifacts and the build gate

Current bounded-validation identity (not a release pin):

| Item | SHA-256 |
|---|---|
| Core | `89f41a8c996d45a282c3cda2414f89b7e33ad03f99c9a02877247f9eb52ae6bd` |
| Guard (current, post-fix TEST pin) | `6f835ffa65c1eafaceb5d00140fa3e812cf85bfb0691e7162307a2e6a81203dd` |
| Guard (historical, pre-fix) | `4438e6f0e9835f8c61fe57c8a070b0b0e6bb81f1c0c22451d76512e9664e556f` |
| kernel object | `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410` |
| example config | `705c8eda7a4b55cd936cf4292d0cbef5671d3eda45b993954bf45d6f47476e33` |
| load helper / probe v4 | `6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2` |

The historical Guard `4438e6f0…` **predates** the reviewed stale-epoch fix. It is
**refused** (exit `2`, not a product FAIL) as the **serving build** for cases 2/3
and as the **new side** of `upgrade_in_place`. It **is** accepted as the **old
starting binary** of an approved upgrade pair (old `4438e6f0…` → new
`6f835ffa…`), which the independent compatibility review approved for the bounded
TCP same-epoch case. It is not the fix.

The current Guard `6f835ffa…` is accepted for cases 2/3 from the embedded
approved post-fix pin. To avoid hard-coding a single current artifact forever,
the driver also accepts `--guard-manifest <artifact-manifest.json>`:

- the manifest's `artifacts.guard_new.sha256` must match the supplied Guard hash;
- `artifacts.old_guard_historical.sha256` names the old Guard for an upgrade;
- a reviewed `apps/hydra-guard/src/grpc/telemetry.rs` entry (or an explicit
  `guard_epoch_reset_supported: true`) evidences the epoch-reset fix.

For `upgrade_in_place` the manifest is **required**. The supplied hashes are
never invented; `--guard-new-sha256` has no default.

---

## 3. Operator authorization (separate from team1 load-only)

The lifecycle stage performs real capture and process restarts. It requires its
own private root-owned attestation under `/root`, with exactly:

```text
scope=guard-lifecycle
host=team1
address=10.58.57.1
operator=<name>
authorized=yes
```

The driver refuses a symlink, a non-root owner, any group/world permission bit,
a path outside `/root`, or `scope=guard-team1`. The earlier load-only approval
must not be cited as restart/upgrade approval.

Observation-only remains in force: the generated config keeps
`inspection_mode = "observe"` and `on_unavailable = "allow"`. No mode is enabled
or weakened; `STRICT_RESPONSE`, `SHADOW` and `FAST` are never advertised or
selected.

---

## 4. Exact team1 run commands (bounded; one case per fresh lab)

Layout on the VM (same sibling layout as the team1 harness, so the reused
helpers resolve):

```text
/root/hydra-guard-lifecycle-driver/            driver.sh, lifecycle_lib.sh, cases.sh,
                                               lifecycle.py, test_lifecycle.py, README.md,
                                               guard-load-only
/root/hydra-guard-lifecycle-artifact/bin/      hydra-core, hydra-guard
/root/hydra-guard-lifecycle-artifact/config/   guard.example.toml
/root/guard-lifecycle-scope.txt                0600, root-owned
```

Run **only on the authorized team1 VM**, inside the transient 2 GiB / 200 %
scope, after independent review. Cases 1 and 4 can run on the current artifacts;
cases 2/3/5 require the reviewed post-fix Guard (and case 5 a distinct pair).

**Team2 staging is a future, separately reviewed step.** The current harness
checks the team1 address `10.58.57.1` through the reused `team1_identity_check`
and the `scope=guard-lifecycle` attestation; a Team2 run needs its own operator
decision on the address/attestation and an independent review of that change.
This harness does not silently accept another host.

```sh
HYDRA_GUARD_LIFECYCLE_CONFIRM=yes systemd-run --scope --quiet \
  --unit=hydra-guard-lifecycle-$(date +%s)-same \
  -p MemoryMax=2G -p MemorySwapMax=0 -p CPUQuota=200% \
  /root/hydra-guard-lifecycle-driver/driver.sh \
    --case guard_restart_same_epoch --transport tcp \
    --approved-scope /root/guard-lifecycle-scope.txt \
    --lab-root /root/hydra-guard-lifecycle-$(date -u +%Y%m%dT%H%M%SZ)-same \
    --core-bin /root/hydra-guard-lifecycle-artifact/bin/hydra-core \
    --guard-bin /root/hydra-guard-lifecycle-artifact/bin/hydra-guard \
    --guard-manifest /root/udp-epoch-guard-integration-20261205/artifact-manifest.json \
    --load-helper /root/hydra-guard-lifecycle-driver/guard-load-only \
    --load-helper-sha256 6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2 \
    --load-helper-glibc 2.34 \
    --keep-lab
```

Replace `--case` with each of the five cases, use a fresh `--lab-root` and unit
name, and run them **serially**. Never run two privileged labs in parallel. For
cases 2/3, the current Guard hash is `6f835ffa…` (or the manifest's `guard_new`).
For `upgrade_in_place`, add:

```sh
    --guard-bin <approved-old-guard> --guard-sha256 <old-sha> \
    --guard-new-bin <approved-new-guard> --guard-new-sha256 <new-sha> \
    --guard-manifest <manifest-with-both-hashes>
```

A `--dry-run` performs only the read-only preflight and prints the pure plan; it
creates nothing and starts no process.

### 4.1 Two-phase host attestation (required for acceptance)

Host hygiene is measured by the operator **outside** the private namespace and
**after** the run. The driver cannot see a truthful after-measurement at argv
time, so it never compares two digests. Instead:

1. **Phase 1 — the driver run.** The driver records `host_hygiene_operator`
   exactly once as `NOT RUN` with the reason
   `pending external operator attestation`. Its overall status therefore exits
   `3` even when every other gate passed. This is the **expected pending state**,
   not a failure. Check `FAIL` first; do not stop the wrapper merely because the
   exit is `3` while the only `NOT RUN` row is the pending host gate.
2. **Phase 2 — the post-run finalizer.** After owned cleanup, measure the host
   again outside the namespace and run:

   ```sh
   python3 lifecycle.py finalize \
     --case <case> \
     --status <lab>/status.tsv \
     --host-before <raw-before.txt> \
     --host-after  <raw-after.txt> \
     --source-identity <staged driver.sh> \
     --out <run>/host-attestation.json
   ```

   `finalize` reads the raw status (never rewrites it), binds its sha256, the
   case, the before/after evidence file hashes and mtimes, a `finalized_at`
   timestamp and the source identity into the attestation, and exits `0` PASS,
   `1` FAIL, `2` refused (status not in the pending state) or `3` NOT RUN
   (missing evidence). The after evidence must be written after the status file.

3. **Acceptance / matrix.** Supply the attestation explicitly:

   ```sh
   python3 lifecycle.py acceptance --case <case> \
     --status <lab>/status.tsv --attestation <run>/host-attestation.json
   python3 lifecycle.py matrix \
     --status <lab1>/status.tsv --attestation <run1>/host-attestation.json \
     --status <lab2>/status.tsv --attestation <run2>/host-attestation.json
   ```

   Acceptance rejects: a raw status that self-claims `host_hygiene_operator`
   PASS (the run-1 "copy before into after" shape), a missing attestation, a
   stale/foreign attestation whose status sha256 differs, a case mismatch, an
   after-measurement that predates the status, and a before/after digest
   mismatch. The raw status file stays immutable; no row is rewritten or deduped.

Exit codes: `0` every selected gate PASS; `1` a gate FAILed; `2` refused;
`3` a required gate is NOT RUN (including the expected pending host gate before
finalization). `NOT RUN` is never PASS.

---

## 5. Gate contract

One `status.tsv` per invocation: `phase<TAB>gate<TAB>result<TAB>reason`. Allowed
phases are only `preflight`, `lifecycle`, `postflight`. The Python acceptance
requires every case gate **exactly once**, under its phase, with `PASS`, and
rejects missing, duplicate, mis-phased, conflicting, stray-phase and unexpected
non-PASS rows. A case is not acceptance for the stage; `matrix` over all five
status files is the stage report and a missing case is NOT RUN.

### Preflight (shell)

`glibc_2_39_or_newer`, `kernel_6_6_or_newer`, `bpftool_present`,
`unshare_present`, `zstd_present`, `core_binary`, `guard_binary`,
`guard_example_config`, `load_helper_present`, `load_helper_binary`,
`load_helper_arch`, `load_helper_glibc`, `lab_subnet_free`, `preflight_gate`.

### Lifecycle (shell)

`case_selected`, `staged_identity_before`, `staged_identity_after`,
`staged_identity_unchanged`, `mount_namespace_private`,
`netns_mount_owned|netns_mount_preexisting`, `isolated_netns`,
`case_config_render`, `guard_config_single_service`, `guard_config_check`,
`fixture_server_ready`, `guard_connected_ready`, `lab_user_bootstrapped`,
`core_uid_matches_allowed`, `core_api_ready`, `setup_capture_rows`,
`setup_ack_advanced`, `epoch_before_recorded`, `host_hygiene_operator`
(the host gate is recorded once as NOT RUN "pending external operator
attestation"; see §4.1).

Case-specific shell gates:

- same epoch: `guard_stopped_clean`, `guard_restarted`, `new_guard_pid_owned`,
  `core_survives_guard_restart`, `fixture_round_trip_after_restart`;
- new epoch: `guard_build_supports_new_epoch`, `guard_stopped_clean`,
  `guard_restarted`, `new_guard_pid_owned`, `spool_reset_lab_owned`,
  `core_survives_guard_restart`, `fixture_round_trip_new_epoch`;
- empty spool: the same, with `fixture_round_trip_empty_spool`;
- Core restart: `core_stopped_clean`, `core_restarted`,
  `core_pid_replaced_owned`, `guard_survives_core_restart`,
  `fixture_round_trip_after_core_restart`;
- upgrade: `guard_build_supports_new_epoch`, `guard_new_binary_verified`,
  `guard_stopped_clean`, `guard_restarted`, `new_guard_pid_owned`,
  `core_survives_guard_restart`, `fixture_round_trip_upgrade`.

### Lifecycle (Python evaluator)

Common: `guard_object_sha_matches`, `guard_inspection_modes_observe_only`,
`guard_epoch_matches_spool_epoch_file`, `guard_instance_matches_capture_source`.

Case-specific Python gates are the exact lists in `lifecycle.py` (`CASE_PY_GATES`)
and are mirrored literally in `test_lifecycle.py`. They include the epoch/cursor/
ACK/duplicate/reset/identity gates for each case, the empty-spool idle gates, the
Core-restart spool-durable gate, and the upgrade state/bad-config gates.

### Postflight (shell, from `cleanup_owned`/`compare_baseline`)

`owned_resources_released`, `no_unowned_lab_process`, `netns_dir_cleanup`,
`production_pids_unchanged`,
`production_listeners_unchanged`, `production_iptables_unchanged`,
`production_nft_unchanged`, `production_bpf-progs_unchanged`,
`production_bpf-links_unchanged`, `production_bpf-net_unchanged`,
`production_qdisc_unchanged`, `production_mounts_unchanged`,
`no_stale_lab_mount`.

### Host hygiene is operator-owned (external, post-run)

`host_hygiene_operator` is satisfied **only** by the post-run attestation from
§4.1. The driver records it once as `NOT RUN` "pending external operator
attestation"; it is never a raw PASS and the driver never compares argv digests.
The driver's own baseline is taken inside the private mount namespace and is
**not** a host digest. The operator must run an independent command outside the
scope, for example:

```sh
{
  pgrep -a -x hydra-core; pgrep -a -x hydra-proxy; pgrep -a -x hydra-guard
  ss -H -ltnup
  bpftool prog show; bpftool link show; bpftool net show
  tc qdisc show
  awk '{print $2}' /proc/self/mounts | sort
} | sha256sum
```

The `hydra-proxy` term is there **only** to prove an existing production Proxy
process is untouched; this stage never starts, stops or claims delivery support
for Proxy. Run the command immediately before and after the lifecycle case and
pass the two digests. The harness never fabricates this evidence and never calls
it PASS by default.

---

## 6. Deterministic waits (no arbitrary sleeps)

| Wait | Predicate | Deadline / step |
|---|---|---|
| `core_api_ready` | `ss -H -ltn "sport = :$API_PORT"` non-empty | 20 s / 0.1 s |
| Guard ready | authenticated `GET /api/v1/system/guard` has `connected == true`, the expected epoch/counters, and (where required) an applied snapshot | 60 s / 0.25 s |
| rows | `COUNT(traffic_messages_zstd) > baseline` | 60 s / 0.25 s |
| ACK | `capture_ack(epoch) >= n` | 60 s / 0.25 s |
| spool durable | `state.durable_seq > baseline` (checksummed v2 envelope) | 60 s / 0.25 s |
| PID exit | `kill -0` false after an identity-checked signal | 5 s / 0.1 s |
| empty idle | 10 s window, 0.5 s samples, every sample must satisfy the empty predicate | fixed, labelled observation |

The idle window is the only fixed-duration observation. It is a **bounded
observation window, not a proof of "never"**. A deadline miss is FAIL with the
last observed value, never PASS. Readiness is never "the socket file exists":
after a restart the old socket may still exist, so the API's `connected` state
is authoritative.

---

## 7. Truthful loss, ACK and identity semantics

- **Loss query is epoch-scoped, not service-scoped.** The `spool_epoch_change`
  marker is written with `service_id = 'unknown'`; the evaluator queries
  `capture_loss WHERE epoch = ? AND reason = 'spool_epoch_change'` and never
  filters by the case service. `test_lifecycle.py` proves a service-scoped query
  misses the marker (non-vacuity).
- **The marker's count is not a lost-packet count.** The row's range is the fixed
  marker `1..1`; its `count` is the reorder-window drop count at reset. The gates
  assert presence, reason, epoch and marker range only; they never quantify
  old-epoch loss.
- **ACK is epoch-keyed.** "Old epoch not ACKed" means the E1 `capture_ack` row is
  unchanged after E2 commits. Guard `acked_floor` may lag `durable_sequence`; the
  gates never assert equality.
- **One `capture_source` row per epoch** is structural (epoch is the PK); the
  gates verify count == 1 and that the row names the serving instance.
- **Duplicates are not observable as duplicate PKs.** Unique ids and
  `ON CONFLICT DO NOTHING` mean the honest gate is row-count stability plus
  per-epoch `capture_sequence` uniqueness/coverage, not "duplicate PK count".
  The evaluator uses the immutable `traffic_events_zstd` event log for sequence
  coverage and the message table for message rows.
- **Empty new spool.** Core learns the epoch from the first delivered batch, so
  the reset row is deferred until the first event. The idle window proves the
  stream opened without error and stayed idle; it does not prove "no batch
  forever". No data is lost because none exists.

### Read-only database decoding

Core registers the `hydra_text` zstd decompressor inside the Rust binary; a plain
SQLite connection does not have it. The evaluator therefore registers a
read-only Python UDF that shells out to `zstd -d` for the `_zstd` base tables, as
the repository already documents for read-only diagnostics
(`docs/multi-backend-gate3-diagnosis.md` §5b). If `zstd` is absent, preflight
records `zstd_present` NOT RUN and the case cannot be accepted. The evaluator
never writes to the database; `capture_source`, `capture_ack` and `capture_loss`
are queried directly and every snapshot opens `mode=ro`.

---

## 8. Ownership, cleanup and secrets

- Only PIDs recorded by `track_pid` are ever signalled; every signal re-checks
  the `/proc/<pid>/stat` start time and executable. No `pkill`, no production
  PID, no wildcard.
- **Restart pidfile safety (fix round 1).** The Guard pidfile is removed before
  every spawn, but only when it is inside this run's lab root and is a plain
  file. A new PID is registered only after it is numeric, live, descended from
  the launcher this invocation started, fresh (its start time is at or after the
  launcher's), and (for netns children) running the expected binary inside the
  expected network namespace. An empty, dead, stale, foreign or unproven PID is
  a hard bounded failure; it is never registered, refreshed or signalled. This
  closes the stale-pidfile/PID-reuse path in the previous revision.
- The lab runs in a private mount namespace (marker
  `_HYDRA_GUARD_LIFECYCLE_PRIVATE_MNTNS`); a pre-existing `/run/netns` mount is
  left untouched and verified. The lab root is a host path under
  `/root/hydra-guard-lifecycle-*` so evidence survives.
- A spool reset removes only `$LAB_ROOT/guard/spool` after checking that the
  absolute path starts with `$LAB_ROOT/`. It never deletes an older production
  spool or any state outside this run's lab.
- The lab is kept on FAIL/NOT RUN and by default; it is removed only with
  `--remove-lab`, a fully green exit, and a marker-owned root.
- The password is generated in memory, passed to `bootstrap_user.py` and the
  lifecycle API helper on **stdin**, and unset immediately after. It is never in
  argv, the environment, a log, a status reason or an artifact. The access token
  is kept in memory only. The JWT key is removed by cleanup.
- No fixture payload is derived from observed production traffic; the TCP
  fixture is the existing bounded synthetic team1 fixture.

---

## 9. Static checks (run now; no network, mount or Hydra)

```sh
bash -n tests/operator/guard-lifecycle/driver.sh
bash -n tests/operator/guard-lifecycle/lifecycle_lib.sh
bash -n tests/operator/guard-lifecycle/cases.sh
bash -n tests/operator/guard-lifecycle/test_shell.sh
python3 -m py_compile tests/operator/guard-lifecycle/lifecycle.py \
  tests/operator/guard-lifecycle/test_lifecycle.py
bash tests/operator/guard-lifecycle/test_shell.sh
python3 tests/operator/guard-lifecycle/test_lifecycle.py
```

Current counts after fix round 6: **136 Python tests** and **148 shell checks**.
Fix round 6 adds 9 Python tests for the same-source upgrade ACK/durable gate and a
real run-4 evidence replay; the shell count is unchanged. The pure tests cover the
acceptance/matrix contract, the hard-coded gate contract, the epoch-scoped loss
SQL (including the service-scoped non-vacuity check), the gate pass/fail
variants, the bounded wait predicate with a fake clock, refusal/planning logic,
dry-run purity, secret handling, staged-identity field selection, a
read-transaction atomicity test under a concurrent writer, the named-netns
**regular-file** inode reader and numeric-inode comparison, the upgrade
ACK/durable same-source comparison, and subprocess CLI checks for `gates`,
`snapshot`, `gate-names` and `acceptance` plus in-process fake-client checks for
`wait-guard`/`status`.

**Named netns identity (fix round 2).** A named netns entry under `/run/netns` is
a **bind mount (a regular file)**, not a symlink, so both readers use
`stat -L -c '%i'` and the resolver compares numeric nsfs inodes, failing closed on
an empty/unproven side. `LIFECYCLE_NETNS_DIR` is assigned from the host
`NETNS_DIR` at source time and is **not** read from the environment; only a pure
test may point it at a temporary regular-file stand-in. The positive resolver and
start-helper checks use a **non-empty** expected netns.

**No test opens a listener, socket, UDS or network connection, and no test
starts Hydra, a capture fixture, a mount, a netns or BPF.** The `wait-guard`
test substitutes an in-process fake `ApiClient`; the `snapshot` test uses a
temporary SQLite file and the `zstd` CLI. The `lifecycle_start_in_netns` shell
test stubs `ip` and uses a harmless `sleep` child, so it proves the pidfile/
freshness/foreign-PID logic without privilege. The RED/GREEN logs are in the fix
report package; they are not runtime evidence.

---

## 10. Explicit NOT RUN list (no pass claim)

- **All five runtime cases** — `guard_restart_same_epoch`,
  `guard_restart_new_epoch`, `guard_restart_new_epoch_empty_spool`,
  `core_restart`, `upgrade_in_place` — **NOT RUN**. No restart, recovery,
  upgrade or release claim follows from this harness.
- **Host hygiene** — `host_hygiene_operator` is pending NOT RUN until the
  operator runs the post-run `lifecycle.py finalize` with an independent
  outside-the-namespace measurement. It is never a raw-status PASS.
- **Run-1 case 1** — the real run-1 status is kept but is **not** accepted or
  reinterpreted: it still carries the historical duplicate row and the old
  self-claimed host gate. A fresh case execution after review is required.
- **Upgrade without a distinct approved pair** — explicitly NOT RUN, exit `3`,
  never a same-artifact "upgrade".
- **Old Guard 4438e6f0 as a serving build** — refused as pre-fix for cases 2/3
  and as the new side of an upgrade. It is allowed only as the **old starting
  binary** of an approved old→new pair (bounded TCP same-epoch
  `upgrade_in_place`); it is not the fix.
- **UDP** — out of scope; the known UDP defect is unresolved and separate.
- **gRPC probe** — not used and not needed; the authenticated Core REST
  `/api/v1/system/guard` view is the status surface.
- **Production release** — not approved; the current Guard is a bounded
  validation TEST pin.
- **Prohibited runtime** — no listener/socket/UDS/Hydra/fixture/mount/netns/BPF
  was run by any test; the in-process fake client and the stubbed `ip` are not a
  runtime execution.

This harness is **source-level only** until an independent review and the
separate team1 execution produce artifacts. The harness author does not claim
that any restart/upgrade case passed, and does not claim that this new artifact
has been reviewed.
