# Guard team1 acceptance driver — independent safety/correctness review

**Date:** 2026-12-04
**Reviewer:** independent subagent (source-only; nothing executed)
**Scope:** `tests/operator/guard-team1/{driver.sh,lib.sh,embed_object.py,fixture.py,`
`bootstrap_user.py,verify.py,selftest.py,README.md}` and
`docs/guard-team1-acceptance.md`. Review only; no driver, network, SSH, BPF,
Guard/Core process, fixture, or privileged action was run.

## Verdict

**REQUEST CHANGES — do not hand to the operator yet.** The safety architecture is
sound and the TCX-chain proof is genuinely discriminating, but four Important
defects remain: one makes the capture-chain phase unable to ever pass, one lets
unapproved/incompatible binaries execute despite a recorded FAIL, one kills
recorded PIDs without PID-reuse protection, and one mounts bpffs in the host
mount namespace instead of a private one. Each has a small fix.

Runtime authorization is **not** implied. Verifier load, attach, capture,
byte-integrity, SIGKILL and mirroring remain **NOT RUN**.

## Reviewed identity (sha256)

| File | sha256 |
|---|---|
| `driver.sh` | `7181b82a29c72ce9153f211f81ed3044cb5bebd35677d544b00f66266d9d4f19` |
| `lib.sh` | `eb11ad2efe81057e5c52a241f71f1c3fd99f88d3ffa6d11d4f8160bdaeb927d3` |
| `embed_object.py` | `547ae5d5b45b1aea088659ae17548d4f29f9712955300046a723c2c2ab1a5eba` |
| `fixture.py` | `91d9ba3348807df564b0a2b0682e86228724d47fa43575ede32c7790c4891ba3` |
| `bootstrap_user.py` | `3b357abac343bb92a586164533797ff6d4108ceee8e6e2152c3512202833ea9c` |
| `verify.py` | `5285eb404bcc54e19e3e85817c5e10082c21df4d428de7956c6800c05202aaa4` |
| `selftest.py` | `9e787849d6df7ef7f808a89fcbf01225e546587f15d8290d784064278baa583e` |
| `README.md` | `fb7d89ba59b406989de4f7424ae4d6b2d0dc192ce1295bd3308a31bfdea150b4` |
| `docs/guard-team1-acceptance.md` | `6370e357084640f9fd52e926433a42bd60249ca965d32b674931dbb0d0eed584` |
| `config/guard.example.toml` (expected by the driver) | `d57660d21a4776b8afdeedfc49fffa0ba98a424d5c0da0db170ac230737fcbea` |

The expected config hash matches both the repository file and the repacked
bundle copy, so the `guard_example_config` gate will pass (the "repack pending"
note in the acceptance doc is now stale). The Core unit in the repacked bundle
carries `SupplementaryGroups=hydra-guard`, so the earlier P1 is fixed.

## Independently verified (static only)

- `bash -n driver.sh lib.sh` — clean. `compile()` of all five Python files — clean.
- `python3 selftest.py` — 4/4 pass (payload, preview, fixture evidence, ELF
  locator).
- `embed_object.py list` on the bundle binary — exactly one `EM_BPF` object,
  offset 488390, 171008 bytes, `56585906…3967f`.
- CLI surface actually exists: Guard `--check` (`apps/hydra-guard/src/main.rs:21-23`,
  returns before socket/attach at `:52-56`); Core `--guard-socket`, global
  `--database`/`--key`, `serve --snapshot/--listen/--origin`
  (`apps/hydra-core/src/app.rs:14-54`); `create user` with the prompt path
  (`users/creation.rs:120-127`, a single `Password: ` prompt).
- `Crypto::load` creates a 0600 key when absent (`infrastructure/crypto/mod.rs:19-41`),
  so the driver need not pre-provision it.
- DB gates use the real schema: `capture_source(epoch,backend_kind,instance_id,…)`,
  `capture_ack(spool_epoch_id,last_committed_sequence)`,
  `capture_loss(service_id,reason,count)`, `traffic_{flows,messages,events}_zstd.service_id`
  (migrations 0025/0028/0031). `ack > 0` plus per-service row counts make them
  non-vacuous.
- API field names `preview`, `preview_truncated`, `coverage_state`,
  `entire_parse` are real (`ingest/projection.rs:236-245,199-212`);
  flow `transport` is an integer 1/2 (`proxy.proto:74-78`,
  `ingest/tests.rs:251`).
- TCX-chain discriminator is real: in Linux 6.8 `tcx_run()` stops on any code
  other than `TCX_NEXT`, and `sch_handle_ingress/egress()` skip `tc_run()`
  (the classic filter) unless the result is `TC_ACT_UNSPEC`. So with the old
  `TC_ACT_OK` the classic counter could not advance; with `TCX_NEXT` it must.
  The out-of-scope gate therefore tests the chain, not just a scope counter.

## Important findings

### I1 — `verify.py` reads a flow key that does not exist, so the decoded gate can never pass
`verify.py:216` uses `flow_id = flow.get("id")`. Flow rows are keyed
`flow_id` (frontend `features/traffic/traffic.ts:27`; legacy row in
`traffic/retention_tests.rs:210`; the list SQL only adds
`favorite/raw_history_state/decoded_incomplete/blocked/has_flag`). `get("id")`
is always `None`, so every flow is skipped, `messages` stays empty, and
`udp_zero/udp_four/udp_127/udp_128/udp_129/tcp_binary/preview_truncation` all
evaluate False. `decoded_preview_and_coverage` therefore always FAILs — while
`preview_bound_128` and `no_full_stream_claim` pass vacuously on the empty list.
**Fix:** `flow.get("flow_id")` (optionally `flow.get("flow_id") or flow.get("id")`).
**Regression:** extend `selftest.py` with a synthetic `Page` item keyed
`flow_id` and assert the id is extracted (no network needed).

### I2 — a recorded preflight FAIL does not stop the binaries from executing
`driver.sh:836-841` calls `glibc_check`, `kernel_check`, `verify_binary` and
`check_route_conflict` with the result discarded (`|| true`, `then :`), records
them again at `:857-876`, and then runs the phases at `:878-889` regardless.
Consequences: a wrong `--core-bin`/`--guard-bin` digest is recorded FAIL but the
binary is still executed (and `run_load_only` still extracts and loads its
embedded object); `glibc < 2.39` is recorded FAIL but `hydra-core` is still
launched (it would abort with a loader error); a kernel below 6.6 still reaches
the attach phase. The approval gate exists to prevent exactly this.
**Fix:** after recording the preflight block, if any of `core_binary`,
`guard_binary`, `glibc_2_39_or_newer`, `kernel_6_6_or_newer` is FAIL, refuse
before any phase (`die "preflight failed; not executing"`, or a dedicated
exit 1 that still keeps the lab for evidence).
**Regression:** with `--core-bin` pointing at a wrong-hash copy, a non-dry run
must exit non-zero **without** executing it (a stub script that writes a marker
file proves non-execution; no privileges needed).

### I3 — cleanup signals recorded PIDs without PID-reuse protection
`lib.sh:252` stores only the PID; `stop_pid` (`:260-275`) and the crash path
(`driver.sh:731`) signal it after `pid_alive` alone. If a child exits early and
the PID is recycled during the run, TERM/KILL hits an unrelated process. The
driver already records start times for production PIDs (`lib.sh:171-175`) but
not for its own children.
**Fix:** store `pid:starttime` (`/proc/<pid>/stat` field 22) in `track_pid` and
compare before every signal; skip with a warning on mismatch.
**Regression:** pure-shell unit check that a stale `pid:starttime` pair is
refused (no signal sent).

### I4 — the load-only bpffs is mounted in the host mount namespace
`driver.sh:343` runs `mount -t bpf none "$LAB_ROOT/load-only/bpffs"` directly;
there is no `unshare -m` anywhere in the driver or lib. The README's containment
claim and the review requirement are a *private mount namespace*. Impact is
bounded — a fresh mount with no propagation, `find /sys/fs/bpf` unaffected, and
the EXIT/INT/TERM trap unmounts it — but the entry is visible in the host mount
table during the run, and a SIGKILL of the driver leaves a stale bpffs mount
under `/root` that no trap can remove.
**Fix:** wrap the mount/load/verify/unmount block (`driver.sh:342-391`) in
`unshare -m --propagation private` so the mount and its pins die with the
namespace; alternatively add a preflight stale-mount check plus an explicit
documented manual `umount`.

## Minor findings

1. `--remove-lab` is parsed (`driver.sh:104`) but never read; the removal
   decision (`lib.sh:310`) uses only `KEEP_LAB` and the exit code, so a green run
   without `--keep-lab` deletes the evidence although `README.md:167-168` says
   removal happens only with `--remove-lab`.
2. `verify.py:235-253` matches previews by prefix, so the 129-byte gate can be
   satisfied by the 200-byte datagram and the 4-byte gate by any longer one.
   Compare exact preview length (`len(preview) == min(length,128)`).
3. `verify.py:327-335` `out_of_scope_not_received` is vacuous: it is given the
   in-scope client log, which never contains `scope="out_of_scope"` rows.
4. The chain proof covers out-of-scope only on ingress (`driver.sh:586-601`);
   in-scope covers both directions. Add one out-of-scope egress datagram for
   symmetric "unrelated policy" coverage.
5. `driver.sh:727,742` count `bpftool link show` in the host netns, where Guard's
   TCX links never appear, so `before_links` is always 0 and that clause is dead.
   The authoritative `bpftool net show` clause works; the doc should say so.
6. `bootstrap_user.py:62` writes the password to the pty immediately after
   `pty.fork()`; tty echo is still enabled until `rpassword` disables it, so the
   password can be echoed into the captured `output`. Only the last line is
   printed, so it normally never reaches the log, but disable ECHO (termios)
   before writing for a hard guarantee.
7. `approved_scope_check` (`lib.sh:98-107`) does not check the scope file's mode
   or owner; refuse group/world-writable and non-root-owned files.
8. `capture_after_counter_removal` (`driver.sh:658-672`) takes its baseline count
   while the first run's rows may still be flushing; wait for two equal reads
   before treating a later increase as new capture.
9. Stale docs: `docs/guard-team1-acceptance.md:90-93` still says the two-process
   deployment is "blocked until P1 is confirmed" — the repacked Core unit now has
   `SupplementaryGroups=hydra-guard`. The README should also state explicitly
   (as the acceptance doc does) that the lab's same-uid 0600 socket does not
   prove the production 0660/separate-uid path.
10. `README.md` "Run" copies only `driver.sh` implicitly; the driver needs
    `lib.sh` and the five Python files beside it. Add an explicit "copy the whole
    `tests/operator/guard-team1/` directory" step.
11. During the run Core listens on a random `127.0.0.1` port. Baseline/postflight
    catch leftovers, but the "no listeners changed" claim should say "no
    production listener; a transient loopback lab listener exists".

## Positive findings

- Refusal paths are genuinely fail-closed on the important properties: requires
  `10.58.57.1` on a local interface plus an explicit non-symlink attestation;
  fresh lab root under a fixed prefix created with atomic `mkdir` and a marker;
  removal requires the marker *and* no process referencing the root; cgroup v2
  bounds proven from `memory.max`/`cpu.max` (v1 refused).
- No wildcard kill and no host mutation: every `ip`/`tc`/qdisc change is inside a
  private netns or `ip -n`, `iptables-save`/`nft list` are read-only, and no
  production unit, DB, address, route or firewall is touched.
- The chain gate is a real discriminator, not a scope counter (see above), and
  `capture_after_counter_removal` additionally proves capture does not depend on
  the classic filter.
- Status semantics are honest: `NOT RUN` is distinct from PASS, `final_exit_code`
  returns 3 when anything is unproven, and the mirror stage is never faked.
- Secret handling is mostly right: password over stdin/pty only (never argv or
  env), lab JWT key created 0600 by Core, removed on cleanup, artifacts carry
  counts only.

## NOT RUN / conditions

Verifier load, TCX attach, `TCX_NEXT` proof, 0/4-byte UDP and TCP byte
integrity, saturation/loss, mirror collector/archive, SIGKILL detach, and any
team1 execution are **NOT RUN** by this review. After I1–I4 are fixed and the
script hashes above change, the driver needs a delta re-review; only then may
the operator run the documented `systemd-run` command on team1. This document
authorizes nothing on the VM.

---

# Delta re-review — I1–I4 repair

**Date:** 2026-12-04 (second pass)
**Owner response:** `docs/guard-team1-acceptance-review-response.md`

## Verdict

**APPROVE_DRIVER_FOR_SCOPED_TEAM1_PHASES.** All four Important findings (I1–I4)
and every minor are addressed in the actual driver wiring, not only in new
helpers. No remaining safety or false-PASS defect was found. Five non-blocking
robustness notes follow; none requires a change before the first scoped run.

This approves the driver source for operator execution on team1 under the
documented `systemd-run --scope`. It authorizes nothing by itself: verifier load,
TCX attach, capture, byte integrity, SIGKILL detach and mirroring remain
**NOT RUN**.

## Reviewed identity (sha256, current files)

| File | sha256 |
|---|---|
| `driver.sh` | `eb863fef0928cd3e1c56cd70ba0c77f5d8cd9d01d09784065542d8e85c0a4bc0` |
| `lib.sh` | `72660a93af93d4870f34e06473c191488b0f0ae795187b9963afbd63fc84d25e` |
| `load_only_inner.sh` | `88eb8f6e2f20fa34abbf1fd9bb2f1a22436cf0d09c3dac073efe765f009ffb9c` |
| `embed_object.py` | `547ae5d5b45b1aea088659ae17548d4f29f9712955300046a723c2c2ab1a5eba` (unchanged) |
| `fixture.py` | `7a1b293204218743be42cd2efc9b393a2bbdf298e8d6cf46e8cb4b5b1c3b118e` |
| `bootstrap_user.py` | `6c7ef600a0135aee00898e79e4de3c947c7d64e82f6eaa6d380467e54c3d3ff2` |
| `verify.py` | `891183241596ce16fd0b5121b1623ae62039ccc65a4be9bf9d7c7753cda8fa3f` |
| `selftest.py` | `ae87f1e2a0d05657d268dddb913da0db186077feb1e2f332c3655f279d45a806` |
| `test_shell.sh` | `3adfa4920e2bf9b43acd28bddfdd003ebe189c2093fa43bd81155480b93f3af6` |
| `test_verify.py` | `3fdf459ae770469e213885741de65fb61ebba7c6259170cb3652de5a67b9986c` |
| `test_secret.py` | `63b5e28c0a4adb70add9d63df3d94a29401dc78ac0218d453dd181fa26a234da` |
| `README.md` | `3f9a9cfb4eb736122420cde40cbb389179fe6650e92eeacae4f2a72b517ec942` |
| `docs/guard-team1-acceptance.md` | `a6c7a2841dba2b7704ad6345708df160aabf658eebf84e4338003461d2280192` |

Approved release inputs the driver pins: archive
`9127b193d6996ff20bee51181f9246a781c215ef88c748312f4c6987147c8673` (12 entries,
no secrets, no stale object); `hydra-core` `db59dfc9…e0612a`; `hydra-guard`
`16ca775f…92ca7503`; object `56585906…c3967f`; config `d57660d2…7fcbea`. I
re-hashed the FINAL archive and its members; binaries, config and both units
match, and no old object or archive is referenced.

## Independent checks performed (pure/static only)

- `bash -n` on `driver.sh`, `lib.sh`, `load_only_inner.sh`, `test_shell.sh` —
  clean. `compile()` of all seven Python files — clean.
- `test_shell.sh` 37 checks, `test_verify.py` 11 tests/26 checks,
  `test_secret.py` 2 tests/6 checks, `selftest.py` 4 checks — all pass.
- `embed_object.py list` on the bundle binary — one `EM_BPF` object, 171008 B,
  `56585906…`.
- Wiring probe through the production helpers: `preflight_record` → the file
  `preflight_verdict` reads → `ok`, then a `FAIL` row → `fail`; `result_count`
  counts it. Writer and reader agree.
- Confirmed the tests import the real modules (`source lib.sh`, `import verify`,
  `import bootstrap_user`), not copies.

## I1 — decoded-API gate (fixed, verified)

`verify.py:52-55` `flow_id_of` reads `flow_id` (with `id` only as fallback), and
`run_api:334` uses it, so the per-flow message fetch works. `evaluate_api:202`
is a pure evaluator: empty data fails `records_present` and every length gate;
`rows()` matches exact `body_bytes_seen` so 129 cannot be satisfied by 200;
`udp_gate` requires both directions with preview length `min(len,128)` and a
truthful truncation flag; `udp_zero_flow_distinct` requires a dedicated
zero-source flow. Field names are real in the product: `body_bytes_seen`
(`ingest/projection.rs:169`), `coverage_state` (`:212`), `spool_epoch_id` and
`capture_sequence` are stamped on the durable path (`ingest/mod.rs:94-101`,
called from `repository.rs:1972`), `protocol_id="raw"` and `entire_parse=false`
(`telemetry/encode.rs:254,262`), transport `1|2` (`proxy.proto:74-78`).
Coverage is a per-message snapshot (`flows/table.rs:1031`), so 0/4/127/128 are
`complete_for_scope` and 129/200 are `partial`, matching the gate. The tests
assert all of this on synthetic rows.

## I2 — fail-closed preflight (fixed, verified)

`driver.sh:962-981`: `preflight_checks` writes `PREFLIGHT_FILE`, then
`preflight_verdict` returns `ok|fail|incomplete`, and only `run_phases ok …` may
call `dispatch_phase`; otherwise every selected phase is recorded `NOT RUN`
(`:977-980`). `preflight_checks` (`:223-251`) executes no approved binary: it
only calls `getconf`/`uname`/`bpftool version`/`sha256sum`/`ip route show`, and
the lab is created and baselined before any phase. The shell tests prove a
`fail` and an `incomplete` verdict never invoke the phase callback, and I
independently confirmed the writer/reader round-trip. A wrong binary hash, old
glibc, old kernel or route conflict therefore blocks execution.

## I3 — PID-reuse-safe signalling (fixed, verified)

`lib.sh:337-377` records `/proc/<pid>/stat` start time and the resolved
executable for every owned PID; `signal_pid_checked:405-416` refuses an unowned
PID, a changed start time or a changed executable before sending. Both cleanup
routes use it: `stop_pid:418-433` (TERM then KILL) and `run_crash`
`driver.sh:831` (`SIGKILL`). `start_in_netns:458-469` writes the real child PID
via a pidfile and tracks both the launcher and the child; `refresh_exe` updates
the executable after exec. The crash gate is additionally guarded by program
identity, so it never claims detach from an exit status alone.

## I4 — private mount namespace (fixed, verified)

`driver.sh:405-406` runs `unshare -m --propagation private bash
load_only_inner.sh`; `load_only_inner.sh:31-62` mounts the bpffs, creates the
throwaway netns, loads/pins, unpins, unmounts and deletes the netns entirely
inside that namespace, so a driver SIGKILL destroys the mount rather than
leaving it on the host. `capture_snapshot` now records the mount table
(`lib.sh:286-287`) and `compare_baseline` asserts `production_mounts_unchanged`
and `no_stale_lab_mount` (`:307,323-329`). The driver never calls `mount -t bpf`
in the host namespace (static assertion in `test_shell.sh:155`). The lab still
runs Guard as root, which has `CAP_SYS_ADMIN`; this is test-only and does not
change the production unit (`CAP_BPF`+`CAP_NET_ADMIN` only).

## Minors — all verified

- `--remove-lab` gates removal via `should_remove_lab` (`lib.sh:461-468`,
  `on_exit:480-494`); evidence preserved by default, removal needs explicit flag
  + green + marker + no live reference.
- Exact preview length replaces prefix matching (`verify.py:255,269`).
- Out-of-scope is a separate client log with its own `sent`/`exchange` rows
  (`verify.py:378-424`); the in-scope log cannot satisfy it.
- Out-of-scope is proven in both directions: the fixture echoes on the extra UDP
  port (`fixture.py:106,164-166`) and the driver asserts ingress and egress
  counter deltas (`driver.sh:650-672`).
- `bpftool` inspection runs inside the target netns and uses both program ids
  (`driver.sh:812-863`); the dead host-netns clause is gone.
- pty echo is cleared in parent and child before the password write
  (`bootstrap_user.py:29-33,54,75-85`).
- Scope file must be a regular, non-symlink, root-owned file under `/root` with
  no group/world bits and the required content (`lib.sh:110-138`).
- Counter-removal baseline uses `stable_count` (`driver.sh:566-579,720-742`).
- Stale P1 note removed; README states the lab does not prove the production
  separate-uid path (`README.md:141-144`, acceptance §4).
- README instructs copying the whole directory (`README.md:51-61`) and states
  the transient loopback listener (`:140`).

## Non-blocking robustness notes

1. `udp_zero_flow_distinct` requires exactly one zero-source flow
   (`verify.py:280`). Both in-scope runs reuse the same zero source port; if the
   UDP flow expires (`udp_idle_ms=10000`) between them, a second flow appears and
   the gate would FAIL on a working capture. Suggest raising `udp_idle_ms` in the
   generated lab config or accepting `>= 1` zero-source flow with a zero-length
   message. False-FAIL only; no safety or false-PASS impact.
2. If the driver itself is `SIGKILL`ed outside a cgroup that kills its children,
   the capture-phase Core/Guard/fixture children could be orphaned. The
   documented invocation uses `systemd-run --scope`, whose cgroup kill reaps
   them; the load-only mount is already safe. Worth stating in the README that
   the scope is required for child reaping.
3. `--dry-run` prints glibc/kernel warnings but still exits 0
   (`driver.sh:953-957`). It creates nothing, so this is only a UX caveat;
   consider exiting `3` when a preflight value is already known-bad.
4. `no_full_stream_claim` treats a missing `entire_parse` as "not claimed"
   (`verify.py:300-302`). Guard always sets `false`, so this is not reachable in
   the lab; a stricter check could require the field present.
5. `check_route_conflict` inspects only the main route table and host addresses
   (`driver.sh:199-221`); a conflict confined to another table or netns is not
   detected. The lab uses its own netns on a dedicated /30, so the risk is low.

## NOT RUN / conditions

Verifier load, TCX attach, `TCX_NEXT` chain proof, 0/4-byte and 127/128/129
capture, byte integrity, saturation/loss, SIGKILL detach, mirror
collector/archive, and any team1 execution are **NOT RUN** by this review. The
driver's own preflight must observe glibc ≥ 2.39 on the VM and will refuse
below it. `--phase crash` is the first green deliverable; `--phase all` exits 3
until the mirror stage exists. This approval is source-only and does not
authorize an operator run; that remains a separate, operator-authorized step.
