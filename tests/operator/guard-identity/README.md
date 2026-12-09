# Distinct-UID Guard socket-path stage (TB-05, Team2)

Bounded, independent runtime gate for the **already implemented** Guard
`0660` + `allowed_core_uid` path with Core and Guard as different **non-root**
numeric uids. It does not modify, extend or replace `tests/operator/guard-team1/**`,
`tests/operator/guard-lifecycle/**`, `tests/operator/guard-mirror/**`, product
source, pins, contracts, config or docs.

**Status: implementation + pure tests only. No runtime gate has been executed
for this file set.** Every runtime gate is **NOT RUN** until the operator runs it
on Team2 under the standing authorization. Nothing is built. No Proxy code is
used, built, deployed or tested.

- Target host: Team2 `10.58.57.3` (vmid `722`). The driver refuses any other
  host and refuses a host that also owns Team1 `10.58.57.1`.
- Reviewed TEST artifacts (copy-only; no rebuild):
  Guard `6f835ffa…`, Core `89f41a8c…`, object `013e95e4…`, example config
  `705c8eda…`, load helper v4 `6c1d94da…`.
- This is **not** a production release. Production release remains blocked on
  TB-02b runtime.
- Team2 M1 mirror run 3 is **DONE** (bounded managed-archive slice, all three
  cases green, acceptance `ok:true`). Team2 is free for this stage; do not run
  this stage concurrently with any other lab on Team2.

---

## 1. Files

| File | Responsibility |
|---|---|
| `driver.sh` | Orchestrator: `preflight`, `distinct-uid`, `postflight`, `all`, `--dry-run`. Private mount namespace, owned netns/veth, PID start-time/executable identity, `/opt` exec staging, fail-closed cleanup, evidence finalisation. |
| `uid_lib.sh` | Self-contained lab helpers. Does **not** source `guard-team1/lib.sh` (its readonly Team1 constants cannot be repointed). Lab/evidence/exec path decisions, mode/ownership checks, the `exec_stage_permitted` probe runner, PID identity, bounded cleanup, evidence writers. The evidence tree is created from an explicit `EVIDENCE_LAYOUT_SUBDIRS` array (one `0700` directory at a time, symlink/non-dir/ownership fail-safe); a brace expansion split across newlines is what blocked Team2 run 1. |
| `uid_config.py` | Pure renderer/validator for the Guard TOML and Core snapshot, plus the exact launch (`setpriv` / `uid_exec.py`) argv builders and the `launcher_problems` invariant. |
| `uid_exec.py` | The verified privilege-drop exec shim: empties the capability sets by the kernel's uid-transition rule, re-reads its own `/proc/self/status` and refuses to exec unless the measurement matches. |
| `uid_probe.py` | Pure `/proc` status and capability parsers, peer-decision model, real access probes, secret scanner, read-only SQLite evidence queries, source manifest, lab-id collision decision, and the host-capture completeness verifier. |
| `uid_connect.py` | Narrow owned-lab-only Unix connect probe: validates the exact `<lab>/run/guard.sock` path, writes **zero bytes**, and classifies `eacces` / `connected_then_eof` / `connected_open` / `refused` / `timeout` / `unavailable`. Not an application client. |
| `uid_api.py` | Bounded Core HTTP client for the **existing** auth/API endpoints; the access token stays in memory and is scanned for, never printed or written. |
| `verify_uid.py` | Gate evaluator and acceptance contract over a finished evidence directory. Writes `status.tsv` and `gates.json`; `acceptance` re-hashes status, source, case and artifacts. |
| `evidence/host-snapshot.sh` | Read-only host snapshot/compare: listeners, containers, routes, BPF inventory, qdisc, iptables/nft, mounts, production PIDs, `/etc/passwd`, `/etc/group`. |
| `test_uid.py` | Pure and producer-level tests (parsers, config, argv, access, SQLite, gate contract, acceptance). |
| `test_shell.sh` | Pure shell tests + `--dry-run`; asserts no forbidden shortcuts and the exact capability/supplementary-group argv. |

Reused **unchanged, read-only** from `guard-team1`: `fixture.py`,
`bootstrap_user.py`, `embed_object.py`.

---

## 2. What this stage proves (when run on Team2)

One fresh lab per transport (`tcp`, `udp`). Each lab runs:

1. **Positive** — Core uid `61002` (primary gid `61002`, supplementary shared
   gid `61000`) connects to the Guard socket, the Guard applies the one-service
   observe snapshot, the fixture round-trips, Core commits scoped traffic rows,
   advances the durable capture ACK, and the audit `users.list` row names the
   JWT user.
2. **Boundary** — Guard uid `61001` cannot read the Core DB/JWT key; Core uid
   `61002` cannot read Guard state/spool; an untrusted child uid `61005` cannot
   read either and holds no capabilities; no BPF pin appears.
3. **Negative** — three **real Core processes** act as the wrong peer, each
   paired with a narrow OS connect probe that sends no bytes:
   - uid `61003` (not in the shared group): the OS connect must return `eacces`;
   - uid `61004` (in the shared group): the OS connect must succeed
     (`connected_open`/`connected_then_eof`) and the Guard must drop the peer;
   - uid `0` (root, DAC override): the OS connect must succeed and the Guard
     must drop the peer because peer uid 0 is not `allowed_core_uid`.

   The gate combines the OS connect category with the real Core producer row
   (`refused_connect_eacces` for 61003; `refused_status` after an accepted
   connect for 61004/root). A Core message alone is **never** accepted as proof
   of an accepted-then-dropped peer: it is `NOT RUN`/INCONCLUSIVE. No telemetry,
   ACK, Guard applied revision, instance/epoch or flow counter changes during
   any negative probe. A second positive round trip after the refusals proves
   the authorized Core path still works.
4. **Secrets** — the lab password is supplied on stdin only (never argv, the
   environment, logs or artifacts); the JWT is scanned for in memory, logs,
   status and artifacts and is never written.
5. **Cleanup** — the owned processes, netns and veth are released, the lab root,
   the private 61003 root and **both `/opt` exec stages** are removed, the
   driver's **private-namespace** mount table is compared before/after inside
   that namespace, the **external host** before/after digests are captured and
   attested in two phases, and `artifacts/exec/opt-residue.json` proves no owned
   `/opt` root remains. The finalised status/source/case/artifact hashes are
   bound in `run-bindings.json`.

### Lab-id availability

Before any lab is created, the driver probes `getent passwd`, `getent group`,
`/etc/passwd`, `/etc/group`, and the live process table for the exact candidate
range `61001..61006` / `61000..61006`. Any existing account, group or live
process owning a candidate id fails the preflight. This is a read-only probe:
the harness never creates, changes or deletes a global user or group. uid 0 is
deliberately **not** part of the unused-id check (root is the negative peer and
is by definition an existing account).

### Numeric UID/GID launch probe (`numeric_uid_launch`)

The lab ids deliberately have **no** passwd/group entry, so `id -u <num>` can
never resolve them. Team2 run 2 proved that defect: `numeric_uid_resolution` was
mutually exclusive with `lab_ids_available` and could not pass on any host. It
is retired and replaced by `numeric_uid_launch`, which performs what the case
phases actually do:

- after `lab_ids_available` is clean, launch a fixed, trusted, read-only helper
  (`uid_probe.py self-identity`, zero arguments beyond the subcommand) through
  the reviewed `uid_exec.py drop-exec` shim as each bare numeric uid/gid. The
  shim runs as root, empties the capability bounding set, clears the ambient set
  and only then drops supplementary groups, gid and uid (see
  §4a — "Why `setpriv` alone is not enough"), and it refuses to exec unless its
  own `/proc/self/status` shows every capability vector empty;
- the child reads its **own** `/proc/self/status` and reports Uid/Gid/Groups and
  the capability vectors; the harness compares that measurement — never the
  expected argv — against the reviewed whitelist (6 roles, `61001..61006` /
  `61000..61006`);
- a missing/short/mismatched field, an unexpected or missing supplementary
  group, a non-zero capability vector in the probe child, a non-zero exit, a
  timeout (2 s per child, ≤12 s total) or an unreadable report is a **FAIL**;
- each child is waited for before the next, and the collision probe is re-run
  after the launch to prove no transient child was left behind under a lab uid;
- evidence: `artifacts/identity/numeric-launch.jsonl` plus one
  `numeric-launch-<role>.json` per role, carrying the measured values and the
  `/proc/self/status` source.

The helper and the exec shim are staged once into a root-owned, non-writable
`/run/hydra-guard-uid-probe-<token>/` directory (helper `0755`, shim `0600`,
both marker-checked) and removed on exit. This proves the **numeric exec works**;
it deliberately does **not** prove the Guard/Core capability outcome, which stays
with the `uid_guard_caps_exact` / `uid_core_caps_exact_zero` case gates.

### Preflight row contract (16 rows)

A preflight report is exactly these 16 rows, in this order, once each:

```
required_tools, capsh_available, bpftool_inventory, kernel_tcx, glibc_core,
cgroup_swap_bound, cgroup_memory_bound, cgroup_cpu_bound, host_is_team2,
host_not_team1, lab_ids_available, numeric_uid_launch, run_traversable,
approved_scope, exec_stage_permitted, guard_embeds_object
```

`preflight_row` refuses an unknown name and a repeated name, and
`preflight_require_complete` refuses to produce a verdict if any contracted row
is missing. The distinct-uid phase runs the same reviewed preflight (it is no
longer a second, divergent copy of the checks).

### `exec_stage_permitted` — exec filesystem and per-role exec permission

Team2 mounts `/run` `rw,nosuid,nodev,noexec` (Team2 run 4), so a `0755` binary
placed under `/run` is denied `execve` **even for root**. Preflight's
`numeric_uid_launch` could not see that because its only `setpriv` target was
`python3` in `/usr/bin`, which merely *reads* the `/run` helper. Round 7 adds the
missing measurement.

The gate sits after the cgroup/host/collision/traversal/scope checks and before
any case resource. It:

1. resolves the **actual** covering mount for the canonical stage path from the
   real `/proc/self/mountinfo` (longest mount-point prefix, not a substring
   guess) and requires the option field to carry `rw`/`ro` and **not** `noexec`;
   an absent `noexec` token alone is not accepted;
2. requires `/opt` to exist as a real, root-owned directory that is not a
   symlink, whose resolved path is itself, and that is neither group- nor
   world-writable;
3. creates two short-lived marked probe roots — `/opt/hydra-guard-uid-bin-<token>`
   (`0750 root:61000`) and `/opt/hydra-guard-uid-client-61003-<token>`
   (`0750 root:61003`) — stages a **copy of the trusted OS helper**
   (`/usr/bin/true`, SHA-256 recorded and compared) into each, re-reads the
   actual owner/group/mode before executing, and runs it through the reviewed
   `uid_exec.py drop-exec` shim (see §4a):
   - root, `61001:61000` and `61002:61002 + 61000` must execute the main copy.
     The root row is launched as `drop-exec --uid 0 … --allow-uid-zero`; without
     that declaration the round-9 shim refuses uid 0 by design and the row can
     never produce a record (Team2 run 7). No other row receives the flag;
   - `61003:61003` must be **denied** on the main copy (no shared group) with a
     real `EACCES`/`EPERM`, and must execute its own client copy;
4. removes both probe roots and requires them gone (a surviving root is a FAIL);
5. writes `artifacts/identity/exec-stage.json` with the mount decision, the
   helper source/staged digests, the measured per-role return codes, the
   **pre-exec capability record** each role's shim wrote and the cleanup result.

The verdict requires, for every role, the shim's own pre-exec record (`uid`,
`gid`, five capability vectors) to show empty `CapBnd`/`CapAmb`, and the
expectation is derived from the **reviewed role**, never from the record's own
`expect` field:

- **every non-root role** — all five vectors must be exactly zero;
- **`root` (uid 0)** — `CapInh`/`CapPrm`/`CapEff` are *recorded, not judged*.
  The kernel cannot strip uid 0, so the shim writes the root capability set it
  measured and the gate's only claim for this row is "root may execute the main
  stage". `CapBnd` and `CapAmb` must still be empty (the shim always empties
  them, so a non-empty one means the mechanism did not run), the record must
  still be `verified`, and the four uid/gid slots must still be `0`.

A missing record, an unverified mechanism, rc 124 (timeout), rc 125 (shim
verification failure), rc 127 (missing target) or a denial whose errno is not
`EACCES`/`EPERM` is a **FAIL** — never a denial, never a pass. A non-root record
that claims `expect: "root"` is still judged as a non-root row.

It never launches Guard/Core, binds a socket, changes a mount, remounts, bind-
mounts or uses `ld-linux`. If no exec-capable `/opt` is available, the row FAILs
and the case is refused — there is no escape hatch.

### Fixture role and the lab-root traversal rule

The lab root is `0750 root:61000`; traversal is granted to group `61000` only.
The fixture therefore runs as uid `61006` **with its own primary gid `61006`
and the shared group `61000` as a supplementary group**
(`python3 <lab>/tools/uid_exec.py drop-exec --uid 61006 --gid 61006 --groups 61000 -- …`), exactly like the
authorized Core. Its private `fixture/` directory stays `0700
fixture:fixture`, so the group grants traversal only — never read access to
Core or Guard state, whose directories are `0700 core:core` / `0700
guard:guard`. The launch argv comes from the single reviewed builder
(`uid_config.fixture_argv`), and the preflight `numeric_uid_launch` spec for the
fixture carries the same group so the measured identity matches the case launch.

**Both** fixture processes need that group: the server (`fixture_launch_argv`)
*and* the client (`driver.sh::run_fixture_client`). The client runs the same
staged `$LAB_ROOT/fixture/fixture.py`, and `$LAB_ROOT` is `0750 root:61000`, so
without the supplementary shared group uid 61006 can neither traverse the lab
root nor open the script and the positive round trip never starts. The fixture's
own directory is not widened for this; the group only grants traversal.
uid `61003` (no shared group) stays denied at the lab root, which is what
`uid_wrong_uid_refused` relies on.

**Documented group tradeoff.** Group `61000` is a *filesystem traversal and
read-only exec* group, never an authorization group. Guard, Core, the fixture
and the deliberately wrong-group negative peer `61004` all carry it, so all of
them can traverse the `0750` lab root and execute the `0750 root:61000` main
exec stage. That is intentional and is why the stage contains only reviewed,
root-owned binaries with no data, config, socket or secret. The product still
authorizes by numeric peer uid (`allowed_core_uid`), so `61004`'s group
membership lets it open the `0660` socket at the filesystem layer but the Guard
drops it before any handler. The fixture is not an authorized peer either. The
`61003` peer has no `61000` membership at all: it is denied at the lab root and
on the main exec stage, and reaches only its separate `0750 root:61003` client
stage. `61003` is never added to `61000` merely to execute.

The lab directory layout is one explicit table (`LAB_LAYOUT_SPEC`,
`relpath:uid:gid:mode`) used for both creation and the permission audit, so a
role's traversal requirement cannot drift from what is actually created.

### Host baseline capture

`capture_host` calls the real `evidence/host-snapshot.sh capture <dir>`, then
verifies the tree with a private helper (`uid_probe.py host-capture-verify`):

- all 14 captured files plus `digests.txt` must exist as **regular, non-symlink**
  files (the producer's two raw intermediates are the only other allowed
  entries);
- content is required only for the six observations the producer always writes
  something for: `facts.txt` (header block), `routes.txt` (a live host always has
  a route), `qdisc.txt` (per-device lines), `mounts.txt` (header plus table) and
  `passwd.sha256` / `group.sha256` (a hash or the `unavailable` marker). Every
  other observation may be **zero bytes** on a healthy host: `ss -H` and
  `docker ps --format` print no header, `bpftool prog show` prints nothing with
  no programs, and an empty bpffs, no BPF links, no Hydra process and empty
  normalized firewall rulesets are all normal. A tool *failure* is different —
  the producer writes an explicit marker line, which `compare` maps to NOT RUN;
- the manifest must be exactly the 14 expected basenames, one each, with no
  duplicate, stray, missing, malformed or non-basename entry. **Order is not
  constrained**: the digest set identifies the capture, so any permutation is
  accepted (the producer's own `sha256sum` line puts `facts.txt` last);
- every file's **bytes are re-hashed** (empty files included) and must equal the
  manifest entry, so "present but empty" is still proven captured while a
  truncated, altered or partial tree is refused. Hashing happens in Python over
  a whitelisted basename set; no shell `sha256sum` ever consumes a
  manifest-supplied name.

A wrong invocation, a script failure, an exit-0 capture with no files, a hollow
tree, a missing/extra/symlinked file, a bad manifest or a digest mismatch is a
**hard failure** before any startup attestation is written, so an empty
`artifacts/host/*` can never look like a captured baseline. The verification
report is written next to the capture (`artifacts/host/<side>.capture.json`), and
the startup and post-cleanup attestations carry **semantic completeness**
(`*_capture_complete`, the bound report hash, the manifest entry count and the
list of legitimately empty/marker files) instead of "every file non-empty".
`uid_host_unchanged` requires those flags on both sides, the bound
snapshot-script hash, the host-init measurement namespace and a non-decreasing
`collected` timestamp.

### Explicitly NOT claimed

- **Systemd unit behaviour.** The harness emulates the unit's ambient-capability
  launch; it does not run systemd. `uid_systemd_unit_behavior` is NOT RUN.
- **Checker/collector worker isolation.** This stage has no worker and no
  collector; `uid_worker_isolation` and `uid_collector_isolation` are NOT RUN.
- **TLS.** Core listens on plain loopback HTTP; `uid_tls` is NOT RUN.
- **Production account provisioning.** Numeric lab uids are used; no passwd or
  group entry is created or changed.
- **Actual OS peer credentials in a unit test.** The pure tests model the
  `SO_PEERCRED` decision; only the Team2 runtime produces machine evidence.
- **Any new auth feature.** Only the existing config/security paths are
  exercised.
- **A production installation or permanent unit.** The `/opt` exec stage is
  ephemeral and per case; nothing is installed, enabled or left behind.
- **A remount/bind/loader escape.** The harness never remounts `/run`, never
  bind-mounts an exec region, never uses `ld-linux`, and refuses if no
  exec-capable `/opt` exists. The exec capability itself is measured on Team2;
  the local tests use stubs only.

---

## 3. Product source constraints (read-only)

| Requirement | Source | What the harness relies on |
|---|---|---|
| Socket mode | `apps/hydra-guard/src/config/mod.rs:172`, `:242` | Only `0600` or `0660` accepted; TB-05 uses `0660`. |
| Allowed Core uid | `config/mod.rs:176`; `apps/hydra-guard/src/security/mod.rs:133-144` | Peer uid must equal `allowed_core_uid`; `None` means same-uid only. |
| Socket parent | `security/mod.rs:37-56` | Real directory, owned by Guard uid or root, not group/world writable. |
| Bind/replace | `security/mod.rs:62-84` | Existing socket replaced only if owned by this uid and not in use. |
| Peer filter | `security/mod.rs:151-178` | Wrong uid is dropped before any handler; group membership does not bypass the uid check. |
| Spool/state privacy | `crates/hydra-capture/src/spool/segments.rs:17-55` | Spool directory `0700`, owned by the process uid. |
| Core DB/key privacy | `apps/hydra-core/src/infrastructure/db/mod.rs:190-231`; `crypto/mod.rs:19-31` | DB and JWT key are `0600`, owned by the Core uid. |
| Capture source identity | `migrations/0031_capture_source.sql`; `guard_client/session.rs` | `capture_source.instance_id` is the Guard's own status identity. |
| Production capability model | `deploy/systemd/hydra-guard.service:27-28`; `docs/guard-release-artifacts.md:178-197`; DECISIONS047 | Guard gets exactly `CAP_BPF` + `CAP_NET_ADMIN` + `CAP_PERFMON`; Core gets none; Core has `SupplementaryGroups=hydra-guard` for the `0750` directory + `0660` socket. |

No source file is edited. The harness refuses a run if the reviewed pins do not
match.

### `/run` is data-only; executables live on `/opt`

Core/Guard/fixture/bootstrap cannot read a root-only evidence tree or a
root-owned artifact directory. They also cannot `execve` a binary under `/run`
when `/run` is `noexec` (Team2). Round 7 therefore separates the two concerns:

- **data / read-only helpers** stay under the traversable `/run` lab root:
  `tools/` root:shared `0750` with `bootstrap_user.py`, `uid_probe.py`,
  `uid_connect.py` `0640` root:shared; `fixture/fixture.py` `0700`
  fixture:fixture; `/run/hydra-guard-uid-p61003-<token>/` `0700` 61003:61003 for
  61003's private Core DB/key/snapshot. Python files here are
  only **read** by `/usr/bin/python3`; the `.py` file is never the exec target.
  61003 reads no script from its private root at all: the connect probe is
  started as root, validates the exact socket path, and drops to `61003` before
  any path access, so nothing writable by `61003` is executed or read as a
  helper.
- **executables** are copied into two ephemeral, strictly owned `/opt` roots:
  `/opt/hydra-guard-uid-bin-<token>/` (`0750 root:61000`; `hydra-guard`,
  `hydra-core` `0750 root:61000`) and
  `/opt/hydra-guard-uid-client-61003-<token>/` (`0750 root:61003`;
  `hydra-core` `0750 root:61003`). 61003 is **not** added to group `61000`:
  its filesystem denial depends on having no shared group, so it gets its own
  private exec root reached through its own primary gid `61003`. The directory
  is root-owned, not 61003-owned, so 61003 cannot replace the reviewed binary.

The executed file is re-hashed against the reviewed pin **before** any process
runs it. The PID identity additionally records the executable path, its
`/proc/<pid>/exe` SHA-256, owner, group, mode and start time, so
`uid_guard_identity` / `uid_core_identity` fail if the kernel executed bytes
that differ from the reviewed pin, a path outside the reviewed `/opt` prefix,
or a file that is not `0750 root:61000`. The same audit covers the three
negative peers: `61003` must execute the pinned Core copy from
`/opt/hydra-guard-uid-client-61003-<token>/hydra-core` with owner/group/mode
`0:61003:750`, while `61004` and root must execute the pinned main-stage copy
with `0:61000:750`. `uid_artifact_pins` fails if any of those executed-file
identities is missing or mismatched. The staged path is the reviewed artifact,
not a differently-sourced file. Neither
stage contains config, DB, socket, evidence or secrets. No path is
group- or world-writable and no path has any world bit. The 0660 socket is the
only group-writable object; the `tools/` copies are group-readable only so the
shared-group services can read them.

The reviewed Python helpers are **read**, not executed as ELF. Their staged
copies under `/run` are bound to the reviewed source bytes and to the exact
staged owner/group/mode in `artifacts/runtime-bindings.json`; the source gate
fails if a staged helper differs from its source or has a weaker mode. This
closes the "source manifest passed but the lab read a different script" gap.
The interpreter itself is the host `/usr/bin/python3` and is recorded as host
context, not as a reviewed product pin.

The stages are ephemeral per case: the preflight probe roots are removed before
the case, the case stages are removed during teardown, and
`artifacts/exec/opt-residue.json` records the `/opt` owned entries before and
after (both must be empty). `/opt` itself is never chowned, removed or
remounted.

---

## 4. Launch semantics (actual `setpriv` behaviour)

The Guard launch is:

```
setpriv --reuid 61001 --regid 61000 --clear-groups \
  --bounding-set=-all,+bpf,+net_admin,+perfmon \
  --inh-caps=+bpf,+net_admin,+perfmon \
  --ambient-caps=+bpf,+net_admin,+perfmon --nnp -- \
  python3 <lab>/tools/uid_exec.py verify-exec --expect guard -- \
  /opt/hydra-guard-uid-bin-<token>/hydra-guard --config <lab>/guard/guard.toml
```

`util-linux 2.42.4` `setpriv.c` applies, in order: `PR_SET_KEEPCAPS`,
`setresuid`, `setresgid`, `setgroups`, bounding set, inheritable set, ambient
set, then `execvp`. Raising the ambient pair needs `CAP_SETPCAP`, so it can only
happen before the uid transition — which is why Guard keeps this shape. The
process that `setpriv` execs is therefore *not* yet the decision that matters:
it is `python3 uid_exec.py verify-exec`, which reads its own `/proc/self/status`
and refuses to exec `hydra-guard` unless **all five** vectors are exactly
`CAP_BPF` + `CAP_NET_ADMIN` + `CAP_PERFMON`. The runtime gate then re-reads the
live `/proc/<pid>/status` and requires the same exact mask; `CAP_SYS_ADMIN`,
`CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH` are forbidden.

**Why `CAP_PERFMON` (DECISIONS047).** Team2 run 8 measured the embedded eBPF
object being refused by the kernel verifier — `BPF_PROG_LOAD` → `EACCES`, ending
`R5 tried to add from different maps, paths or scalars, pointer arithmetic with
it prohibited for !root`. The verifier permits pointer arithmetic on map/stack
pointers only when `allow_ptr_leaks` is true, which requires `CAP_PERFMON` (or
root); the reviewed object indexes a slice over a map value, so with the older
pair the load is refused and Guard serves *control only*. Earlier capture runs
passed only because Guard ran as root. The explicit user decision of 2026-12-08
records the triple as the attachment requirement instead of rewriting the kernel
object or running Guard as root. `CAP_PERFMON` is the **only** addition: Guard
still gets no other capability, and Core, the fixture and every other role stay
at zero.

**Version provenance (not a compatibility claim).** 2.42.4 is the `setpriv`
version on the development host whose source was inspected; it is **not** the
Team2 runtime. Team2 preflight (runs 1 and 2, 2026-12-05) observed **util-linux
2.39.3**, which advertises every flag this harness uses
(`--reuid/--regid/--groups/--clear-groups/--bounding-set/--inh-caps/
--ambient-caps/--nnp`). The ordering above is source-level reasoning for the
inspected 2.42.4 version only. Whether the Team2 2.39.3 binary applies the same
order is **NOT RUN** and is **not** proven from the source version: the harness
asserts nothing about `setpriv` internals and instead measures the **actual**
`/proc/<pid>/status` metadata on the host (Uid/Gid/Groups and every capability
vector). A differing `setpriv` must surface as a real `uid_guard_caps_exact` /
`uid_core_caps_exact_zero` result, never as a silent pass, and the capability
requirements themselves are unchanged (Guard exactly
`CAP_BPF`+`CAP_NET_ADMIN`+`CAP_PERFMON` per DECISIONS047, Core all-zero).

The Core launch is:

```
python3 <lab>/tools/uid_exec.py drop-exec --uid 61002 --gid 61002 --groups 61000 -- \
  /opt/hydra-guard-uid-bin-<token>/hydra-core --socket ... --guard-socket ... \
  --database ... --key ... serve --snapshot ... --listen 127.0.0.1:<port> \
  --origin https://localhost:<port>
```

Every Core capability vector must be zero, and the shim proves it from Core's
own `/proc/self/status` before the `execve` of `hydra-core`. The supplementary
shared gid only grants filesystem traversal of the `0750` run directory and
opening the `0660` socket; it does not bypass the peer-uid check.

The three negative peers are the **same reviewed Core bytes** launched with
`--uid 61003` (from its own `/opt` client copy), `--uid 61004 --groups 61000`
and `--uid 0 --groups 61000` (from the main `/opt` stage). No hand-written UDS
client or raw gRPC frame is used. 61003 deliberately does **not** get group
`61000`: its filesystem denial depends on having no shared group, so it receives
a separately owned exec root instead of a group grant.

### 4a. Why `setpriv` alone is not enough (round 8)

Team2 run 6 measured `exec_stage_permitted` failing with
`wrong-uid/main was expected to be denied but rc=0`. The reviewed round-7 argv
(`setpriv --reuid 61003 --regid 61003 --clear-groups --bounding-set=-all
--inh-caps=-all --ambient-caps=-all --nnp --`) let uid 61003 execute a
`0750 root:61000` stage it has no group membership on, and let it execute a
`0700 root:root` copy of `/usr/bin/true` too. The child's own `/proc/self/status`
still showed `CapEff=0`.

That is not a broken-DAC host. `setpriv` must keep the **permitted** set alive
across the uid change (`PR_SET_KEEPCAPS`) so it can rewrite the bounding,
inheritable and ambient sets as the root it no longer is, and it then re-applies
the **effective** set it captured while root. The kernel's `execve` permission
check (`inode_permission` → `MAY_EXEC` → `capable(CAP_DAC_OVERRIDE)`) therefore
runs with a live `CAP_DAC_OVERRIDE`. Dropping bounding/inheritable/ambient
cannot fix that, because none of those three is what the check consults.

`uid_exec.py` uses the kernel rule instead of fighting it. It starts as root,
empties the bounding set (`prctl(PR_CAPBSET_DROP)`, which needs `CAP_SETPCAP`
*effective*, hence before the drop), clears the ambient set
(`PR_CAP_AMBIENT_CLEAR_ALL`), sets `PR_SET_NO_NEW_PRIVS`, and only then calls
`setgroups`/`setresgid`/`setresuid`. Per `capabilities(7)` and
`cap_emulate_setxuid()`, a uid transition away from 0 clears `cap_permitted` and
`cap_effective` unless `SECBIT_KEEP_CAPS` is set — and this shim never sets it.
The exec that follows is decided with no capability at all. The shim re-reads
its own `/proc/self/status` and **refuses to exec** (exit 125) unless every
vector is zero, so an unexpected kernel or `setpriv` version cannot turn an
unverified mechanism into a permission.

**The bounding-set drop is load-bearing.** The permitted set is
`P(inheritable) & F(inheritable) | F(permitted) & cap_bset | P(ambient)`. If a
kernel (or a later edit) expressed the transition as `cap_permitted &= cap_bset`
instead of a direct clear, the empty `cap_bset` is what makes the result zero.
The shim empties it first and verifies `CapBnd == 0` in the record, so removing
the drop cannot weaken the guarantee silently — it fails closed at 125. It is
not a redundant belt-and-braces step; do not "simplify" it away.

`--uid 0` is refused unless the caller passes `--allow-uid-zero`, so the shim is
not a general "exec as root with an empty bounding/ambient set" primitive. The
flag is granted by **one** reviewed-role predicate, `uid_lib.reviewed_uid_zero_peer`,
and never by a caller-supplied override:

- it requires the reviewed uid-0 role *name* **and** uid exactly `0`, so
  `root`/0 (the preflight stage row) and `probe-root`/0 (the case-phase negative
  peer) qualify;
- `root`/61003 does **not** qualify (a spoofed label cannot buy the flag);
- `guard`/0 does not qualify (a non-root role cannot buy it by passing 0).

Both uid-0 launch sites use it: `exec_stage_argv` (the preflight `exec_stage_permitted`
matrix) and `run_connect_probe` (the `uid_root_not_authorized` negative peer).
Team2 run 7 measured the consequence of omitting it on the preflight path: the
shim refused the uid-0 row (`rc=125`, no record), so `exec_stage_permitted`
failed deterministically and the driver refused the case. Every non-root row is
verified by tests to *not* receive the flag.

The two in-process drops used by 61003/61005 (`uid_connect.drop_privileges`,
`uid_probe access --drop-*`) are **not** exec gates: they exist so a
root-started helper can read a file as the target uid, they verify
`CapPrm`/`CapEff` are empty, and they do not exec a reviewed binary.

### 4b. Waiting for the shim (round 9)

Between "exec the shim" and "the shim execs the target" the process is still
root, so any `/proc` sample inside that window describes the shim, not the
dropped role. The wait cannot be "the cmdline no longer mentions `uid_exec.py`":
the launcher shell writes the pidfile *before* it execs, so that is also true
before the shim starts.

The shim therefore publishes a **positive** signal: with `--ready <path>` it
opens the marker while still root (so permissions are checked before the drop),
and writes `{pid, start, uid, gid, caps_int, verified, ok}` *after* the
capability verification and immediately before its `execve`. The driver's
`wait_for_exec_shim_done` requires that marker to exist, parse, say
`ok`/`verified`, and match both the live `/proc/<pid>/stat` start time and the
pid; a timeout, a vanished process, a changed start time or an unverified marker
all fail closed. Markers live in `ready/` (`0700 root:root`) for the
root-started roles and in `guard/` (`0700 guard:guard`) for Guard, which writes
its own marker after `setpriv` has dropped it. A stale marker is removed before
each launch. Every `/proc`-sampling path uses this wait, including the untrusted
child.

The one role that cannot be zeroed is the uid-0 negative peer: the kernel cannot
strip root. The shim records its measured vectors and the verdict only requires
`CapBnd`/`CapAmb` to be empty there (which the shim always empties), so nothing
about root is assumed and the row still fails if the mechanism did not run.

The regression tests pin this behaviour both ways: a `KernelModel` reproduces
the run-6 leak for the old shape (`_may_exec()` true on a `0700 root:root` file)
and `EACCES` for the shim shape, and a `SetprivModel` checks a refused
bounding-set drop / kept capabilities abort with 125 instead of exec'ing.

---

## 5. Numeric uid layout

No passwd/group entry is created or modified. `setpriv` accepts numeric ids
without a passwd entry.

| Role | UID | GID | Supplementary | Purpose |
|---|---|---|---|---|
| Guard | `61001` | `61000` | none | non-root data plane; exact kernel caps |
| Core | `61002` | `61002` | `61000` | authorized peer; no caps |
| Wrong uid | `61003` | `61003` | none | cannot open the 0660 socket |
| Wrong group | `61004` | `61004` | `61000` | opens, dropped by uid check |
| Untrusted child | `61005` | `61005` | none | secret/capability boundary |
| Fixture | `61006` | `61006` | `61000` | bounded synthetic traffic; shared group for lab-root traversal only |
| Shared group | — | `61000` | — | traversal only, never authorization |

---

## 6. Lab layout and modes

```
/run/hydra-guard-uid-<token>          root:61000 0750   (data-only; noexec is fine)
  tools/                              root:61000 0750   (read-only Python helpers)
  run/                                guard:61000 0750  (socket parent)
    guard.sock                        guard:61000 0660
  guard/                              guard:guard 0700
    guard.toml                        guard:guard 0400
    last-good.json                    guard:guard (Guard writes)
    spool/                            guard:guard 0700
  core/                               core:core 0700
    snapshot.json                     core:core 0444
    core.sqlite3                      core:core 0600 (Core writes)
    jwt.pem                           core:core 0600 (Core writes)
  logs/                               root:root 0700
  fixture/                            fixture:fixture 0700
    fixture.py, ready, server.jsonl   fixture:fixture
  probe-61004/                        61004:61004 0700
  probe-0/                            root:root 0700
  probe-61005/                        61005:61005 0700 (root-written pid only)
/run/hydra-guard-uid-p61003-<token>  61003:61003 0700 (61003 private data root)
/opt/hydra-guard-uid-bin-<token>      root:61000 0750  (ephemeral exec stage)
  hydra-guard, hydra-core             0750 root:61000
/opt/hydra-guard-uid-client-61003-<token>
                                      root:61003 0750 (61003 exec copy)
  hydra-core                          0750 root:61003
```

`/opt` is only an **exec staging** area: the stages are created after the
preflight gate and removed during teardown. The data, sockets, evidence and
control files remain under `/run` and `/root` exactly as before, so a `noexec`
`/run` no longer blocks the case.

The lab root is under `/run`, not `/root`: a `0700 /root` would block the
non-root services before they reach their own private directories. The harness
never runs `chmod 0777`, never creates a world-accessible path, and refuses a
lab root or evidence root that is a symlink, outside its pattern, or already
present.

Evidence is root-only under `/root/hydra-guard-uid-evidence-<token>`; the
fixture logs are copied there before the lab is removed.

---

## 7. Commands

Stage the whole directory **and** the three reused Team1 helpers, preserving
the relative layout (`guard-identity/` beside `guard-team1/`):

```
<stage>/tests/operator/guard-identity/   (this directory)
<stage>/tests/operator/guard-team1/fixture.py
<stage>/tests/operator/guard-team1/bootstrap_user.py
<stage>/tests/operator/guard-team1/embed_object.py
```

The source manifest also hashes the read-only product constraints listed in
§3. Stage those files under the same repository-relative paths (they are small
text files) so `uid_source_manifest` can bind them. `git HEAD` is optional
context (`--git-head <40-hex>`) and is recorded as an annotation; it is never
treated as the provenance of the bound bytes.

Then, on Team2:

```bash
export HYDRA_GUARD_IDENTITY_CONFIRM=yes

# 1. preflight: host identity, cgroup bounds, pins, tools, and the ephemeral
#    /opt exec probe (16 rows).  Use an 8-character token: the veth name is
#    vhid<token>s and must stay <=15 characters.
bash driver.sh --phase preflight \
  --guard-bin  /root/hydra-identity-artifact/bin/hydra-guard \
  --core-bin   /root/hydra-identity-artifact/bin/hydra-core \
  --config-example /root/hydra-identity-artifact/config/guard.example.toml \
  --load-helper /root/hydra-identity-artifact/guard-load-only/guard-load-only-v4-6c1d94da3b30 \
  --approved-scope /root/guard-identity.scope \
  [--identity-pair-manifest /root/hydra-identity-artifact/approved-pair-manifest.json]

# 2. one transport per fresh lab (both required for a both-transport claim)
bash driver.sh --phase distinct-uid --transport tcp ...
bash driver.sh --phase distinct-uid --transport udp ...

# 3. acceptance over both reports and their bindings
python3 verify_uid.py acceptance --require-both --require-bindings \
  --bindings /root/hydra-guard-uid-evidence-*/artifacts/run-bindings.json \
  /root/hydra-guard-uid-evidence-*/status.tsv
```

`--dry-run` prints the plan and creates nothing; it works without root and is
the only command exercised locally. Add `--git-head <40-hex>` to the real
commands when the staged tree has no `.git`.

Exit codes: `0` every required gate PASS; `1` a gate FAILed; `2` refused; `3`
NOT RUN (unproven).

### Approved scope file

A private root-owned `0400`/`0600` file under `/root` declaring:

```
scope=guard-identity
address=10.58.57.3
vmid=722
authorized=yes
operator=<name>
```

### Team2 runtime prerequisites

- root; cgroup v2 scope `MemoryMax=2G`, `MemorySwapMax=0`, `CPUQuota=200%`;
- kernel ≥ 6.6 (TCX), glibc ≥ 2.39 for `hydra-core`;
- `ip`, `ss`, `python3` (3.11+), `setpriv` (util-linux), `unshare`, `timeout`,
  `sha256sum`, `realpath`, `readlink`, `stat`, `find`, `pgrep`, `ps`, `getent`;
  `setpriv` is now only used for the Guard ambient-capability hop, which
  `uid_exec.py verify-exec` then verifies before the real Guard exec;
- `bpftool` for BPF inventory, `iptables-save`/`nft` for the firewall snapshot,
  `docker` for the CTF-container snapshot (missing tools make the corresponding
  host gate NOT RUN, never PASS);
- `capsh` optional (manual cross-check only);
- `/run` traversable by the non-root service uids; **`/run` may be `noexec`** —
  data and sockets stay there, executables do not;
- an exec-capable, root-owned `/opt` that is not a symlink and not group- or
  world-writable (measured by `exec_stage_permitted`; no exec-capable path means
  FAIL/refusal, never an escape);
- the approved artifacts and their exact pins;
- Team2 M1 mirror run 3 is DONE; Team2 is free. Do not run this stage
  concurrently with any other lab on Team2;
- no Proxy build, deploy or test.

If Guard cannot run non-root with exactly `CAP_BPF` + `CAP_NET_ADMIN` + `CAP_PERFMON`,
or the shared-group uid flow is unsupported, stop and report the
source/deployment blocker; do not weaken the permissions or run Guard as root
for the positive case.

---

## 8. Gate contract

`verify_uid.py` emits exactly one row per required gate. The required set is in
`REQUIRED_GATES` (`distinct-uid` + `postflight`); the transport gate is a
mutually exclusive `uid_case_transport_tcp` / `uid_case_transport_udp` branch.
Missing evidence is `NOT RUN`, never `PASS`. Duplicate, stray, mismatched or
unknown-result rows are contract violations. `acceptance --require-both` needs
both reports; `--require-bindings` re-hashes `status.tsv`, the reviewed pins,
the full explicit source manifest, the artifact manifest and every artifact, and
refuses a mismatch. `git HEAD` is optional context and is never used as the
provenance of the bound bytes.

### Traffic evidence: the probe reads the product's real storage (round 12)

`uid_probe.db_snapshot` is the single source of `traffic_counts`,
`traffic_rows` and `traffic_services`. It must read the tables the product
actually writes.

Migration `0025_decoded_service_zstd.sql` **drops** `traffic_flows` and
`traffic_messages` and recreates those names as read-only **VIEWS** over
`traffic_flows_zstd` / `traffic_messages_zstd`, and
`apps/hydra-core/src/modules/traffic/repository.rs` inserts only into the zstd
tables. Until round 12 the probe required `type='table'` on the legacy names, so
against a real Core database it matched neither the dropped tables nor the views
and reported `traffic_counts: {}`, `traffic_rows: 0` — even when Core had ACKed
40 capture records (Team2 run 9). The unit fixture stopped before migration 0025
and inserted into the legacy tables, which is why the suites passed.

The probe now supports both layouts through one table (`uid_probe.TRAFFIC_STORAGE`):

| Layout | Flow table | Message table | When |
|---|---|---|---|
| `zstd` (primary) | `traffic_flows_zstd` | `traffic_messages_zstd` | what the product writes; wins when both exist |
| `legacy` (fallback) | `traffic_flows` | `traffic_messages` | pre-0025 databases only |

Exactly one layout is read, so counts are never summed; `traffic_storage`
records which one (`"zstd"` / `"legacy"` / `null`) so the evidence is auditable.
`service_id` is a plain column on every variant, so no decompression is needed;
the `data` JSON is never read. `test_probe_table_set_matches_product_writes`
parses `repository.rs` and fails if the probe's primary pair ever stops matching
the product's `INSERT` targets — the anti-regression guard for this class of
defect.

### `uid_capture_works`: bounded durability confirmation (round 13)

The gate's claim is *"capture becomes durable and Core projects the in-scope
rows"*, not *"durable at one arbitrary instant"*.

`apps/hydra-guard/src/grpc/control.rs:57-70` computes
`durable = spool.status().durable_seq > 0` and `epoch_id` from the persisted
spool epoch, so a **freshly created epoch legitimately reports `durable=false`
until its first records drain**. Team2 run 10 sampled exactly one such instant
(21:19:51: `durable=false`, `durable_sequence=0`, `acked_floor=0`,
`spool_bytes=0`) and failed a run whose Core database already held
`flows=5, messages=10, ack=20`; two seconds later the same
instance/epoch/spool reported `durable=true, seq=20`.

The driver therefore polls the Guard status into
`artifacts/api/positive-durable-series.json` (`capture_durable_series`):

- **Bounded:** `CAPTURE_DURABLE_BOUND_MS = 15000` with a reviewed backoff
  schedule (`0, 250, 500, 1000, 1500, 2000, 2500, 2500, 2500, 2250` ms, summing
  to the bound). It stops early as soon as a sample proves durable capture.
- **Recorded:** every sample is written with `elapsed_ms`, `ok` and the raw Guard
  view, plus `bound_ms` and total `elapsed_ms`. A persistent zero is recorded for
  every attempt — never an absence of evidence.

The gate (`_confirmed_capture` / `gate_capture_works`) requires, over that series:

1. a sample with `capture.durable is True`, `durable_sequence > 0` **and**
   `acked_floor > 0`;
2. **one pinned identity** — `instance_id`, `epoch_id` and `spool_path_hash` must
   be identical in every sample; any change FAILS;
3. the confirmed sample's `elapsed_ms` within the series' own `bound_ms`, and
   that bound at most `CAPTURE_DURABLE_BOUND_MS`;
4. Core agreement — non-empty `traffic_counts`, a positive
   `capture_ack.last_committed_sequence`, ACK not beyond the confirmed durable
   sequence, and the Guard epoch/instance equal to Core's `capture_source` row.

An observed non-durable → durable transition is **recorded in the pass reason**
(and in the series document), e.g.
`transient recorded: capture was not durable at the first sample
(durable=False, durable_sequence=0, acked_floor=0, spool_bytes=0) and became
durable (durable_sequence=20) after 2000 ms under the same instance/epoch/spool`.

`spool_bytes` is **recorded, not judged.** It is `spool.status().bytes`, the
*pending* spool occupancy, and all eight Guard status snapshots Team2 run 10
recorded report `spool_bytes: 0` — including the durable ones with
`durable_sequence=20` and Core rows projected. A fully drained spool legitimately
reports zero, so requiring non-zero would fail every healthy run.

If the series is absent (older evidence), the gate falls back to the single
pinned `positive-after` snapshot — which is no more permissive: a transient then
fails exactly as it did in run 10.

### Core agreement uses the latest durable sequence (round 14)

Capture legitimately keeps advancing while the fixture sends, so the **first**
durable sample can lag Core's ACK. Team2 run 11's UDP series pinned the first
durable sample (seq 14 at 1279 ms) while later samples in the same series
reported seq 16 at 12061 ms and 14807 ms, inside the 15 s bound; Core ACKed 16,
and the round-13 gate reported `ACK 16 is beyond the durable sequence 14` for a
consistent product.

`_confirmed_capture` now walks the **whole** series:

- identity (`instance_id`, `epoch_id`, `spool_path_hash`) is verified on **every**
  sample — a change after the first durable sample still FAILS (early-return used
  to hide exactly that);
- the **first** durable sample fixes the bound check and the transient record;
- `durable_sequence_max` is the maximum durable sequence across all samples that
  share the pinned identity, and the Core agreement (`ACK <= durable`) is made
  against **that**, not the first value.

The transient record now carries both numbers, e.g.

```
transient recorded: capture was not durable at the first sample (durable=False,
durable_sequence=0, acked_floor=0, spool_bytes=0) and became durable
(durable_sequence=14) after 1279 ms under the same instance/epoch/spool; capture
then advanced to durable_sequence=16 at 12061 ms (ACK compared against the latest
value)
```

Everything else is unchanged: never-durable within the bound FAILS, `bound_ms >
15000` FAILS, an absent/empty series is NOT RUN, the transient is never consulted
on the FAIL path, and with no series the gate falls back to the single
`positive-after` snapshot with run-10 strictness.

### `uid_root_not_authorized`: both Core error shapes (round 15)

`apps/hydra-core/src/infrastructure/guard_client/reconcile.rs:252-292` persists
exactly two strings:

| branch | persisted `last_error` |
|---|---|
| `super::connect(socket)` fails | `guard backend is not connected` — the **bare** string; the `": {error}"` detail goes only to the in-memory `GuardTick` error |
| `connect` succeeds, `status()` fails | `guard status failed: <error>` |

Both are legitimate consequences of the Guard accepting the Unix connection and
then dropping peer uid 0 (not `allowed_core_uid` 61002). Which one lands in the
row depends on whether the drop lands before or after the client channel/h2
handshake completes — a genuine **race**, not a security difference. Team2 run 12
measured the two shapes for the same peer in the same run (TCP passed with the
status-failure shape, UDP hit the bare shape and returned NOT RUN), and the
same-run `negative-61004` control passed with the status-failure shape.

`_negative_refusal` therefore classifies the outcome from the **OS evidence** and
treats the bare string as accept-then-drop only when all four measured conditions
hold:

1. the OS connect outcome is `connected_open` or `connected_then_eof` (the socket
   really opened);
2. `bytes_sent == 0` (nothing was authorized or forwarded);
3. `guard_source_rows == 0`;
4. `traffic_rows == 0` for that peer.

The gate does **not** weaken its claim. It still FAILS when:

| Condition | Result |
|---|---|
| the peer was actually authorized (`backend_guard.connected is True`) | **FAIL** |
| `guard_source_rows != 0` (a Guard capture source row was written) | **FAIL** |
| `traffic_rows != 0` (a traffic row was projected for the peer) | **FAIL** |
| `bytes_sent != 0` (application bytes were sent) | **FAIL** |
| the OS connect was `refused` or `unavailable` — the socket never accepted the peer, so the accept-then-drop path was not exercised | **FAIL** |
| a connect failure that carries detail (`"… : <error>"`) | **NOT RUN** (only the exact detail-free string is accepted) |
| the OS connect was `eacces` (filesystem denied it; the uid ACL was not exercised) | **NOT RUN** |

The `status-failure` shape keeps passing under the same four conditions, and is
subject to the same `traffic_rows` / `guard_source_rows` / `bytes_sent` FAIL
conditions.

### `uid_negative_no_telemetry` semantics (round 12)

The gate's claim is that a negative/unauthorized peer produced **no in-scope
telemetry**, not that a global kernel counter never moved. Evidence, strongest
first:

1. **Projected rows (primary).** The peer's own Core database must contain no
   projected traffic row at all (`traffic_rows == 0`, empty counts, no services).
   The negative peer's Core never reaches Guard, so any row there is telemetry
   that should not exist. A real row FAILS.
2. **Attributable Guard counters.** `rejected_flows` and
   `dropped_telemetry_events` must not increase.
3. **Capture cursor.** `durable_sequence` must not advance.

`capture.loss` is **recorded, never judged**. It is a global kernel-side counter
set (unsupported shape, scope miss, preview truncation) over the whole
attachment, for any packet. Team2 run 9 measured `kernel_unsupported_shape`
20 → 18 → 18 → 19 across four snapshots — it resets when the TCX attachment is
re-created — and 18 → 19 inside the 61004 window. Neither direction is
attributable to the peer, so requiring equality (or even "no increase") produced
a false FAIL. Movement is listed in the pass reason for auditability.

Diagnostics that are deliberately `NOT RUN` and never counted as PASS:
`uid_worker_isolation`, `uid_collector_isolation`,
`uid_systemd_unit_behavior`, `uid_kernel_capability_probe`, `uid_tls`,
`uid_production_account_provisioning`, `uid_git_provenance`,
`uid_db_wal_shm_mode`, `uid_journald_secret_scan`.

---

## 9. Stop rules

- Guard cannot attach as non-root with exactly the ambient pair → stop;
  deployment blocker.
- Wrong uid, wrong-group uid or root reaches a handler → stop; auth defect.
- Core/Guard can read the other's DB/key/state/spool → stop; privilege
  boundary defect.
- Password or JWT appears in argv, the environment, logs, status or artifacts
  → stop.
- `/etc/passwd` or `/etc/group` changed → stop; the test must use numeric uids
  only.
- Any world-accessible path in the lab → stop.
- A production listener, container, route, BPF pin, qdisc, firewall rule or
  mount changed → stop and preserve the evidence.

---

## 10. Tests

```bash
python3 tests/operator/guard-identity/test_uid.py
bash tests/operator/guard-identity/test_shell.sh
```

Both are pure: no socket, listener, netns, mount, BPF, Hydra process or VM. The
only subprocesses are the harness's own Python/`setpriv` argument builders, a
temporary SQLite database, the real `uid_exec.py` run as a non-root user (which
must fail closed) and the real `driver.sh --dry-run` (which creates nothing and
needs no root). The tests do **not** claim to prove the OS peer credential; that
requires the Team2 runtime.

One test is deliberately **opt-in, root-only and never run in CI**: the end-to-end
`exec_stage_permitted` sequence, which drives the real `exec_stage_preflight_check`
with the real `uid_exec.py` on the real `/opt` prefix. It runs only when
`HYDRA_GUARD_IDENTITY_E2E=1` **and** euid is 0 **and** `CI` is unset; otherwise it
prints a `skip` line and claims nothing. Skipping is not a pass. This is the test
that would have caught the round-8 root-row defect, which every stub-based test
missed.

The exec-shim tests are the round-8 regression guard. A `KernelModel` implements
the two kernel rules the fix relies on — a uid transition away from 0 clears
permitted+effective, and `CAP_DAC_OVERRIDE` in effective bypasses the `MAY_EXEC`
DAC check — so the old `setpriv` shape reproduces the run-6 leak (`rc=0` on a
`0700 root:root` file as 61003) and the shim shape is refused with `EACCES`.
`uid_exec.Sys` is fully injectable, so no real privilege drop is performed and
no capability is requested by the test process.

The preflight numeric-launch tests call the **real** `numeric_uid_launch` /
`run_preflight` functions with a mocked process runner and `/proc`-shaped
fixtures, plus a stub `ip`; they never drop privileges, never run a real
`setpriv` child and never touch `/run`. The numeric UID/GID gates themselves
remain **NOT RUN** until Team2 executes them.

The host-capture fixtures are derived from the **real producer**: the tests parse
the fixed `sha256sum … > digests.txt` line out of
`evidence/host-snapshot.sh` and run real `sha256sum` over temporary files in that
exact order (which lists `facts.txt` last), rather than assuming the verifier's
own entry order. They never run a real host capture command, never touch `/run`
or `/sys`, and mutate only their own temporary tree.
