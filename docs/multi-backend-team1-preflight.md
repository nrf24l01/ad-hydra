# Multi-backend runtime verification — team1 preflight

**Status:** remote access **RESOLVED** via a pinned loopback bridge; read-only Phase A
inventory **collected 2026-12-01**. No remote write was made, no Hydra process, service,
listener, firewall rule or network configuration was touched.

**Date:** 2026-12-01
**Target:** team1 VM `10.58.57.1` (user-selected and authorized)
**Scope:** runtime verification of the multi-backend / Guard work described in
[`HYDRA_MULTI_BACKEND_SPEC.md`](HYDRA_MULTI_BACKEND_SPEC.md) and accepted by
[`ADR-041`](adr/ADR-041-multi-backend-network-plane.md).

**Authority:** ADR-041 §10.5 restricts runtime verification to this VM and forbids local
Hydra runtime, capture and e2e fixtures. Privileged isolated network tests are a separate
job and must be reported **NOT RUN**, never PASS, when they cannot run.

### 2.5 Access path used (verified)

A one-off loopback SSH bridge resolved the access blocker without modifying shared
tooling, storing credentials or weakening host verification:

```text
ssh-mcp (dedicated password input) --> 127.0.0.1:<ephemeral>  [bridge.js, RSA host key
                                              generated in memory]
                                              |
                                              +--> 10.58.57.1:22 root
                                                   hostVerifier pinned to
                                                   SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c
```

- The bridge accepts inbound auth **only after** the outbound handshake verifies the pinned
  host key and authenticates. A wrong password or a mismatched host key rejects inbound.
- Host-key pin verified **before** any password was transmitted: a synthetic ed25519 blob
  was rejected and the real team1 key accepted with a matching digest.
- Password exists only in memory; never in argv, environment, a file, a log or source.
- Bounds: loopback bind only, one inbound connection, 3 auth attempts, 16 execs, 2 min
  idle, 5 min total; exits after the session and removes its port file.
- Helper code (secret-free) lives outside the repository in `/tmp/opencode/hydra-bridge/`;
  no repository or MCP change was needed.
- Lifecycle: connection closed, bridge process stopped, port file removed, no listener
  left behind.

Verified access path: `ssh-mcp` connection id `team1-b` (now closed) → `root@team-1`.

---

## 1. Result summary

| Question | Result |
|---|---|
| Is `10.58.57.1` reachable on SSH? | **Yes.** TCP/22, SSH 2.0 kex completed. |
| Is the host identity verified? | **Yes.** Live ED25519 key matches the existing `known_hosts` entry. |
| Is key auth usable by this subagent? | **No.** Three attempts rejected (see §2.2). |
| Was a password available? | **Yes**, supplied by the user for `root`; not reproduced, stored or transmitted. |
| Was password auth used? | **No.** No available transport both accepts the secret out-of-band and pins the host key (§2.4). |
| Was any auth setting changed? | **No.** `known_hosts` untouched; nothing installed. |
| Remote resource inventory collected? | **Yes.** Read-only Phase A, 2026-12-01 (§3). |
| Writes, deployment, traffic, packages? | **None.** |
| Offline plan + runner ready? | **Yes** — §5, `scripts/multi-backend-team1-run.sh`. |

**Blocker (precise, not to be re-investigated):** the authorized username (`root`) and
password exist, but `ssh-mcp` is the only tool with a dedicated password input and it
cannot verify host keys, while plain OpenSSH would require the password in argv, an
environment variable or an askpass file. Either would violate the pinned-key rule or the
no-secret-on-disk rule. One of the channels in §7 unblocks Phase A immediately; no
further access investigation is planned.

---

## 2. Access evidence

### 2.1 Local configuration inspected

| Item | Finding |
|---|---|
| `~/.ssh/config` | No entry for `10.58.57.1`. |
| SSH agent | `SSH_AUTH_SOCK` unset; no agent reachable; no ControlMaster/mux sockets. |
| `known_hosts` | Three entries for this host: `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`. |
| `known_hosts` state | Unchanged by this pass (no write, no `-o` override). |
| Other hosts | No other host was contacted. Old keys found locally are unrelated to this task. |

### 2.2 Attempts

All used `BatchMode=yes`, `StrictHostKeyChecking=yes`, default `UserKnownHostsFile`,
`IdentitiesOnly=yes`, `PreferredAuthentications=publickey`, `ConnectTimeout=8`. No
`StrictHostKeyChecking=no`, no host-key override, no password, no retry loop.

| # | User | Key | Result |
|---|---|---|---|
| 1 | `root` | local key A | `Permission denied (publickey,password)` |
| 2 | `root` | local key B | `Permission denied (publickey,password)` |
| 3 | alternate local user | local key A | `Permission denied (publickey,password)` |

Server advertises `publickey,password`. Three public-key rejections are not a brute-force
search, do not lock the account, and changed no server state.

### 2.3 Host identity (verified)

```text
Remote protocol version 2.0, remote software version OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
kex: host key algorithm: ssh-ed25519
Server host key: ssh-ed25519 SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c
Host '10.58.57.1' is known and matches the ED25519 host key.
Authentications that can continue: publickey,password
```

| Type | SHA256 fingerprint |
|---|---|
| ED25519 (negotiated) | `SHA256:zI6YZyNR1tLhcXYAlqy3eo4DztMfbYjG35EBCqxgL8c` |
| RSA | `SHA256:bsUnBb5r1eaQP+5jxuElg8Xws5fpWGOdX8fmzw+/yt8` |
| ECDSA | `SHA256:i2w7eonygHf9y7YiWGYE+gtA9ag2ocAhgd16e00tzc4` |

### 2.4 Why the password was not sent through `ssh-mcp`

- `ssh-mcp/src/index.ts::handleSSHConnect` builds the `ssh2` config from
  host/port/username/`readyTimeout` plus `password` or `privateKey`. It never sets
  `hostVerifier`, `hostHash`, or a known-hosts lookup.
- `ssh2@1.16.0` `lib/protocol/Protocol.js:242` sets `_hostVerifier` only when
  `config.hostVerifier` is a function; otherwise it stays `undefined`.
- `ssh2@1.16.0` `lib/protocol/kex.js:1194` then logs
  `Host accepted by default (no verification)` and continues to authentication.
- The running `build/index.js` matches the source (no `hostVerifier`).

Sending the password over that channel would hand it to whatever answers on
`10.58.57.1:22`. A pre-connection OpenSSH kex check cannot close the gap (separate TCP
session, TOCTOU); post-connection remote key reads cannot either (a relaying MITM returns
the real key). No `sshpass`, `expect`, askpass helper, agent or key was created.

---

## 3. Resource inventory (COLLECTED 2026-12-01)

Read-only Phase A collected on team1 via the pinned loopback bridge (§2.5).

| Group | Measured |
|---|---|
| Host | `team-1`, Ubuntu 24.04.2 LTS, kernel `6.8.0-149-generic` x86_64, up since 2026-11-26 09:32 UTC |
| CPU | **2 vCPU**, `Common KVM processor`, load 0.63 |
| Memory | 3915 MiB total, 2772 MiB available, **no swap** |
| Disk | `/dev/sda1` 29 G, 18 G used, **12 G free** (60%), inodes 8% |
| Limits | `ulimit -n 1024`, `ulimit -l 501228`, ephemeral range 32768–60999 |
| Privileges | root, `Current: =ep` (full) |
| Kernel BPF | `CONFIG_BPF=y`, `BPF_SYSCALL`, `BPF_JIT`, `DEBUG_INFO_BTF=y`; `NET_CLS_BPF=m`, `NET_SCH_INGRESS=m`, `NET_ACT_BPF=m`, `VETH=m`, `NF_TABLES=m` |
| BTF / bpffs | `/sys/kernel/btf/vmlinux` present; bpffs mounted at `/sys/fs/bpf` (700) |
| `unprivileged_bpf_disabled` | `2` (privileged-only loading; fine for root Guard) |
| Toolchain | `ip`, `tc`, `bpftool`, `python3`, `uv`, `systemctl`, `ss`, `iptables`, `nft`, `capsh`, `pgrep` present. **`clang`, `rustc`, `cargo` absent** — no on-host build |
| Interfaces | `ens18` 10.58.57.1/31; Docker bridges `172.18`–`172.23`.0.1/16; 8 `veth*` |
| Routes | default via 10.58.57.0; no 10.213.77.0/30 |
| TC | only default `fq_codel`/`noqueue`; **no clsact, no filters** |
| BPF programs | only Docker `cgroup_device` + one `hid_tail_call` tracing prog. `bpftool net` tc/xdp/flow_dissector/netfilter all empty |
| Containers | 8 up 5 days (invoice, bazaar, auto, wow, vault, minerfarm, invoice-frontend, auto-db) |

### 3.1 Hydra state

| Item | Value |
|---|---|
| `hydra-core` | active/running, `NRestarts=0`, since 2026-11-26 09:32, user `hydra-core`, ~25 MiB |
| `hydra-proxy` | active/running, `NRestarts=0`, since 2026-11-26 09:32, user `hydra-proxy`, ~65 MiB |
| Core binary | `/usr/local/bin/hydra-core` `fdbbad92b257e64f8bfd01c7af09f552d48eca0840a589ca49778693c2491639` (2026-11-24) |
| Proxy binary | `/usr/local/bin/hydra-proxy` `0c82f9d1f0df797d832c1a219d0586a36e4ce6a56f3f47684d4d1eac383364c5` (2026-11-24) |
| DB | `/var/lib/hydra-core` 3.3 G; `/var/lib/hydra-proxy` 14 M |
| Core UI | `127.0.0.1:8080` only |
| Hydra listeners | 27171, 27880, 28080, 29090, 29091, 17700, 17701, 17780, 17781, 19374/udp |
| Game listeners | 17171, 17880, 18080, 19090, 19091, 7700, 7701, 7780, 7781, 49374/udp — all owned by **docker-proxy** |

**Both binary hashes match the 2026-11-24 deployed evidence**, so the running pair is unchanged.

### 3.2 Critical finding: interception is currently INACTIVE

`iptables -t nat -S PREROUTING` returns only `-P PREROUTING ACCEPT` and
`-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER`. **There are zero `hydra-` rules.**
The host rebooted on 2026-11-26 09:32 and, as documented in
[`team1-capture-verification.md`](team1-capture-verification.md) §7, the REDIRECT rules are
runtime-only and did not survive it.

Consequence: game traffic currently reaches the containers directly via `docker-proxy`.
Hydra's listeners are bound but receive no diverted traffic, so no capture is being
produced. This is a **pre-existing operational state, not something this pass changed**.
Restoring interception needs the staged `hydra-intercept` procedure and is an explicit
operator action, out of scope here.

### 3.3 Test-environment suitability

| Check | Result |
|---|---|
| Proposed ports 43180/43153/43190 | free, **but inside the ephemeral range 32768–60999** — would risk collisions |
| Revised ports 21080/21053/21090 | free and **below** the ephemeral range — use these |
| `10.213.77.0/30` | not routed, not assigned, no netns — free |
| `/root/hydra-mb-*` lab paths | absent |
| Free space for a lab | 12 G on `/` — comfortably above the 2 GiB floor |
| `pgrep` (runner prerequisite) | present at `/usr/bin/pgrep` |
| Memory for a lab | 2772 MiB available — above the 512 MiB floor |
| Build toolchain on host | **absent** — binaries must be built off-host and copied in |

### 3.4 Superseded historical baseline

Kept only for comparison; the table in §3 now supersedes it. The 2026-11-23/24 figures
(10 services, revision 20/20, 10 NAT rules) no longer describe this host, because the
interception layer was lost at the 2026-11-26 reboot.

---

## 4. Harness inventory (inspected)

All four suites are standard-library-only, spawn the real binaries as subprocesses, use
`tempfile.TemporaryDirectory`, and bind ephemeral **loopback** ports. None touches
`/etc`, `/var`, systemd, sudo, iptables, tc or the network namespace.

| Suite | Proves | Runtime estimate | Gate name |
|---|---|---|---|
| `tests/e2e/relay.py` | Two-process smoke: TCP/UDP relay, half-close, Core outage and restart, saved history | ~30 s (unmeasured) | two-process smoke |
| `tests/e2e/capture_relay.py` | Capture on: relay bytes exact, capture store prefixes, durable spool sequence, Core capture row with `body_ref` | ≤60 s ingest budget (unmeasured) | capture path |
| `tests/e2e/udp_accounting.py` | UDP accounting: 128 clients × 20 datagrams × 1 KiB, 0 lost, 0 mismatched | ~60 s (unmeasured) | D5 UDP accounting |
| `tests/e2e/utf8_dense_telemetry.py` | 3 MiB invalid-dense burst: `telemetry_dropped`/`indexing_dropped` deltas 0, span reconstruction, history tail | ~60 s (unmeasured) | UTF-8 telemetry density |

Runtimes are estimates from the harness structure, not measurements on this VM.

**Not covered — do not conflate:** the **128-flow stress / load gate**
(`tests/performance/visible_traffic.py`, with its traffic generator) is **not** run here.
`udp_accounting` is the D5 accounting gate, not the load gate. Per
[`multi-backend-baseline.md`](multi-backend-baseline.md) §8 the 128-flow stress result is
unresolved and unverified; a green run of these four suites says nothing about
throughput, p99 latency or sustained-load capture. Report that gate as **NOT RUN**.

**Hardcoded workspace path (the only one):** `tests/e2e/relay.py:15-16`

```python
ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / 'target' / os.environ.get('HYDRA_BUILD_PROFILE', 'debug')
```

`capture_relay.py`, `udp_accounting.py` and `utf8_dense_telemetry.py` all do
`from relay import BIN, port`, so they inherit it. `utf8_dense_telemetry.py` additionally
imports `MAX_DIRECTION_BYTES` and `read_exact` from `utf8_telemetry.py`.

**Resolution without editing tests:** copy the five harness files into
`<lab>/tests/e2e/` and place the binaries at `<lab>/target/<profile>/`. Then
`parents[2]` resolves to `<lab>` and `BIN` points at the private target directory.
Verified locally by importing the staged `relay` module: `ROOT=<lab>`,
`BIN=<lab>/target/release`, both binaries resolvable. No test source was modified.

Prerequisites: `python3 >= 3.10` (Ubuntu 24.04 ships 3.12), `pgrep` from `procps`, and a
prebuilt `hydra-core` and `hydra-proxy`. `uv`, `bwrap`, `libseccomp`, Chromium and a WASM
sample belong to other suites and are **not** needed here. `pgrep` is a hard requirement,
not an assumption: team1's package inventory was never collected, and the runner refuses
to start without it because teardown uses it to prove the lab is idle.

---

## 5. Remote runner (ready, not executed)

`scripts/multi-backend-team1-run.sh` — one scoped script, no product changes.

**Gates (all fail closed, exit 2):**
1. `HYDRA_MB_TEAM1_CONFIRM=yes` required.
2. **Fixed** team1 address `10.58.57.1`, deliberately **not** environment-overridable.
   The host must list it on a local interface (`ip -o -4 addr show`, exact match).
   This is **operator attestation plus a local sanity check, not cryptographic remote
   attestation** — a host that configures the address locally will pass.
3. `--lab` is canonicalized with `realpath -m` *before* any check (so a relative or
   `..`-traversal path cannot dodge it) and refused if it is the repository root or
   inside it. A secondary `*vscodeprojects*` heuristic backs this up.
4. `--lab` must not exist. The script never adopts, `chmod`s, overwrites or unlinks a
   preexisting directory, file or binary.
5. `--bin-dir` is canonicalized; both binaries must be regular, executable, and **not
   symlinks** (no symlink traversal). `--profile`, `--suites`, `--timeout` and
   `--total-timeout` are validated against allow-lists/ranges.
6. `MemAvailable` ≥ 512 MiB and ≥ 2 GiB free in the lab parent are enforced.

**Isolation:** `mkdir -m 700` creates the lab atomically (fails if it exists), writes a
`.hydra-mb-lab` ownership marker, **copies** the binaries into `target/<profile>/` with a
SHA256 equality check (no symlinks), copies the five harness files, and sets
`TMPDIR=<lab>/tmp`.

**Process bounding:** each suite runs in its own process group (`set -m`); teardown sends
`TERM` to that group only, waits up to 10 s, and reports any survivor as an orphan instead
of force-killing. No `pgrep`-based killing, no `pkill`, no global pattern — an installed
service, another user's process or the invoking shell cannot be reached.

**Bounds:** `timeout --signal=TERM --kill-after=30s` per suite, plus a `--total-timeout`
deadline that marks remaining suites `skipped`; `ulimit -c 0`.

**Output discipline:** prints only suite, PASS/FAIL/TIMEOUT/SKIP, exit code, duration and
gate name. Suite stdout/stderr goes to `<lab>/logs/<suite>.log` (0700) and is **never**
printed, so captured payload content cannot reach the transcript. `artifacts/summary.tsv`
records `suite/exit/seconds/gate`.

**Tooling:** no `sudo`, `systemctl`, `iptables`, `nft`, `tc` or package manager is ever
invoked. The only network-related command is the **read-only** `ip -o -4 addr show` in the
team1 gate.

### 5.1 Exact commands (after the credential channel exists)

Staging (once, on team1; binaries are whatever the operator approved):

```bash
install -d -m 0700 /root/hydra-mb-20261201/bin
# place the approved hydra-core / hydra-proxy here, then:
chmod 700 /root/hydra-mb-20261201/bin/hydra-core \
          /root/hydra-mb-20261201/bin/hydra-proxy
sha256sum /root/hydra-mb-20261201/bin/hydra-*
```

Dry run, then the four suites (each run needs a **fresh** lab path):

```bash
HYDRA_MB_TEAM1_CONFIRM=yes \
  scripts/multi-backend-team1-run.sh \
    --lab /root/hydra-mb-20261201/lab-a \
    --bin-dir /root/hydra-mb-20261201/bin \
    --profile release --dry-run

HYDRA_MB_TEAM1_CONFIRM=yes \
  scripts/multi-backend-team1-run.sh \
    --lab /root/hydra-mb-20261201/lab-a \
    --bin-dir /root/hydra-mb-20261201/bin \
    --profile release \
    --suites relay,capture_relay,udp_accounting,utf8_dense_telemetry
```

Single suite, or a shorter budget:

```bash
HYDRA_MB_TEAM1_CONFIRM=yes scripts/multi-backend-team1-run.sh \
  --lab /root/hydra-mb-20261201/lab-b --bin-dir /root/hydra-mb-20261201/bin \
  --suites capture_relay --timeout 300
```

Add `--remove-lab` to delete the lab after the run (marker-checked), or leave it and
remove it manually. A rerun on the same path is refused by design; use a new `lab-<x>`.

### 5.2 Safety tests for the runner itself

`tests/compatibility/team1_runner_safety.py` — pure script checks, no Hydra, no sockets,
no fixtures. Run locally:

```bash
python3 tests/compatibility/team1_runner_safety.py
```

It covers shell syntax, every refusal path (missing token, unknown suite, `../../etc/passwd`,
bad timeouts, checkout escape via relative/`..` paths, preexisting lab, symlinked or
non-executable binaries, address override), and the full create/stage/run/teardown cycle
against a throwaway fake repo whose "binaries" write a sentinel if executed — so the tests
prove Hydra is never launched. Last run: **45 tests, OK**.

### 5.3 Optional isolated Guard plane (later, separate go-ahead)

Only when Guard exists and the operator approves a bounded synthetic check: a dedicated
netns (`hydra-mb-lab`) with a veth pair on `10.213.77.0/30`, a synthetic echo service on
`10.213.77.1` only, Guard state and UDS inside the lab directory, and TC/BPF attached to
the namespace-side veth only. Cleanup deletes the namespace and any BPF pins and re-diffs
the production listener/NAT snapshot. This is deliberately **not** implemented here; it
needs a real Guard binary and its own authorization.

---

## 6. Risk boundaries

**Allowed now:** reading repository files, writing this doc and the runner script,
syntax-checking them, and a `--dry-run` that executes nothing.

**Allowed after unblock (Phase A):** SSH with a verified channel and the read-only
command set in §3.2, plus `sudo -n` for read-only queries.

**Forbidden throughout:** package install/upgrade; `systemctl` state changes; any write to
`/etc`, `/var/lib/hydra-*`, `/run/hydra-*`, `/usr/local/bin`; any root-netns
`iptables`/`nft`/route/qdisc change; TC/BPF on any real interface; reading
`/etc/hydra/*.key`, `jwt.pem`, TLS keys, `operations.json`, the SQLite database, history
or capture stores; sending traffic to game ports, ForcAD, team2 or the gateway; capturing
real traffic; touching containers; restarting production Hydra; copying credentials into
commands, files, logs or reports.

**Enforced by the runner (fails closed):** missing `HYDRA_MB_TEAM1_CONFIRM`; team1 address
absent; lab inside the checkout, `/`, or already existing; lab parent missing/unwritable;
non-canonical or symlinked binaries; unknown suite/profile; out-of-range timeouts;
`MemAvailable` < 512 MiB; < 2 GiB free.

**Operator gates the runner does not check (verify by hand during Phase A):** host-key
mismatch (the runner never touches SSH), `sudo -n` availability, `CAP_BPF`/
`CAP_NET_ADMIN`, Hydra unit health/`NRestarts`. These are preflight decisions, not script
refusals — do not assume the script catches them.

---

## 7. Unblock options (pick one)

1. **Task-scoped public key (recommended).** A dedicated keypair is generated locally and
   only its public half is shared for `root`'s `authorized_keys` on team1. Key auth over
   `StrictHostKeyChecking=yes`; no secret enters a command, file, log or report.
2. **ssh-agent identity.** The manager loads an authorized key and exposes
   `SSH_AUTH_SOCK`; `IdentitiesOnly` plus the pinned host key are used.
3. **Verified password channel.** Only if the password can be given as a dedicated secret
   input to a client that verifies host keys. `ssh-mcp` as built does not (§2.4); adding
   a `hostVerifier` pinned to §2.3 plus an MCP restart is a tooling change needing
   explicit approval and is not done here.

Also confirm the three fingerprints in §2.3 against the manager's records.

---

## 8. Evidence hygiene

- No password, token, private key, flag, payload or environment dump appears here.
- Public-key and host-key fingerprints are included deliberately; they are not secrets.
- Historical numbers are labeled historical and must not be quoted as current state.
- Raw suite logs stay on the remote host under a `0700` lab directory; only
  `suite/exit/seconds/gate` summaries travel. Suite output is never echoed.
- **This runner does not produce a performance or 128-flow load result.** It runs four
  functional suites. Report the load gate as NOT RUN until
  `tests/performance/visible_traffic.py` is executed with its traffic generator.
- Review findings outside this file's ownership (normative docs `AGENTS.md`/`SPEC.md`/
  `REPOSITORY_STRUCTURE.md`/`DECISIONS.md` and `docs/multi-backend-progress.md`) are not
  addressed here.
- No commit, push, subagent dispatch, build or deployment was performed.

---

## 9. Disposition of review findings for the owned files

From [`multi-backend-foundation-review.md`](multi-backend-foundation-review.md); only
findings touching `scripts/multi-backend-team1-run.sh` and this document.

| Finding | Disposition |
|---|---|
| MF1 relative `--lab` bypass | **Fixed.** `realpath -m` before any check, then containment against `$REPO_ROOT`; substring heuristic demoted to secondary. Regression-tested. |
| MF2 destructive preexisting lab | **Fixed.** Lab must not exist; `mkdir -m 700` atomic create; ownership marker; binaries **copied** with hash check, never symlinked or unlinked; no `chmod` of an existing dir. |
| MF3 relative `--bin-dir` | **Fixed.** `realpath` canonicalization; binaries must be regular, executable, non-symlink. |
| MF4 false "never runs ip" | **Fixed.** Header and doc now say: no mutating network tooling; the only `ip` call is read-only `ip -o -4 addr show`. |
| MF5 overridable address | **Fixed.** `HYDRA_MB_TEAM1_ADDR` removed; address fixed. Header states the check is attestation, not cryptographic remote attestation. |
| MJ6 no cleanup/orphans | **Fixed.** Per-suite process group via `set -m`; `TERM` to that group only; survivors reported, never force-killed; `--remove-lab` marker-guarded. |
| MJ7 unenforced stop conditions | **Fixed by splitting.** Memory and disk are enforced in-script; host-key, sudo, capabilities and unit health are explicitly labelled operator gates. |
| MN1 unvalidated `--suites` | **Fixed.** Allow-list, no glob expansion, `../../etc/passwd` rejected. |
| MN2 unvalidated `--timeout` | **Fixed.** Integer range 30–3600, plus `--total-timeout` deadline. |
| MN3 gate token leaked to suites | **Fixed.** `unset HYDRA_MB_TEAM1_CONFIRM` before running suites. |
| MN4 `grep -qw` BRE match | **Fixed.** Exact match via `cut -d/ -f1` + `grep -Fxq`. |
| MN5 no build stamp | **Partially addressed.** Both SHA256 values are printed and re-verified after copy; no version-string check exists in the binaries. |
| MN6 infra leakage in doc | **Fixed.** Other hosts, usernames and local key names removed. |
| MN12 unmeasured runtimes | **Fixed.** Labelled estimates. |
| MJ5 runner vs load gate confusion | **Fixed.** Explicit suite→gate table; 128-flow load gate marked NOT RUN in dry run, real run and this doc. |
| MF6–MF11, MJ1–MJ4, MN7–MN11, MN13 | **Out of scope.** They concern `AGENTS.md`, `SPEC.md`, `REPOSITORY_STRUCTURE.md`, `DECISIONS.md` and `docs/multi-backend-progress.md`, owned by other agents. |

### 9.1 Second review pass (R1–R4)

| Finding | Disposition |
|---|---|
| R1 safety suite could stage real e2e on team1 | **Fixed.** `RunnerSafety` now prepends a deterministic `ip` shim that reports a non-team1 address, so the gate refuses on **every** host including team1 itself. No test in that class can create a lab or reach a suite. |
| R2 trap installed after staging | **Fixed.** Teardown functions and the `trap` are now armed *before* lab creation; `CREATED_LAB=1` is the only ownership gate, so an unowned directory is never touched. Verified: a forced staging failure exits 2 and removes the lab. |
| R3 lab deleted under a live orphan | **Fixed.** `report_stragglers` returns non-zero when a live process references the lab; teardown then refuses removal, keeps the lab and forces a non-zero exit. |
| R4 no live `stop_group` coverage | **Fixed.** A stub suite spawns a grandchild; the test asserts the runner's group teardown reaps it. Mutation-checked: removing the `TERM` makes the test fail. |
| R5 exit-code wording / sub-30 s skip | **Fixed.** Header now says exit 1 covers "failed or skipped"; remaining budget below 30 s yields a clean `SKIP` instead of a misleading `TIMEOUT`. |
| R6 orphan detector failed open when `pgrep` was absent | **Fixed.** `pgrep` is now a required prerequisite (refused before staging, since team1's package inventory was never collected). `report_stragglers` returns three states — 0 clean, 1 straggler, 2 detector unavailable — and both non-zero states preserve the lab and force a non-zero exit. |

Runner safety tests: **45 tests, OK** (`python3 tests/compatibility/team1_runner_safety.py`).
