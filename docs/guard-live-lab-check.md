# Live A/D lab: passive defensive check

Initial check: 2026-12-09, approximately 17:41–17:43 UTC, Team1 and Team2.
For the later installation and capture result, see [Team2 Bazaar capture](#team2-bazaar-capture).

## Result

- Both VMs had eight running CTF containers, zero reported container restarts.
  Only the MariaDB container exposed a Docker health result (`healthy`);
  running status is not proof of application/checker success.
- **Neither VM had a running `hydra-guard` process.** Team1 retained its existing
  Core/Proxy processes; Team2 had no Hydra process. No service was started,
  replaced, stopped or reconfigured by this check.
- Service-container interface counters changed during a ~34-second passive
  window. This establishes network activity, **not checker attribution,
  successful flag put/get, application correctness or defensive filtering**.
- Guard content filtering remains design-only. There is no implemented
  REGEX/INLINE policy on these VMs to certify.
- Repository exploit scripts were **not downloaded or executed**.

## Observed service traffic

Counter deltas are for each container's `eth0`, RX/TX packets, not captured
application messages. They include internal traffic and potentially ARP.

| Service/container | Team1 RX / TX | Team2 RX / TX |
|---|---:|---:|
| WoW / Northreach | 137 / 273 | 284 / 894 |
| Vault | 2 / 2 | 2 / 2 |
| Minerfarm | 15 / 11 | 12 / 11 |
| Invoice frontend | 0 / 0 | 0 / 0 |
| Invoice backend | 20 / 13 | 19 / 13 |
| Bazaar | 27 / 20 | 25 / 20 |
| Auto web | 102 / 120 | 101 / 114 |

Window: Team1 33.914 s; Team2 33.841 s. No counter reset or PID change was
encountered. RX/TX interface-drop deltas were zero; this is **not** an end-to-end
packet-loss measurement. A quiet invoice frontend over this short interval does
not prove failure.

At sample A, Team2 WoW had two established TCP socket tuples; no permanent client
identity was inferred from source ports. TCP-only socket inspection says nothing
about Vault's UDP availability.

The public repository README service ports matched the installed service family:
Vault UDP 49374, WoW TCP 7700/7701 and HTTP 7780, Auto 17880, Minerfarm 17171,
Bazaar 18080, Invoice 19090/19091. The actual WoW container also publishes 7781.
Only README/service inventory was inspected; checker and exploit code was not run.

## Limits and blockers

1. A common gateway source address cannot distinguish scheduled checkers from
   other traffic. Checker results need a redacted scheduler/checker status
   artifact, not inference from packet counts or a running container.
2. No readable conntrack proc file or installed `conntrack` tool was found.
   Missing visibility was reported unavailable, not zero connections.
3. There were no Hydra-named nft objects in the inspected ruleset. Naming alone
   is not an exhaustive enforcement audit; the stronger direct observation is
   that Guard was not running.
4. A single `docker stats` sample showed Auto DB using approximately 108% CPU
   on Team1 and 100% on Team2. This is a shared live workload, not an idle
   qualification environment or a sustained CPU measurement.
5. Prior VM evaluation still applies: Team1 unprivileged bubblewrap is blocked
   by AppArmor; Team2 lacks bubblewrap. No security controls were weakened.
6. There was no active benign checker run, replay, exploit execution, packet
   payload collection, flag extraction/submission, NFQUEUE binding or BPF load.
   No gateway/ForcAD access or checker-secret use was performed.

## Evidence

Read-only Docker status/ports/stats, bounded `/proc/<container-pid>/net` socket
metadata/interface counters, and nft metadata were inspected. Raw payloads,
container environment, application logs, URLs, credentials and flags were not
exported. The two metadata snapshots were saved privately and downloaded:

Local directory: `/tmp/opencode/guard-content-vm-probe-20261209/evidence/`.
Remote directory on each team VM:
`/var/tmp/hydra-content-eval-20261209-native-r1-9c2a/`.

| Local file | SHA-256 |
|---|---|
| `team1-live-A.json` | `49d3ecfe387c811f9cc11a81949848ca305b53499468f23e4418418d12f81f84` |
| `team1-live-B.json` | `3140baa031d3c7f5c1eca5415e09cd571bd0bf2048aa4d7ac6ba70c50be165bd` |
| `team2-live-A.json` | `605aa8cf8060f691dc0247811dff3f0c37159b7d4daf3e28f00095b1b1020d14` |
| `team2-live-B.json` | `2b48ca2dcd71e19435e39ef6b87f430258e3c51d4f67a0b2ff8854900fdf70a0` |

Boot IDs remain those recorded in
[`guard-content-team-vm-evaluation.md`](guard-content-team-vm-evaluation.md).
No M3 gate or release/defense status was promoted by this check.

## Team2 Bazaar capture

On the operator's subsequent install request, Core and Guard were installed on
**Team2 only** (`10.58.57.3`, kernel `6.8.0-151-generic`). Both systemd units
were running and enabled. Guard observes Bazaar at `172.19.0.2:8080/tcp` on
`eth0` **inside Bazaar's network namespace** (host publication `18080/tcp`).
`bpftool net` in that namespace showed `guard_ingress` and `guard_egress`, link
IDs 9 and 10. The host interface and the other five services were outside scope.

**Live evidence:** 18:46:12–18:46:52 UTC, 40.094 s, with no requests generated
by this check. Both samples identified the same Guard instance and spool epoch.

| Measurement | Start | End | Change |
|---|---:|---:|---:|
| Guard durable sequence | 982 | 1,165 | +183 |
| Core committed sequence / Guard acknowledged sequence | 982 | 1,165 | +183 |
| Bazaar flow rows in Core | 51 | 62 | +11 |
| Bazaar message rows in Core | 880 | 1,041 | +161 |
| Guard dropped events | 0 | 0 | 0 |
| Kernel previews truncated | 497 | 588 | +91 |

Guard reported capture active without degradation or halt at both samples. The
kernel also counted two ambient non-IP frames. The 91 truncated previews mean
the stored observations cannot establish complete payload coverage. Only status,
counts and source identity were read for verification. Checker identity and
round success were not established. OBSERVE performed no blocking.

Before the live attach, an isolated TCP echo on the same kernel returned the
sent bytes intact; Guard reported both hooks attached and its durable sequence
advanced from 0 to 1 at the first positive sample. During the live window Guard
and Core averaged 0.44% and 0.64% of one vCPU, respectively; their ending cgroup
memory readings were 5.56 and 13.82 MiB. These are short-window measurements.
All eight team containers retained their IDs, start times and restart counts.

Deployment: `hydra-guard.service`, `hydra-core.service`, `/etc/hydra/guard.toml`
and the Core bootstrap snapshot `/etc/hydra/bazaar.json`. On service start a
one-shot namespace resolver checks the container identity, port publication and
interface address. If Docker recreates Bazaar independently of its systemd
stack, restart `hydra-guard.service` to bind the replacement namespace; an
address change requires a scope update. Reboot recovery was not exercised.
Core's HTTPS management endpoint is loopback-only. Guard had exactly the three
DECISIONS047 capabilities; Core had none. Mirroring, flag scanning and automatic
submission were off.

Artifacts: Guard `3302d311…`, embedded object `e0e1ccc3…`, Core `89f41a8c…`.
The passive counter report is `live-window.json`, SHA-256
`21346d8418d47d7cc09096ae9e36fce69561b2c2ee69dfa22fd8e0d7dad074ed`, in
`/tmp/opencode/team2-observe-install-tCFkRh23/` locally and
`/var/tmp/hydra-observe-install-o7gZUlc6/` on Team2. This is live capture
evidence for one service; it does not change M3, enforcement or release status.

## Team2 Bazaar node firewall

On 2026-12-09 at 19:18 UTC, nftables was enforcing **one operator test rule**
inside Bazaar's network namespace. Guard still runs in OBSERVE; this rule is
managed by the node, independently of Core's filter list. The IPv4 input rule
selects `eth0`, `172.19.0.2:8080/tcp`, and a TCP payload starting with the ASCII
text `GET /?__hydra_block_probe=6f3b297a` followed by a space. It drops the
matching packet. It does not reassemble requests or evaluate regexes. No live
client address or production request pattern was added to the policy.

| HTTP check through `10.58.57.3:18080` | Observed result |
|---|---|
| Exact test query, rule absent | `200` |
| `GET /` and a one-character variation of the query, rule active | Both `200`; no counter increase |
| Exact test query, rule active | Response timed out; drop counter advanced 0 → 6 packets by that sample |
| Stop the firewall unit and retry the exact query | Owned table removed; `200` |
| Start the unit again | Controls returned `200`; exact query timed out and counter advanced again |

On Team2, `/etc/team2-bazaar-firewall/rules.nft` is loaded by
`team2-bazaar-firewall.service`, enabled with `ctf-services.service`. It is a
systemd one-shot with no resident process. To remove its table and disable startup:
`systemctl disable --now team2-bazaar-firewall.service`. If Bazaar is independently
recreated, recheck the namespace and attachment before relying on the rule.
Stop/start was tested; a node reboot was not. All eight container start times and
restart counts, Core/Guard PIDs, Bazaar's existing NAT rules and the host table
inventory were unchanged during installation.

Evidence on Team2: `/var/tmp/team2-bazaar-firewall-rbhCEsUC/verification.json`,
SHA-256 `7e0c2b364a4b83d2eb34f471fab17a271a8b68b256e5738f4482f9f801e47da9`.

## Team2 Bazaar diagnostic mirror

On 2026-12-09, Core and Guard acknowledged mirror snapshot **4** (policy
revision **2**). The enabled **Bazaar TCP metadata** policy selects both
directions of the existing Bazaar eBPF capture on `172.19.0.2:8080/tcp`.
Guard remains in OBSERVE. The mirror copies observation metadata, including
the endpoints, direction, time, observed length and completeness. It omits
payload bytes and has no external collector.

| Live check | Result |
|---|---|
| Ordinary `GET /` through Team2 port `18080` and directly to the scoped service | Both returned `200`. The archive contained a client-to-server and a server-to-client record for the direct control's socket pair. |
| No generated service requests, 19:48:42–19:49:27 UTC (45.059 s) | Guard's emitted count rose **76 → 255** (+179 observations); dropped mirror records stayed at **0**. |
| Archive at the end of that window | **255** records: 106 client-to-server, 149 server-to-client. All 255 were in scope and metadata-only, **0 payload bytes**. |
| Deployment impact | Only Guard restarted to enable its mirror worker. Core's PID, all eight container IDs/start times/restart counts, the Bazaar namespace and its firewall test rule matched the pre-change baseline. |

Local archive on Team2:
`/var/lib/hydra/guard/mirror/33f7f575-a911-4c10-b302-de6c9cac1e03/`.
Guard owns the directory (`0700`) and files (`0600`). One worker drains a queue
limited to 64 KiB / 64 records. The archive limits are 4 MiB, 4,096 records and
one hour; age cleanup runs on writes. In the passive window Guard averaged
0.44% of one vCPU and ended at 5.58 MiB cgroup memory; Core averaged 0.55%
and ended at 48.61 MiB. These are observations at live traffic levels, not a
saturation or reboot test.

To stop new copies, an authenticated operator can turn off **Bazaar TCP metadata**
on Core's **Mirroring** page (`/#/mirroring`). The corresponding request is
`POST /api/v1/mirroring/policies/53c1ae00-0ff1-41ee-a4de-81812c4beb72/toggle`
with `{"enabled":false,"expected_revision":2}`; use the current **policy**
revision if it has since changed. This leaves eBPF observation and the separate
firewall rule in place. The temporary setup account was deactivated; its access
token returned `401` immediately afterwards.

Aggregate evidence on Team2: `/var/tmp/team2-bazaar-mirror-w_4bbthe/`.
`verification.json` SHA-256 `43604b0467af2377c0d77498a6314152793d3d9727f5bdfff330cb3b1d10e1c6`;
`passive.json` SHA-256 `2afa773f9eed2c50d98e847d8179382d53932b6a8eceaa3d30175e6c7df4f3a9`.
The mirror counts observations, not requests, checker results or blocked traffic.

## Guard content-filtering harness (2026-12-10 delivery)

The operator harness for defensive capture and content filtering lives in
`tests/operator/guard-filtering/` (`run_tests.sh` plus the scenario, failure
and measurement suites described in its README). It starts a lab-only
Core+Guard pair with two synthetic echo fixtures and produces its own evidence.

**Status: harness written; scenario execution NOT RUN.** The dated operator
restriction in `docs/multi-backend-progress.md` §1 forbids starting Hydra or
capture fixtures on this dev host; runtime verification is authorized only on
the team1 VM. Until a team1 run record exists:

| Scenario | Result |
|---|---|
| a — TCP/UDP synthetic traffic visible in Traffic Explorer | NOT RUN |
| b — binary (NUL/0xFF) payload hex-exact via capture-body API | NOT RUN |
| c — NFQUEUE drop of a matching TCP packet (service never receives it) | NOT RUN (needs root + `inline` build) |
| d — matching UDP datagram dropped | NOT RUN |
| e — split-TCP pattern passes (documented packet-scope limitation) | NOT RUN |
| f — python checker fallback counted as unknown (`on_error=allow` passes) | NOT RUN |
| g — queue exhaustion fails open; service stays reachable | NOT RUN; the `kernel_overflow` counter is additionally **not observable** via `GET /system/guard` (GuardStatus carries rule counters only) — a wire-contract gap, recorded as such |
| h — `kill -9` Guard: selectors gone, service reachable ≤5 s | NOT RUN |
| i — live rule enable/disable without Guard restart | NOT RUN |
| j — Docker FORWARD-scope filtering | NOT RUN (needs docker on the target host) |
| measure.py — capture-only vs observe-eval vs INLINE p50/p99, RSS, CPU (60 s × 3) | NOT RUN |

Nothing above is a PASS. A team1 run must reproduce this table from the
harness's own output before any scenario may be recorded as passing.

## Live operator-pipeline validation (team1, 2026-12-11)

Fresh install via `scripts/install-hydra.sh --archive /root/hydra-lab-install.tar.gz`
(binaries `hydra-core`/`hydra-proxy`/`hydra-guard`, sha256-verified bundle;
backup `/var/backups/hydra/20261211T103701Z-28cf61c9`; credentials
`/root/hydra-install-credentials.json`). Kernel: Linux 6.8, team1.

Evidence produced live this session (operator-authorized):

| Step | Result |
|---|---|
| Installer (Core+Proxy+Guard units) | PASS — all three units `active` |
| UI served at `https://localhost:8080` | PASS (login page; API needs `Origin: https://localhost:8080`) |
| API login (`test1`) | PASS — access JWT 60 s |
| Guard status via `/system/guard` | PASS — `connected: true`, `kernel_available: true`, rules/scope revisions reported |
| Create guard service (`bazaar-guard`, ens18/10.58.57.1:18080 tcp observe) | PASS — HTTP 202, revision applied, kernel attached |
| External ingress traffic in `/traffic/flows` | PASS — flows with client IP, ports, byte counts |
| Add regex filter via `POST /filters` | PASS — HTTP 202, applied rules revision advanced |
| `rule_hits` in `/system/guard` | PASS — hits increment with matching external traffic (`raw.bytes` rule) |
| INLINE/NFQUEUE enforcement scenarios (c–j) | NOT RUN |
| measure.py p50/p99/RSS/CPU | NOT RUN |
| Guard attach with duplicate capture sources | NOT RUN (single service attach only, per `single_attach`) |

Kernel verifier failure and fix (2026-12-11): the shipped kernel object was
rejected at `BPF_PROG_LOAD` (`size=65535 > mem_size=592`, `R3 min value is
outside of the allowed memory range`) after the 054 delivery — see
DECISIONS055 for the root-cause chain and the fix. Final object verified
`load+attach OK` for `guard_ingress` and `guard_egress` on ens18 via the
`kernel_load_probe` on team1; capture then flowed and hits were observable.

Findings recorded for future changes:

- **Packet-scope rules must use `raw.bytes`.** A `stream.text` regex rule
  applies cleanly (HTTP 202) but never hits on the Guard observe path: the
  evaluation fields are `raw.bytes`/`raw.truncated`/`direction`. Confirmed
  live: `stream.text` → no hits; identical pattern on `raw.bytes` → hits.
- **Loopback traffic is invisible to the interface TCX.** Requests made on
  team1 to `10.58.57.1:18080` route via `lo`; only traffic that actually
  traverses `ens18` (peer host, laptop) is captured. Generating deterministic
  test traffic therefore requires an external vantage point.
- **Fat diagnostics on wire replies.** Before the fix, a verifier log embedded
  in `last_error`/apply errors exceeded Guard's 256 KiB control encode budget;
  Core reported `guard status failed: OutOfRange found 489977 bytes, limit
  262144`. Both status (`set_error`, 4 KiB) and apply replies
  (`bounded_error_text`, 64 KiB) are bounded now; the full text is always in
  `journalctl -u hydra-guard`.
- **Login/Origin.** The CSRF check rejects requests without
  `Origin: https://localhost:8080` before credentials are evaluated; the
  installer-credentials JSON password can be shell-mangled (`!`), so verify
  credentials via a CLI-created operator account.
- **team1 machine facts:** no clang (compile eBPF locally, scp the object);
  `bpftool 7.4`; guard gRPC socket peer-auth rejects uid 0 — run status probes
  as `runuser -u hydra-core`; direct `scp` to `/usr/local/bin` fails with
  ETXTBSY while the unit runs — scp to `/tmp` + `install -m 0755` + restart.

The 054 harness scenario table above remains the authority for INLINE
enforcement claims and is unchanged: **NOT RUN**.

## Session addendum (2026-12-11, later): UDP capture, INLINE enforcement and the inline-defect chain

Follow-up to the section above. Same session, same authorization, same host
(kernel `6.8.0-155-generic`). External vantage point: the operator's laptop
(`10.58.57.0`); team1-local requests still never traverse `ens18`.

### Verified live

| Claim | Method | Result |
|---|---|---|
| UDP capture (Core flows) | `vault-guard` UDP/49374 observe on ens18; datagrams from laptop | **PASS** — kernel counters advance (`durable_seq` +~2/datagram), flows stored and served: `transport=2`, client IP/ports, `bytes_client_to_server: 17` per 17-byte datagram. Use `GET /traffic/flows?transport=2&limit=…` (numeric `transport`, 2 = UDP). |
| TCP INLINE drop | `echo` fixture on `10.58.57.1:18099`, inline service, enforce `raw.bytes regex DROPMARKER[0-9]+ → drop_packet` | **PASS** — benign line delivered; `DROPMARKER31337` never reached the fixture; `inline_counters.dropped` 7 (SYN/data/ACK all dropped), `rule_hits` incremented. |
| UDP INLINE drop | host-bound UDP echo on `10.58.57.1:49400`, inline service, enforce `UDPMARKER[0-9]+ → drop_packet` | **PASS** — benign datagram delivered and echoed; `UDPMARKER888` never reached the listener; `inline_counters.dropped` 1; echo absent on the client. |
| INLINE fail-open visibility | new `InlineCounters` on the wire (below) | **PASS** — `/system/guard` exposes `inline_counters`; the live test that exposed the defect chain read `unavailable_allow: 20` directly. |
| INLINE survives a Guard restart | restart `hydra-guard`, no Core action | **PASS** after fix — journal: `inline re-activated from last-good plan queue=100`, queue bound immediately. Before the fix the queue stayed unbound (stale nft table, empty `nfnetlink_queue`) until the next revision change. |
| Kernel 6.8 | team1 only | **PASS**. Kernel 7.x: **NOT RUN** (no accessible 7.x host; team2 SSH password rejected). |

### Defects found live and fixed (see DECISIONS056)

1. **INLINE rules were never wired into the decision engine.** `InlineLifecycle::update()`
   built the engine with `rules: None`, so every queued packet fail-opened with
   `unavailable_allow`. Shadow-mode hits looked healthy, so nothing surfaced — the
   counters made it visible, the fix passes the `RuleCoordinator` into the engine.
2. **A Guard restart silently deactivated INLINE.** Last-good state restores
   `applied_revision == desired`, Core skips the apply, and the queue was never
   re-bound. Startup now re-activates INLINE from the last-good plan (journal line
   above); the rule snapshot is NOT restored from disk — Core pushes it because a
   fresh process reports `applied_rules_revision = 0`, and until it arrives packets
   fail open, counted as `unavailable_allow`.
3. **INLINE counters were invisible.** Additive wire change `guard.proto`:
   `InlineCounters inline_counters = 18` on `GuardStatus` (dropped, accepts,
   scope_miss, incomplete_allow/deny, unavailable_allow, parse_failed_allow,
   admission_full, verdict_errors, queue_overflow), projected through Core's
   `GuardView` into `/system/guard` and the regenerated OpenAPI snapshot.

### Deployment finding (recorded, superseded later the same day)

**A DNAT'd service cannot be enforced by the INLINE input hook.** UDP/49374 is
published by docker-proxy: prerouting DNATs to the container address, so at the
input hook `ip daddr 10.58.57.1 udp dport 49374` no longer matches and the
datagram bypasses the queue entirely (kernel capture still observed it; hits
were counted by the observe path, but no verdict ever applied). The verified
UDP drop used a host-bound listener (`10.58.57.1:49400`, no DNAT). Operators
must bind inline-enforced services on the host address, not behind a local
DNAT/port-publish; this constraint needs a prerouting-hook design change to
lift and is documented, not silently ignored.

> **Superseded (2026-12-11, final):** the prerouting-hook design change was
> implemented and verified — see the docker `-p` addendum below. docker
> `-p`-published services are now enforceable in both directions.

### Lab state after the session

Test services/rules deleted; `bazaar-guard` (TCP/18080 observe) recreated and
applied clean (`desired == applied`, `last_error: None`); test fixtures removed.

## Session addendum (2026-12-11, final): docker `-p` INLINE enforcement via pre-DNAT prerouting

Implements the approved design
(`docs/superpowers/specs/2026-12-11-docker-p-inline-enforcement-design.md`):
inline enforcement moves from the input hook to a **pre-DNAT prerouting
queue** (priority `dstnat - 10` = −110) plus a conntrack reply selector, so
docker `-p`-published services are enforceable with the service configured as
host IP + published port. Two queues: `queue_start` (client→service) and
`queue_start + 1` (service→client); direction attribution is by queue
identity, never tuple guessing. A locally generated service reply (host-bound
services) is covered by an `output` chain at priority `filter + 10`.

### Defect found live: nft JSON `ct status == dnat` never matches

The first live activation failed twice, both caught by honest failure paths:

1. **nft JSON rejects the CLI ct tuple spelling.** `ct original proto-dst` is
   valid CLI but the JSON parser rejects it ("Unknown ct key"); the JSON
   encoding is `{"key": "proto-dst", "dir": "original"}` (nftables 1.0.9,
   kernel 6.8). Fixed in `82be3e4`; the batch was dry-run validated with
   `nft -j -c` on the lab host before deployment.
2. **The JSON equality form of `ct status` never matches a live connection.**
   With the batch finally applying, external clients could still receive
   server→client marker payloads from docker containers. Per-rule counters on
   a diagnostic chain at the same priority proved it: the JSON
   `{"op": "==", "left": {"ct": {"key": "status"}}, "right": "dnat"}` compiles
   to an *equality* test against the whole status bitmask — but every live
   connection carries additional status bits (confirmed, seen-reply), so it
   matched **0** reply packets while the CLI form (`ct status dnat`, a bitmask
   test) matched 3/3. `nft monitor trace` showed the reply traversing the
   Guard chain straight to `policy accept`. The JSON encoding of the bitmask
   test is `{"op": "==", "left": {"&": [{"ct": {"key": "status"}}, "dnat"]},
   "right": "dnat"}` (renders as `ct status & dnat == dnat`). Fixed and
   deployed.

Diagnosis method (kept for the record): `/proc/net/netfilter/nfnetlink_queue`
shows per-queue delivered counts (a queue that never received a packet rules
out engine bugs), and `nft monitor trace` with a `meta nftrace set 1`
witness rule at −111 shows every chain/rule evaluation.

### Verified live (team1, kernel 6.8, nftables 1.0.9, external vantage laptop 10.58.57.0)

docker `-p` fixtures on `10.58.57.1`: TCP echo 49420, TCP banner 49421
(`DROPMARKER999`), UDP echo 49422, UDP marker-echo 49423. Rule: enforce
`raw.bytes regex DROPMARKER[0-9]+ → drop_packet`, inspection
`packet_payload/both/deny`.

| Claim | Result |
|---|---|
| TCP benign echo through docker `-p` delivered | **PASS** |
| TCP client→server marker never reached the container (`docker logs` clean, `dropped` counter) | **PASS** |
| TCP server→client banner never reached the client | **PASS** (via the `output` chain — docker's userland proxy terminates published TCP locally; the prerouting reply rule is transport-independent and was proven on UDP) |
| UDP benign datagram delivered and echoed | **PASS** |
| UDP client→server marker never reached the container (`docker logs` 0 markers, `dropped` incremented) | **PASS** |
| UDP server→client marker reply never reached the client (after the `ct status` fix; **leaked before the fix**) | **PASS** |
| Engine unit probes: UDP reply skb queued on the reply queue is dropped; c2s skb scoped by envelope | **PASS** (313 lib tests with `--features kernel,inline`) |
| Whole selector batch validates with `nft -j -c` on the lab host | **PASS** |

Counters after the UDP matrix (`/system/guard`): `dropped: 3, accepts: 8,
rule_hits: 4`, `scope_miss/incomplete/unavailable/parse_failed/
admission_full/verdict_errors/queue_overflow` all 0.

### Constraint experienced live

The capture slice observes exactly one enabled service (`unsupported_scope`
rejection with two enabled guard services), so INLINE verification required
temporarily disabling `bazaar-guard`; it was re-enabled afterwards and the
system applied clean (`desired == applied == 39`, `last_error: None`). The
documented nat-output gap remains: a **host-local** client to a docker `-p`
service is DNAT'd in nat output and never traverses prerouting (external
clients — the threat model — are always covered).

### Lab state after the session

All test services, rules and containers removed; `bazaar-guard` re-enabled;
no `hydra_diag`/probe tables left; only the owned `hydra_inline_<instance>`
table remains.

## Session addendum (2026-12-11, IPv6): guard INLINE accepts IPv6 unicast endpoints

IPv6 local addresses were rejected at scope validation even though the nft
ruleset already rendered `ip6` selectors, the queue parser parsed IPv6 and the
engine matched scopes on `IpAddr` equality. The gates were lifted and the
endpoint quality check made family-aware (rejects `::1`, `::`, `ff00::/8`,
`fe80::/10`, the deprecated `::/96` v4-embedded classes and `fec0::/10`).

**IPv6 is INLINE-only (corrected after review):** the kernel capture
classifier emits IPv4 frames exclusively (`0x86dd` → `NotIpv4`, counted as
ambient non-IP traffic that by design never reads as capture loss), so IPv6 +
OBSERVE would apply cleanly and silently observe nothing. It is refused with
the typed code `capture_unavailable_for_family`. INLINE enforcement runs
through the nft selectors (family-independent), so it stays available; its
Guard flow telemetry and mirroring remain IPv4-only until the classifier
emits v6 frames.

### Defect found live and fixed (`95cd4b2`)

The first v6 apply failed with `scope_encode_failed: IPv4 scope has non-zero
address tail bytes`: `publish()` in the kernel backend hardcoded
`FAMILY_IPV4` while the address bytes were family-aware, so the scope
encoder's IPv4-tail rule rejected the 16-byte v6 address. The kernel ABI
itself already supports IPv6 (`FAMILY_IPV6`, 16-byte addr, decode tests in
`hydra-ebpf-common`). The family now follows the endpoint via
`AttachPlan::scope_keys()`.

### Verified live (team1, kernel 6.8, nft 1.0.9, netns vantage)

The lab has no routed IPv6, so the external vantage is a temporary network
namespace (`hydra-v6`, ULA `fd00:6176::2/64`) behind a veth whose host side
(`fd00:6176::1/64`) hosts the fixtures — packets genuinely traverse the
host's prerouting/output hooks. Python fixtures on the host: TCP echo 49620,
TCP banner 49621 (`DROPMARKER999`), UDP echo 49622, UDP marker-echo 49623.
Rule: enforce `raw.bytes regex DROPMARKER[0-9]+ → drop_packet`,
packet_payload/both/deny. One transport per service (single-scope slice), so
the matrix ran twice: once with the service as UDP, once as TCP.

| Claim | Result |
|---|---|
| UDP benign datagrams delivered and echoed (before/after markers) | **PASS** |
| UDP client→server marker never reached the fixture (`dropped`, no `LEAK` in fixture journal) | **PASS** |
| UDP server→client marker reply never reached the client | **PASS** |
| TCP benign connections delivered and echoed | **PASS** |
| TCP client→server markers never reached the fixture | **PASS** (with the TCP scope active; a first run with only the UDP scope active showed the marker reaching the fixture — proving the transport scoping is real, not a silent pass-through) |
| TCP server→client banners never reached the client | **PASS** |
| v6 selector batch validates with `nft -j -c` (`ip6 daddr/saddr`, family-agnostic reply rule) | **PASS** |
| Scope applied clean: `desired == applied`, `last_error: None`, `inline_counters` live | **PASS** |
| IPv6 + OBSERVE refused with `capture_unavailable_for_family` (kernel capture is IPv4-only; added after review) | **PASS** (unit) |
| IPv6 capture / flows / mirror for an INLINE v6 service | **NOT SUPPORTED** — kernel classifier emits IPv4 only; enforcement is unaffected, telemetry stays IPv4-only |
| docker `-p` v6 publishing (daemon ip6tables DNAT) | **NOT RUN** — docker's v6 port-publish needs daemon-side ip6tables configuration outside this change; host-bound v6 covers the selector semantics |
| Global-unicast / routed v6 from a real external host | **NOT RUN** — no routed v6 in the lab; the netns vantage exercises the same hooks |

Counters after the UDP matrix: `dropped: 2, accepts: 5, rule_hits: 2`, all
failure counters 0. After the TCP matrix: `dropped: 32, accepts: 43,
rule_hits: 34`, all failure counters 0.

### Lab state after the session

Test service/rule deleted; `bazaar-guard` re-enabled (`desired == applied ==
46`, `last_error: None`); fixture unit stopped, netns and veth removed, no
leftover nft tables.

## Session addendum (2026-12-12): python-decided INLINE drop (held verdict)

Implements the approved design
(`docs/superpowers/specs/2026-12-11-python-inline-drop-design.md`): a
`filter_type: python` enforce rule on an INLINE scope no longer falls through
to the regex engine (which cannot decide it). After regex evaluation yields no
terminal decision, the engine holds the packet and asks the bounded Python
pool; `Match` applies the rule's action, every other outcome is
`PythonOutcome::Unknown` (no program, busy, timeout, missing pool) and applies
that rule's `inspection.on_error` — `allow` (fail-open) or `deny`
(fail-closed) — always counted (`checker_fail_allow` / `checker_fail_deny`,
new additive `guard.proto` fields 11/12, projected to `/system/guard`).
`InlineGuardCounters` omits partial counter reports rather than inventing
zeros.

### Verified live (team1, kernel 6.8.0-155, nft 1.0.9, netns vantage `pyprobe` 10.58.99.2)

Binaries built `--features hydra-guard/kernel,hydra-guard/inline` (default
features refuse inline config). `bazaar-guard` disabled during the matrix,
re-enabled after. Fixture: `systemd-run` transient TCP echo on
`10.58.57.1:49630`. Checker pool: `[capture.python] program_root +
deadline_ms=500` (see the timing note below). Rule: enforce
`raw.bytes regex PYMARKER-[0-9]+ → drop_packet`, packet_payload/both,
`on_error: allow` → later PATCHed to `deny`.

| Claim | Result |
|---|---|
| Program missing → packet held, Unknown → allow releases; `checker_fail_allow` counts, `rule_unknown: <rule>:no_program` | **PASS** (marker echoed, `fail_allow: 20`) |
| Program provisioned → Match drops marker (`dropped`, `rule_hits`), NoMatch benign echoed | **PASS** (`dropped: 9, hits: 9`, zero checker failures) |
| Slow program (sleep 1 s > 500 ms deadline) → Unknown → allow releases after the hold | **PASS** (echo delivered ≈1.0 s after send; `fail_allow: 16`, `unknown: busy: 14, timeout: 2`) |
| Same slow program, `on_error: deny` → fail-closed drop regardless of payload | **PASS** (marker **and** benign dropped; `fail_deny: 2`, `unknown: timeout: 2`) |
| Fast program under `deny`: disposition affects only Unknown | **PASS** (Match still drops `hits: 10`, NoMatch still echoes, zero checker failures) |
| New counters visible in `/system/guard` (`checker_fail_allow`/`checker_fail_deny`) | **PASS** |

### Timing and operational findings (recorded honestly)

- **Default 20 ms deadline cannot cover bwrap cold start.** With the default
  `deadline_ms`, every first check timed out (`busy: 18, timeout: 2` over a
  20-packet burst) and fail-opened. The lab raised the deadline to 500 ms for
  the matrix; this is an operator tuning knob, not a code change. Cold-start
  latency and pool sizing under load remain **NOT RUN** (no saturation test).
- **Program files are bind-mounted into pool workers; replacement requires a
  Guard restart.** Overwriting `<rule_id>.py` while workers were alive let the
  stale bind decide the next check (old program → NoMatch → echo). This is a
  real operational limit, not a test artifact: program updates are not hot.
- **Counters lag one status push.** A `/system/guard` read immediately after a
  probe can show the previous snapshot; a second read after ~1 s showed the
  incremented values.
- **Host-local probes bypass the queue.** Connections made on team1 to
  `10.58.57.1` route via `lo`/output and never hit the prerouting queue (the
  documented nat-output gap); the netns vantage is required, consistent with
  the earlier addenda.
- **Guard SIGTERM shutdown times out on every restart** (systemd `stop-sigterm`
  → SIGKILL after 15 s, 6/6 restarts this session, including with no inline
  scope active). Verdicts were unaffected (each restart re-activated from
  last-good), but the process never exits gracefully within the unit timeout —
  recorded as an open issue, not introduced or fixed by this change.

### Lab state after the session

Test rule and service deleted, program directory removed, `bazaar-guard`
re-enabled (`desired == applied == 53`, `apply_status applied`,
`last_error: None`, `inline_counters: null` — no inline scope active),
fixture unit stopped, `pyprobe` netns removed, guard config restored from
backup, all production containers `Up 2 days` throughout.
