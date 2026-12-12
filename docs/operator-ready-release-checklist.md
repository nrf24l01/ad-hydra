# Operator-ready release checklist — Core + Proxy (r14 source, 2026-12-03)

> **2026-12-05 — out of delivery scope (explicit user direction).** The user's current delivery
> direction is *"Proxy is deprecated, no proxy, we capture via ebpf"*. This Core+Proxy checklist is
> therefore **historical for the Guard-only delivery**: it is preserved unchanged below, its items
> are **out of delivery scope — not a new PASS and not a blocker**, and nothing here authorises
> touching any production process or service actually present. No Proxy *delivery* artifact, build,
> deploy, acceptance or release gate applies; this page is retained for history and for its still-
> general references (state, secrets, packaging limits), not as a route to run. The current
> Guard-only gate checklist is in [`PROCCESS.md`](../PROCCESS.md) §29; decision record DECISIONS046.

Scope: a **usable, tested Core+Proxy release candidate**, not full Guard. Entry points below are
read from the actual scripts; every `RUN:` line is **operator/team1 only** — the reviewer ran none
of them. Nothing here relaxes 8 s metadata / 15 s median / 60 s ceiling / 90 s publication.

## 0. Ordering (respect the running measurement)

1. Let the **current team1 w1 run finish**; do not start a second Hydra, fixture or build on it.
2. Then run §3 items A→D in order. **A and B may run in parallel only** on isolated ports/cgroups
   inside 2 vCPU / 4 GiB, and **never while C or D is running** (timing noise invalidates C/D).
3. C and D are **serial and alone** on the host.
4. Privileged smoke is **not re-run**: the r12 wrapper/launcher pins are unchanged
   (`cgroup_exec.py 67a9f306…`, launcher `2100ae2c…`). Re-run only if a perf or ORM change lands.

## 1. Evidence you already have vs evidence you still need

| Already proven (static/unit, current source `760f02c5…`) | Still needs runtime proof |
|---|---|
| `cargo fmt --check` clean; `clippy --workspace --all-targets -D warnings` clean on production files | Clippy on the final test file (`I2-clippy`, see artifact review §6) |
| Core lib **440 pass / 0 fail / 1 ignored**; `committed_ids_` 8/8; 23 new live-cache tests | Any Core+Proxy two-process behaviour (all of §3) |
| Architecture + contracts scripts exit 0; artifact/operator chain (stage→verify→gate) re-verified | Login/refresh, services, forwarding, Streams, plugins, farm on a real pair |
| Release binaries `hydra-core 57fe3ef2…` / `hydra-proxy a0879cb3…`, static PIE | Byte integrity and capture under load (C, D) |

## 2. Functional checklist (operator workflows)

| # | Task | Success criterion | Entry point | Blocked by |
|---|---|---|---|---|
| F1 | Install + start | both units active, `NRestarts=0`, UDS 0660 | `sudo bash scripts/install-hydra.sh`; `systemctl enable --now hydra-proxy hydra-core` | — |
| F2 | Bootstrap admin + login/refresh | login 200, access 60 s, refresh rotates, logout 204 | `runuser -u hydra-core -- hydra-core --database /var/lib/hydra-core/hydra.sqlite3 --key /var/lib/hydra-core/jwt.pem create user alice`; `POST /api/v1/auth/login`, `/refresh`, `/logout` | F1 |
| F3 | TCP/UDP/HTTP service + allowlist | apply revision ACK, listener/upstream as configured | UI Services, or `config/proxy.example.json` + `hydra-core apply <snapshot.json>` | F2 |
| F4 | Forwarding byte integrity | raw bytes identical both directions, half-close OK | `python3 tests/e2e/relay.py`, `tests/e2e/proxy_runtime.py` | F1 |
| F5 | Filter/checker enforcement | block only intended request; disable restores passage; checker over loopback | `tests/e2e/http_filters.py`, `tests/e2e/request_checkers.py` | F1 |
| F6 | Streams rows + raw bytes | flow/message rows visible; body pages exact | `tests/e2e/streams_workspace.py`; `GET /api/v1/traffic/messages/{id}/body` | F1 |
| F7 | Bounded-loss honesty | loss counters explained, no silent gap | status counters + `docs/telemetry-counters.md` | C |
| F8 | WASM plugin reload + unknown passthrough | plugin activates; malformed WASM does not crash; unknown protocols pass unchanged | `plugins/examples/length-prefixed` build + UI activate; `tests/e2e/http_filters.py` | F1 |
| F9 | Farm/flag regression (existing, not new) | farm run extracts + submits to fake checker; own_exposed not auto-submitted | `tests/e2e/flags_controls.py`, `tests/e2e/farm_host.py` | F1 |
| F10 | Persistence/restart/shutdown/memory | config survives restart, clean shutdown, RSS inside limits | `visible_traffic_release.py --restart`; `systemctl restart`; RSS from C | F1 |
| F11 | UI truthfulness | unsupported Guard/strict actions rejected with structured error, not shown as available | UI Services backend field + API 4xx | F1 |
| F12 | Browser workspace | one page socket, live bytes on select, flag as text | `python3 tests/e2e/browser_streams_workspace.py` (needs chromium) | F1 |

## 3. Remaining gate route (the actual M1 remainder)

A. **5 compatibility cases** — `python3 tests/e2e/m1_mixed.py` (a,b,c) and
   `python3 tests/e2e/m1_backend_registry.py` (d,e). Case (c) needs a staged
   `target/release/hydra-proxy-pre-m1`; absence **fails**, never skips.
B. **6 regression suites** — `relay.py`, `proxy_runtime.py`, `udp_history.py`,
   `udp_accounting.py`, `capture_relay.py`, `utf8_dense_telemetry.py`; expect exit 0, zero skips.
C. **Full 128-flow gate** — `python3 tests/performance/visible_traffic.py` against a **stamped**
   build. Needs `target/release/.hydra-build-stamp.json` from
   `python3 tests/fixtures/visible_traffic_harness.py stamp release`.
   **This may still FAIL**: last measured r12 39.058 s vs 15 s; r13/r14 latency UNMEASURED
   (probe flow listing returned 0 rows). Do not "fix" it by relaxing 8/15/60/90.
D. **Release gate (22 required cases)** — `python3 tests/e2e/visible_traffic_release.py`
   (`--restart` adds the 23rd). Exit 0/1/2 = pass / assertion fail / blocked; blocked is never a pass.

## 4. Not implemented — separate full-scope gap, not this release

Guard process and eBPF/kernel capture, Guard OBSERVE/SHADOW data plane, FAST enforcement,
independent mirroring, STRICT_RESPONSE (and its six feasibility gates), M2–M7 acceptance.
The UI/API must reject these truthfully; do not enable or advertise them.

## 5. Release decision rule and honest timeline

* Fix **only** blocking correctness, security, data-integrity or perf-gate defects before the
  candidate. No new benchmarks, profilers, tracers, architecture or cosmetic work unless an
  actual failure demands it.
* **A safe candidate with documented limitations is possible even if C fails**, because C is a
  performance gate, not a correctness gate — but only by explicit user choice, never by skipping
  or relabelling the test. If C fails, ship as "known limitation: metadata/capture visibility
  above the 15 s median bound under 128-flow load; measured r12 39.058 s".
* I give **no delivery duration**: unknown defects have unknown cost. Priority order is
  §2 → §3A → §3B → §3C → §3D; a blocker stops the line, it does not get deferred silently.
* Full user-amendment acceptance (Guard etc.) stays planned and open; this checklist must never
  be reported as overall completion.

## 6. Packaging and limits to state in release notes

`config/proxy.example.json` + `config/operations.example.json`, the two systemd units, and the
commands in `docs/INSTALL.md` / `deploy/README.md`. No Node runtime and no permanent Docker on the
deployment host. Secrets stay out of argv, env, logs and telemetry; the S3 installer reads them on
stdin. State: farm execution requires a configured host_runtime (work dir/uv or system python); in-progress Proxy history is not recovered
after restart; live ingest is best-effort and may drop a flush under database saturation.

Reviewer note: no code, config, README, build, Cargo, Hydra, fixture, network, SSH or Git operation
was performed for this page; no artifact was re-stamped.

> **Removed with the proxy plane (2026-12-12).** The proxy data plane was deleted product-wide (see `DECISIONS.md` 061); this checklist describes the removed proxy-pair release procedure and survives only as retired history.
