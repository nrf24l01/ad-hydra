# Guard content-filtering operator harness

Lab for the 2026-12-10 guard capture + content-filtering delivery (plan:
`docs/superpowers/plans/2026-12-10-guard-capture-filtering.md`, Task 10).

It runs a **lab-only** Core+Guard pair against two **synthetic** echo
fixtures (TCP + UDP), then measures filtering behavior and performance.
It never touches pre-existing services, Docker configuration, or firewall
state outside its own `hydra_inline_<instance>` nft table.

## What it measures

| Scenario | Claim under test |
|---|---|
| a | TCP and UDP synthetic traffic is visible in the Traffic Explorer API |
| b | Binary payload (NUL/0xFF) round-trips hex-exact via the capture-body API |
| c | Regex `drop_packet` rule drops a matching TCP packet at NFQUEUE — service-side evidence: fixture received-log never contains the marker |
| d | A matching UDP datagram is dropped |
| e | A marker split across two TCP segments passes — the **documented** packet-scope limitation (asserted behavior, not a bug) |
| f | Python checker with no program on the Guard host → `on_error=allow` lets the payload pass and the unknown is counted, never silent |
| g | NFQUEUE queue exhaustion under flood → fail-open (service stays reachable); the `kernel_overflow` counter is reported only if observable |
| h | `kill -9` Guard → nft selectors gone and service reachable again within 5 s |
| i | Rules enable/disable live, mid-traffic, without a Guard restart |
| j | Docker-published traffic filtering via the FORWARD queue (requires docker; otherwise SKIP with the reason) |

`measure.py` additionally reports p50/p99 echo RTT, Guard RSS and CPU% for
capture-only vs capture+observe-eval vs capture+INLINE (10 rules), 60 s × 3
repeats. Queue high-water and per-packet drop/accept counters are **NOT RUN**
today: GuardStatus exposes rule counters only, and the harness refuses to
invent numbers that the wire contract does not carry.

## Running

```sh
HYDRA_GF_CONFIRM=yes sudo sh tests/operator/guard-filtering/run_tests.sh
```

Requirements: root (NFQUEUE), a Rust toolchain (or `HYDRA_GF_BIN_DIR` with
prebuilt binaries), `python3`, and optionally `docker` for scenario (j).
Evidence lands in the lab directory's `evidence/` folder (kept on failure;
add `HYDRA_GF_KEEP=yes` to keep it always).

## Honesty rules

- Every scenario prints PASS/FAIL/SKIP with its evidence line; a SKIP names
  its missing precondition.
- Nothing is inferred from a previous run: each scenario generates its own
  traffic and reads its own evidence files.
- A missing runtime (root, docker, Guard build without the `inline` feature)
  is reported as NOT RUN, never as PASS.

## Status

- **2026-12-10: harness written; scenario execution NOT RUN.** The local
  operator restriction in force (see `docs/multi-backend-progress.md` §1 and
  `DECISIONS.md`) forbids starting Hydra or capture fixtures locally; runtime
  evidence must come from the authorized team1 VM. Until a team1 run record
  exists, every scenario above is NOT RUN, not passed.
