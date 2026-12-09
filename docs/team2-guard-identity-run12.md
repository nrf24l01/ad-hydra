# Team2 TB-05 distinct-UID run 12 — TCP PASS 53/53; UDP 52 PASS with one mandatory NOT RUN (`uid_root_not_authorized`); postflight 7/7 both; acceptance NOT RUN (rc 3)

**Date:** 2026-12-09 (executed 2026-12-08 ~21:58–22:03 UTC)
**Status:** **BLOCKED by one mandatory NOT RUN on UDP.** Preflight **16/16 PASS**; **TCP 53 PASS /
0 FAIL (rc 0)**; **UDP 52 PASS / 0 FAIL / 1 mandatory NOT RUN (rc 3)**; postflight rows **7/7 PASS
on both**; acceptance `--require-both --require-bindings` **NOT RUN, exit 3**. The round-14
durability fix is confirmed working on both transports. The UDP NOT RUN is a **fail-closed harness
classification defect**, not a product security defect: the security properties hold
(`guard_source_rows=0`, `traffic_rows=0`, OS connect succeeded then EOF as uid 0). Nothing was
retried, no harness edit, no workaround. Nothing is claimed as accepted; no release claim.

**Authority:** `.review-20261208/uid-round14/review.md` — APPROVE_FOR_BOUNDED_TEAM2_UID_RUN.
**Authorization:** explicit user direction (Team2 exclusive; Team1 untouched).
**Evidence:** `/tmp/opencode/team2-identity-run12-20261209-3toqdz3p/`.

## 1. Counts

| Phase | Result | Rows |
|---|---|---|
| stage (regenerated from round-14 harness) + transfer | **OK** | `source-26` 26/26 (`2bcd0946…`), `stage-all` 33/33 (`d4f01f9d…`), 5 pins exact |
| `preflight` | **PASS rc 0** | **16/16** |
| `distinct-uid --transport tcp` | **PASS rc 0** | **53 PASS / 0 FAIL** / 9 diagnostics NOT RUN |
| `distinct-uid --transport udp` | **NOT RUN rc 3** | **52 PASS / 0 FAIL / 1 mandatory NOT RUN** / 9 diagnostics NOT RUN |
| postflight rows | **PASS** | **7/7 on both transports** |
| acceptance `--require-both --require-bindings` | **NOT RUN** | **exit 3** |

Static suites `test_uid.py` 569/0, `test_shell.sh` all passed. Contracts unchanged (16 preflight
rows, `GUARD_CAP_MASK` `0xc000001000`, gates 46/7/26).

**Postflight note.** A standalone `--phase postflight` refuses a pre-existing evidence root by
design (`REFUSED: evidence root already exists`, rc 2 — the stale-reuse guard). The seven postflight
gates are written by the case phase into the same bound `status.tsv`, so the postflight result is
**7/7 PASS** on both transports.

## 2. Transients recorded (round-14 confirmation series)

- **TCP (PASS):** not durable at 3 ms and 579 ms; durable `seq=20 ack=20` after **1375 ms**, stable
  through 12269 ms (8 samples, bound 15000 ms).
- **UDP (PASS):** not durable at 2 ms and 527 ms; durable `seq=14` after **1284 ms**, then **advanced
  to `seq=16` at 12157 ms and 14948 ms** — the exact run-11 shape, now PASSing because the ACK is
  compared against `durable_sequence_max`.

## 3. traffic_storage and counts

| Item | TCP | UDP |
|---|---|---|
| `traffic_storage` | **zstd** | **zstd** |
| Positive flows / messages / rows | 5 / 10 / 5 | 2 / 12 / 2 |
| After negatives flows / messages | 10 / 20 | 4 / 24 |
| Core `capture_ack` positive → after | 20 → 40 | 16 → 30 |
| Negative peers rows | 0 / 0 / 0 | 0 / 0 / 0 |
| `durable_sequence` (max) / `acked_floor` | 20 / 20 | 16 / 16 |
| Guard caps (all five) / `NoNewPrivs` | `000000c000001000` / 1 | `000000c000001000` / 1 |

## 4. The UDP NOT RUN — measured cause

`uid_root_not_authorized` PASSes only when the OS connect succeeded **and** `classify_probe`
returns `refused_status`. Measured:

| Evidence | TCP | UDP |
|---|---|---|
| OS connect | `connected_then_eof`, connected=true, `bytes_sent=0`, uid 0/gid 0/groups [61000] | **identical** |
| Core persisted `last_error` | `guard status failed: … "transport error"` → `refused_status` → **PASS** | bare `guard backend is not connected` → `refused_connect` → **NOT RUN** |
| `guard_source_rows` / `traffic_rows` | 0 / 0 | **0 / 0** |

`apps/hydra-core/src/infrastructure/guard_client/reconcile.rs:252-292` persists two shapes: a
`connect()` failure writes the **bare** `"guard backend is not connected"` (the `: {error}` detail
goes only to the in-memory tick), and a post-connect `status()` failure writes
`"guard status failed: …"`. Both result from the Guard accepting the Unix connection then dropping
peer uid 0; which one Core persists depends on whether the drop lands before or after the client
channel/h2 handshake — a race.

**Decisive within-run control:** in the **same UDP run**, `uid_wrong_group_uid_refused`
(negative-61004) PASSed with *"OS connect succeeded + Guard status failure (drop)"*. Same lab, same
Guard process, same socket — so the accept-then-drop path does produce the `refused_status` shape,
and the root row simply lost the race. That rules out a transport or product regression.

**Secondary accuracy note:** `uid_probe.classify_probe`'s docstring says the persisted
connect-failure shape is `"guard backend is not connected: <connect error>"`, but the product
persists the **bare** string. Classification still treats the bare form correctly; only the
docstring is inaccurate.

## 5. Acceptance

`verify_uid.py acceptance --require-both --require-bindings` over both status files and both
`run-bindings.json`: **`NOT RUN <udp>/status.tsv`, exit 3**. Both bindings were accepted (no
hash/binding mismatch). The single NOT RUN is UDP `uid_root_not_authorized`; TCP is 53 PASS / 0 FAIL.

## 6. Host integrity and secrets

Host compare before→after **all `true`**. After cleanup: 0 `/run` lab, 0 `/opt` stage, 0 `hydra-*`
processes, 0 netns, 0 `vhid*` veth; `passwd`/`group` unchanged; ids 61000–61006 never owned; no
remount/bind/setcap; local pinned store untouched. Secrets: **98 files, 0 hits**; both secret gates
PASS on both transports.

## 7. Not claimed / NOT RUN

All nine diagnostics remain NOT RUN on both transports (`uid_kernel_capability_probe`,
`uid_worker_isolation`, `uid_collector_isolation`, `uid_systemd_unit_behavior`, `uid_tls`,
`uid_db_wal_shm_mode`, `uid_journald_secret_scan`, `uid_git_provenance`,
`uid_production_account_provisioning`). No whole-product or release claim. Prior history
(runs 1–11, M1 run 3, Team1 lifecycle, collector run 3) unchanged.

## 8. Next exact step (not done here)

Reviewed round-15 fix for `uid_root_not_authorized`: accept the bare
`"guard backend is not connected"` as accept-then-drop **only when** the OS connect category is
`connected_then_eof`/`connected_open` with `bytes_sent=0`, `guard_source_rows=0` and
`traffic_rows=0` for that peer — the OS probe already proves the socket was opened and then closed,
so a Core connect failure cannot mean "the Guard never saw a peer". (Alternative: bounded
re-observation of Core's reconcile until it records the status-failure shape.) Keep every existing
FAIL condition, and add tests for both Core shapes with identical OS evidence. Then re-run
preflight → tcp → udp (fresh tokens) → postflight → acceptance. No inline fix, no workaround, no
permission widening.