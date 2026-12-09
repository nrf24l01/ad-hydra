# Team-1 capture verification — durable handoff

**Status:** verified read-only on 2026-11-23; capture is live and the port expansion is real. This document records what the evidence supports and what it does not.
**No historical-fault claim:** a short healthy window plus a 15-minute flow census cannot show that an earlier intermittent fault is fixed. Treat any "resolved" statement about the pre-existing minerfarm capture problem as unsupported.
**Scope:** authorized team-1 host only (address omitted). No secrets, credentials, payload bytes or decoded field values appear here.
**Change footprint:** this file only. No remote writes, code, contract or test changes accompany it, and `tests/e2e/tcp_framing_capture.py` is owned by another agent.

> **Follow-up 2026-11-23T16:55–16:59Z — read §14 first.** The decoder state recorded in this document (`minerfarm-lp/1` length_prefix profile active on minerfarm, `protocol_id` `raw` for nine services) is now **historical**. As of `2026-11-23T16:59:32Z` the custom framing activation is deactivated (artifact retained, inactive) and all ten services use the built-in `utf8` decoder. Revision advanced 10 → 20. Everything in §1–§13 about ports, NAT, listeners, upstreams, limits and loss provenance still holds and was re-verified; only the decoder field and activation state changed. Sections below are left as originally written so the earlier evidence stays auditable.

| Item | Value |
|---|---|
| Deployed Hydra | binaries `0.1.0`, build commit `7629be1` (`7629be1cba703de7756793623d5fccd1f5c75afb`, 2026-11-21) |
| Local repository baseline | HEAD `fe46766`; `git diff 7629be1..fe46766` is documentation only, so code references below match the deployed commit |
| Core | HTTPS on loopback only (not externally bound) |
| Proxy | public listeners + UDS to Core |
| Applied configuration | `revision 10` / `applied_revision 10`, `apply_status "applied"`, `apply_error null`, 0 rules, no protection |
| Deployment window | `2026-11-23T16:04:52Z → 16:23:12Z` |
| Independent verification window | `2026-11-23T16:26:10Z → 16:29:28Z`; UDP packet sample 28 s; flow census lookback 15 min |
| Processes | `hydra-core`, `hydra-proxy` both `active`, `NRestarts=0`, started 14:34:55Z |

`last-good.json` was written at `2026-11-23T16:18:23Z` (epoch 1795450703) with 10 services and 0 rules, independent of the API read.

## 1. Port map — 9 added services (8 TCP + 1 UDP), 10 total

minerfarm already existed; the expansion added **eight TCP** services (bazaar, auto, invoice-api, invoice-web, wow-http, wow-https, wow-gate, wow-world) and **one UDP** (vault). Total is **9 TCP + 1 UDP = 10 services** — not 10 TCP, and not 9 services overall.

Public port → Hydra listener → upstream, as read from `GET /api/v1/services` (not from the deployment prose):

| Service | Transport | Public | Hydra listener | Upstream | Service ID |
|---|---|---|---|---|---|
| minerfarm (pre-existing) | tcp | 17171 | 0.0.0.0:27171 | 127.0.0.1:17171 | `2f287f09-7d5a-4980-aa49-331587783b9f` |
| bazaar | tcp | 18080 | 0.0.0.0:28080 | 127.0.0.1:18080 | `4c225783-9a69-4383-8973-234b791214e6` |
| auto | tcp | 17880 | 0.0.0.0:27880 | 127.0.0.1:17880 | `e726cbc2-6544-488e-88ec-bfecc9e089a0` |
| invoice-api | tcp | 19090 | 0.0.0.0:29090 | 127.0.0.1:19090 | `4a657a55-32a9-4f65-8759-2f7bf56e5030` |
| invoice-web | tcp | 19091 | 0.0.0.0:29091 | 127.0.0.1:19091 | `235cbca1-de96-4fef-a2f1-f1c042b10e65` |
| wow-http | tcp | 7780 | 0.0.0.0:17780 | 127.0.0.1:7780 | `bafbb3a4-b36a-4fd1-8e10-3f49403f38d5` |
| wow-https | tcp | 7781 | 0.0.0.0:17781 | 127.0.0.1:7781 | `3d793915-3579-41ef-bf6b-5e335d419904` |
| wow-gate | tcp | 7700 | 0.0.0.0:17700 | 127.0.0.1:7700 | `704969e1-161b-4421-8047-f70125340bdc` |
| wow-world | tcp | 7701 | 0.0.0.0:17701 | 127.0.0.1:7701 | `7a083d26-0e06-4c18-adce-664926f367c7` |
| vault | udp | 49374 | 0.0.0.0:19374 | 127.0.0.1:49374 | `56fa0af4-ba17-483f-a862-83168df73d1a` |

Interception is `iptables -t nat PREROUTING` REDIRECT: exactly 10 rules tagged `hydra-<name>`, positions 1–10, ahead of `-j DOCKER` at position 11. `iptables-save | grep -c hydra-` = 10 across all tables — no duplicates. Rules are inserted at position 1, so on-host order is the reverse of the apply order; the comment string, not the position, is the stable audit handle. All ten carried non-zero counters at the verification read, and counters advanced between reads (vault 7 → 79 packets), so the diversion was carrying live traffic.

Backends keep their original published ports (containers were not moved); Hydra connects host-locally, so its own upstream connection does not traverse PREROUTING again.

## 2. minerfarm framing — the only decoded stream

Active profile `minerfarm-lp/1`, `state installed`, sha256 `ffd53e4b…`, present in `protocols/manifest.json` `active` for the minerfarm service ID. The pre-deployment hypothesis that the activation was missing is **disproved** — no configuration change was made.

```json
{"framing":{"kind":"length_prefix","offset":0,"width":4,"little_endian":false,"includes_header":false},"max_frame":8192}
```

This matches the server: 4-byte big-endian length that excludes the header, then payload.

Two stored-row properties look like corruption but are documented semantics:

- **`payload` includes the 4-byte header.** With `includes_header:false`, `crates/hydra-protocol-runtime/src/framing.rs` computes `total = n + header` and emits the whole frame buffer. A 12-byte `payload` for an 8-byte body is correct, not a bug.
- **`body.size` / `transfer.bytes` are stream-cumulative.** `apps/hydra-proxy/src/inspection/body_size.rs:81-108` writes `body.size`, `body.size_scope:"stream"` and `transfer.bytes` from running totals, so every frame in a direction appears to grow. **`packet.size` is not a per-frame length for this decoder.** `inspect_message` takes it from its `size` argument (`apps/hydra-proxy/src/transport/tcp.rs:398-401`); the non-HTTP stream path passes `bytes.len()` — the length of the **read chunk that completed the frame** (tcp.rs:466 and 476) — whereas only the HTTP path passes `frame.bytes.len()` (tcp.rs:276 and 352). Frames coalesced into one read therefore share a single `packet.size`, and a frame split across reads carries the length of the read that completed it. The observed values can coincide with frame lengths but do not establish a per-frame rule. The decoded `payload` field is unaffected: it still holds the whole frame including the 4-byte header (`crates/hydra-protocol-runtime/src/framing.rs:88-96`).

### Bounds and the 8 KiB vs 16 KiB gap

| Limit | Hydra | Server |
|---|---|---|
| Frame size | `max_frame` must be `1..=8192` (`crates/hydra-domain/src/protocols.rs:28-30`) | `maxFrame = 16 * 1024` in the minerfarm Go source |
| Frames per read | 32 complete frames, then `DecodeError("frame batch cap; inspection disabled")` (`framing.rs:86`) | n/a |

Consequence of exceeding either bound: the decoder returns a `DecodeError` (`frame batch cap; inspection disabled` at `framing.rs:86`, `frame cap; inspection disabled` at `framing.rs:100`); the `Err` arm at `apps/hydra-proxy/src/transport/tcp.rs:502-519` sets the flow's decoder to `None` permanently and emits `protocol_decoder_disabled`. That ends **subsequent** structured events for the flow, not earlier ones — frames already published by reads that decoded successfully remain stored. Later reads fall through to a `transfer/byte_summary` evaluation, and the close-time summary is emitted only when the flow published no message at all: `Drop` checks `reported_message` (`apps/hydra-proxy/src/telemetry/mod.rs:466-486`), which `inspect_message` sets for every non-`raw` message (tcp.rs:414-416). A flow that decoded frames before hitting the cap therefore keeps those frames plus byte summaries, not "only a summary"; only a flow that never published a message gets summaries alone. **Both bounds were unobserved in this window** (largest decoded frame 619 B; 69 frames spread across reads). This is a validation-cap/decoder-policy edge, not a misconfigured framing profile; reproducing it requires a server reply larger than 8192 B on an intercepted flow.

## 3. Raw vs decoded, and when rows appear

Nine services are `protocol_id "raw"` by choice: HTTP/PHP/FastAPI/Apache traffic is passed through rather than forced through the strict HTTP/1.1 parser, wow-https is a raw relay with **no TLS termination**, and the wow-gate crypto handshake is captured as opaque bytes. Only minerfarm is structured.

Row visibility follows from that:

- **Raw TCP** — each closed flow yields one `transfer/byte_summary` per direction; nothing is parsed, so no message type beyond that exists.
- **Raw UDP (vault)** — rows are emitted on flow **close** (`Drop` in `apps/hydra-proxy/src/telemetry/mod.rs:466-486`, scope `"datagram"`). An open datagram flow shows no rows at all, which briefly looks like "0 bytes captured". This is a visibility gap for long-lived sessions, not data loss; `dropped_udp_datagrams` was 0.
- **minerfarm** — `minerfarm-lp/frame` rows with decoded fields, plus the header-inclusive and stream-scoped artefacts above.

UDP integrity evidence is **length correlation only**: a 28 s ~header-only capture matched Hydra's closed-flow byte counts pair-for-pair (e.g. 16→1218, 47→14, 80→31). Replies were present and byte counts matched the wire exactly. This does **not** establish payload integrity, crypto-framing acceptance by the vault, or checker success — that would require payload/decrypted comparison, which was deliberately not done.

## 4. History truncation is not transport loss

`apps/hydra-proxy/src/history/mod.rs:21-22`: `MAX_DIRECTION_BYTES = 64 KiB`, `MAX_HISTORY_BYTES = 128 KiB`. So the per-flow cap is **64 KiB per direction / 128 KiB per flow**, inside an unchanged **128 MiB per service** quota (`history_per_service_bytes 134217728`).

Exceeding the per-flow cap sets `truncated_client_to_server` / `truncated_server_to_client` and `history_truncated`; the flow row keeps complete byte totals and close reason. The independent verifier's newest-30-flow census found truncation on 10/30 wow-http flows (1.17 MB session) and 1/30 auto flows (130 KB), zero elsewhere; the deployment report's own sample additionally flags one wow-world flow. **The two evidence sources disagree on wow-world and the conflict is not resolved here:** the deployment report records `truncated=true` for `f6ebfd58-b740-410c-b621-02f241376902` (16:18:53Z, 286 B c2s / 71 397 B s2c), while the independent census reports wow-world truncation false on all 30 newest flows. Arithmetic favours the deployment sample — a single-direction 71 397 B tail exceeds the 64 KiB per-direction cap — but the census covers the same service and neither read was repeated, so that is an inference, not adjudication. Neither observation is generalised to wow-world, and neither should be quoted as the rule. Do not describe any of this as dropped or missing transport data.

## 5. Counters were zero only inside the observed window

`telemetry_dropped`, `indexing_dropped`, `history_dropped`, `sample_dropped`, `critical_dropped`, `dropped_udp_datagrams`, `rejected_flows`, `forwarding_stats.errors` were all 0 across both windows, and `events_received` was rising (10 935 → 11 616). `active_flows` 7–14; proxy RSS 9.8 MiB / Core 22.0 MiB; disk 35 % used, 19 G free; no proxy warnings in the last 10 minutes.

That is evidence of health in a bounded window. It is not evidence that no loss occurred earlier, and it is not a counter-reset-free proof.

## 6. HTTP baselines and source address

Through the diverted ports: 18080 **200**, 17880 **200**, 19090 **404** (API-only root, expected), 19091 **200**, 7780 **200**, 7781 **200** (`curl -k`). Same status codes as the pre-change and inspection-phase reads; no port changed status.

All ingress is SNAT'd to one host address, so checker, admin and Hydra cannot be distinguished by IP; flows are attributed by timing and port only, and the verifier's own curl handshakes sit inside the same stream. Backends now see a loopback proxy peer instead of the original client address; no IP-bound behaviour was observed, but that is an observation, not a guarantee.

## 7. Reboot persistence — blocked, staged, not installed

The ten in-kernel rules **do not survive a reboot**; a reboot silently ends capture while the games stay reachable. Verified: `hydra-intercept.service` not found, `/etc/systemd/system/hydra-intercept.service` absent, `/etc/hydra-intercept/` exists but is empty, `netfilter-persistent`/`iptables-persistent` not installed, `/etc/iptables/` absent.

Installing it requires writes outside `/root`, which return `pending_approval` in the operating session; the gate was not probed or bypassed. Staged under `/root/hydra-deploy/hydra-intercept/` (`apply.sh`, `mappings`, `README`, `hydra-intercept.service`) with hashes matching the reviewed copies.

Staged-script limitations that must be stated with any "persistence is ready" claim:

- `listener_ready()` greps `ss -ltn`/`-lun` for `":<port> "` — it proves *a* socket is listening, **not** that `hydra-proxy` owns it. A stale or foreign listener on a Hydra port would still get traffic diverted to it.
- `apply_all` waits at most 20 s, inserts rules for ready listeners and logs `SKIP` for the rest; the unit is `oneshot` + `RemainAfterExit`, so skipped ports stay un-diverted until a human re-runs `apply`. Silent partial coverage.
- Unit ordering is start-only (`After=`, no `Wants=`), and `ExecStop` removal depends on `iptables` still working.

Rollback path: `/root/hydra-deploy/rollback_interception.sh` (or `apply.sh remove`). It deletes only rules matching the full spec including `hydra-<name>` comment and target port — no `-F`, no `iptables-restore`, Docker chains untouched. The apply → 10 rules, remove → 0 Hydra rules with DOCKER intact, apply → restored cycle is reported by the **deployment agent** in its own session; the independent verifier reviewed the staged script's deletion logic and the live ruleset but did **not** execute `apply` or `remove`, so the exercise itself is single-source and was not re-run under independent observation.

## 8. Availability risk while intercepting

While a `hydra-*` rule exists, a stopped or crashing proxy makes that public port **refuse connections**; the game container itself stays healthy and is reachable again the instant the rule is removed. Upgrades cost roughly a second of refusal per port. This risk was documented, not induced — no failure was injected and no port was tested under proxy outage.

## 9. Evidence artifacts

| Kind | Location |
|---|---|
| Independent verification report | `/home/Technik12345/.hermes/cache/scratch/hydra-team1-independent-verification.md` |
| Machine-readable verification | `/home/Technik12345/.hermes/cache/scratch/hydra-team1-independent-verification.json` |
| Deployment report | `/home/Technik12345/.hermes/cache/scratch/hydra-team1-deployment.md` |
| Machine-readable deployment | `/home/Technik12345/.hermes/cache/scratch/hydra-team1-deployment-evidence.json` |
| Remote captures/snapshots | `/root/hydra-deploy/{evidence-final.txt,evidence-flows.json,pre-iptables.rules,post-phase2-nat.rules}` |
| Remote read helpers | `/root/hydra-deploy/{verify_all.py,flows_of.py,expand.py,diag2.py,diag_flows.py}` |
| Live applied state | `/var/lib/hydra-proxy/last-good.json`, `/var/lib/hydra-proxy/protocols/manifest.json` |

Read-only discipline: the verification made no package, unit, firewall or config writes, created two transient `/tmp` files inside one SSH call and deleted them, and left the host as found.

## 10. Corrections that matter when reading the deployment report

1. `apply_status` / `apply_error` are collection-level fields on `GET /api/v1/services`; per-service evidence is `desired_revision` / `applied_revision`. A per-service `apply: null` from `verify_all.py` is a script artefact.
2. wow-http close reasons are not all `eof`: 10/30 newest flows are `io:ConnectionReset` (the same 10 that are history-truncated), and 1/30 wow-world. Byte totals are present and no loss counters moved, so this looks like client aborts rather than a proxy fault — but it is a deviation and must not be smoothed over.
3. There is no `decoder` service field; the raw/structured distinction lives in `protocol_id` (`raw` for nine, `minerfarm-lp` for one) plus the proxy manifest.

## 11. Architecture ruling — keep the existing boundaries

Binding for any follow-up work:

- Keep the canonical telemetry contract: `Event` / `EventBatch` in `contracts/hydra/proxy/v1/proxy.proto:317-337`. `Event` already carries `flow_id`, `oneof payload` (flow opened/closed, parsed message, rule hit, flag, counters) and an `EventLoss` variant — loss provenance has a home.
- Keep SDK `ParsedMessage` (`crates/hydra-protocol-sdk/src/lib.rs:26-31`, wire form `proxy.proto:397-406`) as the decoder output type; it is portable, owns no state, and is not a place to hang capture status.
- Keep domain `ServiceSnapshot` (`crates/hydra-domain/src/lib.rs:110-115`, `revision` + `services`, `deny_unknown_fields`, validated) as the only configuration shape.
- Do **not** introduce a shared mutable catch-all object spanning Core and Proxy, and do **not** add a third permanent process: `AGENTS.md` fixes two always-running binaries that never depend on each other, with types shared through `hydra-domain` / `hydra-wire`.
- Visibility gaps are read-model and telemetry-status problems at an existing `flow_id`, not grounds for a speculative refactor.

## 12. Proposals — none implemented

Labelled as proposals; no code, contract or deployment change accompanies this handoff.

1. Surface explicit per-flow **capture / decode / index status** at the same `flow_id` (for example: not retained, capture truncated by per-flow cap, decoder disabled by frame/batch cap, decode incomplete, index dropped), so an empty view is never read as a complete capture. Extend the existing flow read model and `EventLoss` reasons; do not add a parallel object.
2. Add loss provenance that names the bound and the owner (per-flow history cap vs per-service quota vs telemetry budget vs UDP datagram budget) instead of a single boolean.
3. Harden the staged persistence unit: check socket ownership (match the `hydra-proxy` process in `ss` output), retry or reconcile skipped mappings after startup, and add a `Wants=hydra-proxy.service`.
4. Add a framed-capture fixture that pushes a reply above 8192 B through a `length_prefix` profile to pin the decoder-disable path, plus a >32-frames-in-one-read case. `tests/e2e/tcp_framing_capture.py` is owned by another agent; this handoff does not touch it.

## 13. Not claimed

- Payload integrity, crypto-framing acceptance, or checker success for any service (lengths, status codes and close reasons only).
- ForcAD-side configuration (no access there).
- Behaviour of any port during proxy failure (not induced).
- The >8 KiB / >32-frame minerfarm failure mode (not reproduced).
- That a historical capture fault is resolved, or that the zero counters generalise beyond the observed window.
- Long-run resource, disk or retention extrapolation.

## 14. Follow-up 2026-11-23T16:55–16:59Z — built-in UTF-8 replaces the custom framing profile

**This section supersedes §3 and §10.3 as current decoder state.** It is additive: §1–§13 remain as written at verification time so the earlier evidence stays auditable. Window: `2026-11-23T16:54:29Z → 16:59:32Z`, authorized team-1 host, reads and writes only through `/root/hydra-deploy/hydra_api.py` (bootstrap credential stays inside that helper; no credential in argv, env, logs or this document).

### 14.1 What was changed

1. `DELETE /api/v1/protocols/activations/2f287f09-7d5a-4980-aa49-331587783b9f` at `16:55:15Z` with `Idempotency-Key: t1rawonly-20261123-1656-0001` → `HTTP 202 {"applied": true, "error": null}`. The custom framing activation `minerfarm-lp/1` is removed from the Proxy manifest `active` map.
2. All ten services switched to the **built-in** decoder `protocol_id: "utf8"` by ten sequential `PATCH /api/v1/services/{id}` calls at `16:56:53Z → 16:56:54Z`, one service at a time, each carrying the `expected_revision` read fresh from `GET /api/v1/services` immediately before the call. Every call returned `202`; revision advanced 10 → 20 (one bump per service). No custom profile, no WASM plugin, no native special case, no per-service code was introduced.
3. An intermediate raw-only state existed between `16:55:15Z` and `16:56:54Z` (deactivation done, services still `raw`). It was superseded by the UTF-8 requirement and is recorded here only so the transition is not misread.

Contract traced in the repository before acting — no invented endpoint: route `DELETE /api/v1/protocols/activations/{service_id}` in `apps/hydra-core/src/modules/protocols/http.rs` (operation `deactivate_protocol`, header `Idempotency-Key`, 16..=128 printable bytes); logic in `modules/protocols/deactivation.rs` (idempotency row, `applied=0, error='deactivation pending'`, gRPC `DeactivateProtocol`, and `DELETE FROM protocol_activations` only after the Proxy acknowledges); Proxy side `grpc/control.rs::deactivate_protocol` → `inspection/protocols.rs::deactivate`, which removes only `active[service_id]` and rewrites `manifest.json` atomically, leaving the profile JSON in `profiles`. That is why the artifact survives "deactivate" and remains available for rollback. Service updates use `PATCH /api/v1/services/{id}` with `ServiceInput` (`deny_unknown_fields`, `expected_revision`); the protocol-id allow-list is `raw | utf8 | http` (`crates/hydra-domain/src/lib.rs:168`), `utf8` being canonical.

### 14.2 Why built-in UTF-8 is safe for capture (code-level)

- `crates/hydra-protocol-runtime/src/utf8.rs` is a bounded annotation decoder; the crate header states "decoding never owns or edits transport buffers". It returns `ParsedMessage` values and never mutates the forwarded slice.
- Fail-open: on `Err` the TCP path (`transport/tcp.rs:502-517`) sets the decoder to `None` and counts a decoder error while forwarding continues; the UDP path (`transport/udp.rs:114-123`) emits `protocol_decoder_disabled` and keeps forwarding datagrams. A decode error cannot stall or refuse a flow's transport.
- Errors are limited to a `> 64 KiB` single read or a retained invalid tail over 3 bytes. Invalid bytes become `U+FFFD` in `utf8.text` and the original bytes are retained as `Value::Bytes` in `utf8.spans`, so binary or encrypted payloads are annotated, never rewritten, and replacement text is explicitly marked.
- Byte preservation lives in the transport/history layer, not in the decoded text. No plaintext claim is made for TLS, encrypted or binary services.

### 14.3 Verified state at `2026-11-23T16:59:32Z`

- `GET /api/v1/services`: revision 20, `applied_revision` 20, `apply_status: applied`, `apply_error: null`, all ten services `protocol_id: utf8` with `desired_revision == applied_revision == 20`.
- `/var/lib/hydra-proxy/last-good.json`: snapshot revision 20, same ten services, same `utf8` ids — independent agreement with the API.
- `GET /api/v1/system/proxy`: `applied_services_revision` 20, `applied_rules_revision` 20, `connected: true`, `proxy_epoch_id` unchanged (`5e9e0232-…`), so no proxy restart.
- `GET /api/v1/protocols`: `activations: []`; the `items` list still contains `minerfarm-lp/1` with `state: "installed"`.
- Proxy manifest: `profiles` still holds `minerfarm-lp/1` (length_prefix, offset 0, width 4, big-endian, `includes_header: false`, `max_frame 8192`); `active` is `{}`. Installed-and-available for rollback, inactive.
- `GET /api/v1/filters`: revision 20, `items: []` — still zero filters.
- Interception unchanged: 9 TCP + 1 UDP listeners owned by `hydra-proxy`; `iptables -t nat -S PREROUTING` before/after diff empty with 10 `hydra-` rules; `history_per_service_bytes` still 134217728; `hydra-proxy`/`hydra-core` uptime 8607 s at `16:58:43Z` (no restart). Gaming containers, users and NAT rules untouched.

### 14.4 New post-change flows — built-in utf8 messages with byte history

Flows opened after `16:56:54Z`; message rows read from `/traffic/flows/{id}/messages`, byte history from `/var/lib/hydra-proxy/history/hydra-history-<flow>.{json,zst}`.

| Service | Flow | Opened (UTC) | c2s | s2c | Close | Msgs | protocol_id | History |
|---|---|---|---|---|---|---|---|---|
| minerfarm | `aa83eaa7-3215-4907-b7e8-754c481a6104` | 16:57:06.002 | 16 | 2084 | eof | 5 | utf8 ×5 | 487 B json / 1052 B zst |
| minerfarm | `e9dc85f7-57e3-4e78-ab49-0a8759cfbcc9` | 16:57:41.711 | 335 | 15357 | open at read | 70 | utf8 ×70 | 492 / 2963 |
| invoice-api | `33f9824b-eab5-48e6-8bac-c8e394fa7e76` | 16:57:05.750 | 1273 | 884 | eof | 4 | utf8 ×4 | 489 / 1091 |
| bazaar | `d6e3b5a2-849a-4ee3-b295-a306d4de714a` | 16:57:06.944 | 1146 | 839 | eof | 5 | utf8 ×5 | 489 / 912 |
| vault (udp) | `60bc6518-c45c-4cc2-9af2-4174680aa80b` | 16:57:27.112 | summary pending | — | open at read | 2 | utf8 ×2 | 482 / 142 |
| wow-gate | `070a0000-65bd-4df0-8d37-a64e758909ca` | 16:56:59.475 | 34 | 64 | eof | 2 | utf8 ×2 | 483 / 141 |
| wow-world | `7c413eb0-a0de-4680-8c4e-201e0fb8b1ca` | 16:56:59.479 | 48 | 6964 | io:ConnectionReset | 68 | utf8 ×68 | 488 / 6624 |
| wow-http | `449d1425-8ad1-482d-a66c-3b3216bc6e3d` | 16:57:46.379 | 283 | 1063056 | io:ConnectionReset | 19 | utf8 ×19 | 491 / 22986 |
| wow-https | `f60bdbd8-1504-44a1-8f3f-cb278bc94ce3` | 16:56:25.008 | 892 | 7568 | eof | 2 | utf8 ×2 | 488 / 8297 |
| invoice-web | `4ca86230-7eee-4aaa-aaaa-9e7d6b4bc8fe` | 16:56:43.729 | 425 | 19492 | eof | 2 | utf8 (close-time) | 490 / 6270 |
| auto | `6d7b6921-e4ba-47e2-bda8-7c3de66c250b` | 16:57:39.719 | 1151 | 2010 | open at read | 17 | utf8 ×17 | 491 / 2297 |

No message row in these flows is `truncated`. The one flow-level `history_truncated: true` (`449d1425`, 1.06 MB server→client over a per-flow cap) is the same per-flow history bound already documented in §5 and is not transport loss — its bytes total and close reason are present. `history_dropped`, `sample_dropped`, `indexing_dropped`, `dropped_udp_datagrams` and `rejected_flows` stayed 0 across the whole window.

Vault is called out explicitly: UDP close-time byte summaries only appear when the flow closes, and the sampled vault flows were still open at read time, so their c2s/s2c are "pending", not zero. This is the same close-time rule as §4.

### 14.5 Application baseline unchanged

Proxied vs direct-upstream responses taken in the same instant: wow-http 17780 `200/5298` vs 7780 `200/5298`; auto 27880 `200/133142` vs 17880 `200/133142`; invoice-web 29091 `200/19236` vs 19091 `200/19236`; invoice-api 29090 `404/21` vs 19090 `404/21` (app-level answer, identical either way); wow-gate 17700 and 7700 both gave no response (upstream-side, parity preserved). minerfarm through 27171 returned the real banner plus `HELP_LEN 1451` and `QUIT_REPLY b'OK bye'` both before and after deactivation — the app path is unaffected by the decoder change.

### 14.6 Loss observation that must travel with this claim

`telemetry_dropped` was 0 at `16:56:23Z`, reached **8004** by `16:58:43Z`, and stayed at 8004 through `16:59:32Z` while `events_received` grew 21199 → 28293 → 31272. Per `apps/hydra-proxy/src/telemetry/mod.rs:302-326` that counter increments when the bounded telemetry event channel rejects an event; it counts **dropped decoded-message telemetry rows**, not dropped bytes, history or forwarding. UTF-8 emits one message per ≤4096-byte text chunk (and up to 64 spans per read) where `raw` emitted one message per read, so high-volume services multiply message-row volume. Consequence: message lists on busy flows may be incomplete even though byte history, close reasons and application responses are complete. `/system/proxy` exposes no per-service attribution, so this document does not claim which service lost rows, and it does not claim UTF-8 message-row completeness under load.

### 14.7 Boundaries of this follow-up

- No plaintext/decoding-correctness claim for TLS, encrypted or binary services; `utf8.text` is a derived view, the transfer bytes are the record.
- No post-change decode claim for connections already open before `16:56:54Z` beyond their close-time summary (`4ca86230` is such a case).
- No claim that the earlier intermittent minerfarm fault is resolved; only that the active decoder is now built-in UTF-8 with no custom framing.
- No filter, NAT, container, unit or binary change was made; no restart was performed. `/etc`-scope writes would be `pending_approval`-gated and none were needed or attempted — there is no persistence action pending from this work.
- Evidence artefacts: `/home/Technik12345/.hermes/cache/scratch/hydra-team1-utf8.md` and `.json`.

## 15. 2026-11-23T18:08–18:16Z — accepted UTF-8 proxy artifact deployed (binary-only), loss still non-zero

**Supersedes §14.3–§14.4 as current binary/runtime state.** Prior sections remain as written. Authorized install/restart; no source edits, tests, commits or child agents. Only the `hydra-proxy` binary was replaced and only `hydra-proxy.service` restarted.

### 15.1 Artifact, script and command

- Script `/root/hydra-staging/redeploy-proxy-remote.sh`, sha256 `5f04f370634fcb8372974106e0fb067d22d23dd363e425c4ba911e922da8e2cb` (matches repo `scripts/redeploy-proxy-remote.sh`).
- Accepted artifact sha256 `0f601d4b9dd47402188a4fccb1d416746314318e4c8429438f68a20b77e11160`, staged to `/root/hydra-staging/incoming-20261123T1811Z/hydra-proxy`; strict `sha256sum -c` exit 0.
- Command: `/root/hydra-staging/redeploy-proxy-remote.sh /root/hydra-staging/incoming-20261123T1811Z 20261123T1811Z 0f601d4b…11160`, start `18:10:09Z`, end `18:10:11Z`, **exit 0**. No approval gate was returned in this approved window.
- Script backup: `/root/hydra-staging/proxy-backup-20261123T1811Z/` with old binary `ffc8fa23…` and `status-before.json` / `status-after.json`. Secondary snapshot `/root/hydra-deploy/proxy-preupgrade-20261123T1756Z/` remains.

### 15.2 Verified live state after restart

- `/usr/local/bin/hydra-proxy` and `/proc/692567/exe` both `0f601d4b…11160`; unit `active`, `NRestarts=0`; ready log `18:10:11.768Z`.
- New proxy epoch `50966dde-7195-488f-8cae-697afa04d4d5` (old `5e9e0232-…`).
- 10 listeners (9 TCP + 1 UDP), 10 `hydra-` NAT rules, 8 containers up.
- Applied services revision 20, applied rules revision 20, `apply_status: applied`; all ten services `protocol_id: utf8`; `activations: []`; filters `[]` at revision 20.
- Core binary `b6f11714…`, `/etc/hydra/proxy.json` `2c6331b0…` and container set unchanged. The proxy-only script never stops Core or touches SQLite/users.
- Pre-deploy recheck had the same desired state: revision 20, all `utf8`, `activations: []`, 10 listeners, 10 NAT rules.

### 15.3 Loss is not zero — do not read this as all-green

Old-binary loss was bursty: `telemetry_dropped` 279,651 → 283,710 over ~76 s (~53/s) and then 0 over a 40 s precheck window, against the prior ~64/s observation. On the new binary, after excluding the startup no-subscriber transient (0 at `18:10:18Z`, 3,927 at `18:10:51Z`), a coherent epoch-aware window gave:

| Counter | 18:13:35Z | 18:15:05Z | Δ / 90 s |
|---|---:|---:|---:|
| `telemetry_dropped` | 15,930 | 19,895 | **+3,965 (~44.1/s)** |
| `events_received` | 342,839 | 348,306 | +5,467 (~60.7/s) |

`history_dropped`, `indexing_dropped`, `sample_dropped`, `dropped_udp_datagrams` and `rejected_flows` all stayed 0. Loss improved versus the old ~53–68/s but **persists at ~44 dropped events/s**; message-row completeness under load is still not claimed.

### 15.4 New post-deploy flows

100 new flow events since `18:10:11Z` (bazaar 9, wow-world 6, wow-gate 15, auto 16, vault 32, minerfarm 7, invoice-api 10, wow-https 1, wow-http 3, invoice-web 1). Every sampled message row was `protocol_id: utf8` with no `truncated` rows. Examples: wow-world `2426aaae-ff07-4dd9-8797-58275b244975` (182/14,921 B, eof, 100-message page, cursor 331064, history 492/13,907 B); minerfarm `e21c300e-9e7c-4395-8545-dd112b740f5f` (43/691 B, eof, 6 msgs, 485/552 B); wow-http `7a04742f-e629-437c-98be-b7761fe30bd2` (283/1,063,056 B, `io:ConnectionReset`, 100-message page, `history_truncated: true` — the existing per-flow cap, not transport loss). Vault UDP `f9086e31-235d-4721-8413-9edf1f65f229` was still open, so its byte summary is pending, not zero.

### 15.5 Application baseline unchanged

Proxied vs direct at the same instant: wow-http `200/5298` both before and after; invoice-web `200/19236`; invoice-api `404/21`; wow-gate no response both paths; auto `200/138614` before and `200/138994` after, proxy == direct each time. Minerfarm through 27171 and direct 17171 both returned banner prefix `00 00 02 67` (binary length 0x267), 619 B banner, HELP reply and the same Russian UTF-8 quit prefix — the binary length prefix plus UTF-8 span is preserved.

### 15.6 Rollback and persistence

- Rollback prepared but **not triggered**: restore `/root/hydra-staging/proxy-backup-20261123T1811Z/hydra-proxy` (`ffc8fa23…`), `mv` into `/usr/local/bin`, `systemctl restart hydra-proxy`.
- Outage was one restart `18:10:09–18:10:11Z`; listeners re-bound at `18:10:11.768Z` (bounded ≤1 s new-connection refusal per listener expected).
- `/etc` persistence remains `pending_approval`-gated and separate. It was not probed, changed or bypassed; a binary-only upgrade needs no `/etc` write.
- Evidence: `/home/Technik12345/.hermes/cache/scratch/hydra-utf8-deployment.md` and `.json`.

## 16. Independent follow-up, 18:19–18:25Z (read-only)

- Binary re-hashed at both paths: `0f601d4b…11160` equals the accepted artifact; unit `active`, `NRestarts=0`, start `18:10:09Z`. Core `b6f11714…`, `/etc/hydra/proxy.json` `2c6331b0…` and epoch `50966dde-…` all unchanged.
- Revision 20 `applied`, ten services `utf8`, `activations: []`, `minerfarm-lp` installed-only (`active: null`), 10 listeners (9 TCP + 1 UDP), 10 `hydra-` NAT rules (ruleset sha256 `2df9ae1f…`, identical at two checks), 8 containers.
- Loss re-measured in the same epoch: 0 over 63 s (`18:20:40→18:21:43Z`, +3,121 events) but **+11,702 over the next 193 s (~60.6/s)**, so §15.3 stands — loss persists and no improvement is claimed.
- Global SSE `/api/v1/traffic/events/stream` delivered 3,042 traffic frames with **0** `event_loss`/`subscriber_lag` frames and 0 own-lag events during the zero-delta window. Core broadcasts every accepted `event_loss` row, so the absence is consistent with that window only; saturation versus no-subscriber loss in the lossy windows remains **undetermined**.
- 695 new flow events since `18:10:11Z`. History-endpoint per-direction byte sums equal the closed-flow totals; `wow-http` remains capped at 64 KiB s2c (`history_truncated`), the open vault UDP flow returns 409. Minerfarm `177a9788-4fa6-402e-8864-cf50552813b7`: prefix `00 00 02 67`, 97 Cyrillic characters, 0 replacement characters. Proxied vs direct parity identical on all five HTTP targets.
- Persistence blocker unchanged and not retried: `hydra-intercept.service` `not-found`, `/etc/hydra-intercept/` empty, no persistent-iptables package, `/etc/iptables` absent.
- Evidence: `/home/Technik12345/.hermes/cache/scratch/hydra-utf8-final-live-verification.md` and `.json`.
