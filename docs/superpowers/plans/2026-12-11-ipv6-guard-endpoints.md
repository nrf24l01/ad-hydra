# IPv6 guard-service endpoints Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal (corrected after review):** Allow IPv6 unicast local addresses for guard-backed services in INLINE mode; IPv6 OBSERVE is refused with `capture_unavailable_for_family` (kernel capture is IPv4-only).

**Architecture:** Lift two IPv6-rejecting validation gates in Guard's scope config; extend the unicast-quality check to v6 equivalents (including rejecting v4-mapped addresses, which `ip6` selectors can never match). The nft ruleset, queue envelope parser and engine scope matching already handle v6 and are verified by tests, not rewritten. The eBPF classify path is IPv4-only by design — v6 observe is gated off, not enabled (review finding; see DECISIONS059).

**Tech Stack:** Rust (hydra-guard), nftables JSON (inet family), team1 lab for dry-run + live netns verification.

**Spec:** `docs/superpowers/specs/2026-12-11-ipv6-inline-enforcement-design.md`

## Global Constraints
- `unsafe_code = "forbid"` workspace-wide; no kernel-crate changes.
- Do not change hydra-guard default features; tests run with `--features kernel,inline`.
- `cargo fmt --all -- --check` must pass after every Rust edit.
- Honest evidence: anything not exercised live is reported NOT RUN, never PASS.
- Do not touch production docker containers on team1 (ctf-wow, ctf-vault, minerfarm, invoice, bazaar, auto).
- The single-service capture-slice constraint stays; dual-stack per service is a non-goal.

## Review Focus
- v4-mapped v6 address (`::ffff:10.0.0.1`) configured as a local address: must be rejected, because `ip6 daddr` never matches IPv4 packets and the scope would silently never fire. Test in Task 1.
- `::1`, `::`, `ff00::/8`, `fe80::/10` rejections must survive the gate-lift (the quality check keeps them). Test in Task 1.
- A v6 scope's `output`-chain rule must render `ip6 saddr` (not `ip`): Task 2 pins both chains' family field.
- Engine attribution for a v6 reply queued on the reply queue must not depend on addresses (queue identity). Test in Task 2.
- Duplicate-scope keying uses `IpAddr` — a v4 and a v6 service on the same port/interface are NOT duplicates. Pinned implicitly by Task 1's accept tests.

---

### Task 1: Lift the IPv6 validation gates in `config/scope.rs`

**Files:**
- Modify: `apps/hydra-guard/src/config/scope.rs` (persisted-scope check ~line 115, guard-backend check ~line 316, helpers ~line 389, tests at bottom of file)

**Interfaces:**
- Produces: `ScopePlan`/validation accepting `IpAddr::V6` unicast endpoints; rejection code `unsupported_address` for all v6 quality violations (loopback, unspecified, multicast, link-local, v4-mapped). No signature changes.

- [x] **Step 1: Write the failing tests** in the existing `#[cfg(test)]` module of `scope.rs`:
  - accept: global unicast `2001:db8::10`, ULA `fd00::10` pass the guard-backend validation with tcp ports;
  - reject: `::1` (loopback), `::` (unspecified), `ff02::1` (multicast), `fe80::1` (link-local), `::ffff:10.0.0.1` (v4-mapped), `::10.0.0.1` (v4-compatible), `fec0::10` (deprecated site-local) — each with its exact typed code (`unsupported_topology_loopback` / `unsupported_address`).
- [x] **Step 2: Run** `cargo test -p hydra-guard --lib config::scope` — expect FAIL (v6 accepted today is rejected by the gates; new rejections missing).
- [x] **Step 3: Implement**
  - Delete `service.local_address.is_ipv6() ||` from the persisted-scope check; update its message to "not a supported unicast IPv4 or IPv6 endpoint".
  - Delete the `if address.is_ipv6() { ... "unsupported_address_family" ... }` block in the guard-backend check.
  - Extend the non-unicast check used in both places with a v6 arm: reject `v6.to_ipv4_mapped().is_some()` (v4-mapped). Keep the existing `is_loopback`/`is_unspecified`/`is_multicast`/`is_link_local` arms (they already cover `::1`, `::`, `ff00::/8`, `fe80::/10`; `is_link_local` already handles v6).
- [x] **Step 4: Run** `cargo test -p hydra-guard --lib` — all pass. Run `cargo fmt --all -- --check` and `cargo clippy --locked -p hydra-guard --all-targets -- -D warnings` — clean.
- [x] **Step 5: Commit** `feat(scope): accept IPv6 unicast endpoints for guard services`

### Task 2: v6 selector JSON + engine v6 probes in `inline/tests.rs`

**Files:**
- Modify: `apps/hydra-guard/src/enforcement/inline/tests.rs`

**Interfaces:**
- Consumes: `SelectorPlan::build`, `plan_batch`, `InlineEngine`, `udp_skb(dst_ip, …)`, `tcp_packet` helpers from tests.rs; `InlineScope { local: IpAddr }`.
- Produces: pinned v6 selector output and engine verdicts used as regression evidence.

- [x] **Step 1: Write failing tests:**
  - a v6 scope (`local: "fd00::10"`) renders `{"payload": {"protocol": "ip6", "field": "daddr"}}` in the prerouting rule and `"ip6"` + `"saddr"` in the output rule; the reply rule is unchanged (family-agnostic) — mirror the existing bitmask-form assertions;
  - engine c2s: IPv6 UDP skb to `fd00::10:port` with a marker payload queued on queue 100 → `Drop`;
  - engine s2c: IPv6 UDP skb from the v6 service queued on queue 101 → `Drop` (queue identity, envelope addresses irrelevant).
- [x] **Step 2: Run** `cargo test -p hydra-guard --features kernel,inline --lib` — expect the new tests to pass (ruleset already renders v6; fix code only if a test reveals otherwise). fmt + clippy clean.
- [x] **Step 3: Commit** `test(inline): pin IPv6 selector rendering and engine verdicts`

### Task 3: nft dry-run of a v6 selector batch on team1

**Files:** none (temporary ignored test, removed after use)

- [x] **Step 1:** Temporarily add an `#[ignore]` test that builds a v6 UDP scope plan and prints `plan_batch` JSON; run it, scp the JSON to team1 `/tmp/v6plan.json`, run `nft -j -c -f /tmp/v6plan.json` via the ssh-mcp `team1` connection — expect `NFT_DRYRUN_OK`; remove the temp test and `rm /tmp/v6plan.json` on team1.
- [x] **Step 2: Commit** (only if any code changed to make it validate; otherwise no commit).

### Task 4: Live netns verification on team1 (user-approved vantage)

**Files:** none (lab-only)

Prereq: build release `hydra-guard` with `--features kernel,inline`, deploy to `/usr/local/bin/hydra-guard`, restart service (same procedure as earlier sessions).

- [x] **Step 1: v6 vantage netns on team1:** create `hydra-v6` netns + veth pair; host side gets ULA `fd00:6176::1/64`, netns side `fd00:6176::2/64`; `ip netns exec hydra-v6` is the external client vantage (packets traverse the host's prerouting on the veth).
- [x] **Step 2: v6 fixtures on the host:** TCP echo (python) bound `[fd00:6176::1]:49620` and marker-responder on `[fd00:6176::1]:49621`; UDP echo `[fd00:6176::1]:49622` and marker-echo `[fd00:6176::1]:49623` (python one-liners, deterministic).
- [x] **Step 3: Provision:** via Core API — disable `bazaar-guard` (single-service constraint), create `inline-v6` service (guard backend, interfaces `[v6host-if]`, local_addresses `["fd00:6176::1"]`, ports 49620–49623, inspection_mode inline) and the enforce `raw.bytes regex DROPMARKER[0-9]+ → drop_packet` packet_payload/both rule; confirm `/system/guard` desired==applied and the nft table shows `ip6 daddr fd00:6176::1` selectors.
- [x] **Step 4: Run the matrix from the netns** (same shape as the IPv4 session): TCP benign echo delivered; TCP c2s marker never reaches the fixture; TCP s2c banner never reaches the client; UDP benign echoed; UDP c2s marker dropped; UDP s2c marker dropped; check `inline_counters` and fixture logs. Attempt a docker `-p` v6 publish only if the daemon supports it — otherwise record NOT RUN (host-bound v6 covers the selector semantics; docker v6 DNAT needs daemon ip6tables config outside this change).
- [x] **Step 5: Cleanup:** delete rule, service; re-enable `bazaar-guard`; kill fixtures; `ip netns del hydra-v6`; confirm desired==applied, `last_error: None`, no leftover tables/netns.
- [x] **Step 6: Commit** any fixes discovered live (separate `fix(...)` commit if needed).

### Task 5: Docs + decisions

**Files:**
- Modify: `docs/guard-live-lab-check.md` (v6 addendum table), `DECISIONS.md` (entry 059)

- [x] **Step 1:** Write the v6 evidence table with honest PASS/NOT RUN labels; DECISIONS059 summarizing the gate-lift, the v4-mapped rejection rationale, and live results.
- [x] **Step 2:** `git add -A && git commit -m "docs: IPv6 guard endpoints evidence (DECISIONS059)" && git push origin main`.
- [x] **Step 3:** Check CI (`gh run watch`); the known pre-existing browser-smoke failure is unrelated; the fd-flake gets one rerun before being called a failure.
