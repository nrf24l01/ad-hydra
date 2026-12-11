# IPv6 inline enforcement — short design (2026-12-11)

> **Corrected after review (same day):** IPv6 is INLINE-only; IPv6 OBSERVE is
> refused with `capture_unavailable_for_family` because the kernel capture
> classifier emits IPv4 frames only (see the correction note in "Why it is
> small" and DECISIONS059). Sections below reflect the original draft where
> they still say "observe".

## Intent
Guard-backed services (observe and inline) currently reject IPv6 local addresses at
validation, even though most of the stack already handles v6. This change enables
IPv6 unicast endpoints for guard services.

## Why it is small
Recon showed the v6 path largely exists:
- `ruleset.rs` already renders `ip6 daddr` / `ip6 saddr` from an `IpAddr::V6` scope,
  and the conntrack reply rule is family-agnostic (`inet` table, `meta l4proto`,
  `ct original proto-dst`).
- The queue envelope parser parses IPv6 (`parse_ipv6`).
- The kernel scope ABI round-trips v6 (`hydra-ebpf-common::scope`).

**Corrected during review:** the original recon claimed "the eBPF classify path
already handles `0x86dd` frames" — false; the kernel classifier answers IPv6
with `NotIpv4` (ambient, never capture loss). Consequence adopted: IPv6 is
enabled for **INLINE only** (whose enforcement runs through nft, not the
classifier); IPv6 OBSERVE is refused with `capture_unavailable_for_family`
instead of silently observing nothing. Inline v6 flow telemetry/mirroring
remain IPv4-only until the classifier emits v6 frames.

The only blockers are two validation gates in `config/scope.rs` that reject
`is_ipv6()` outright.

## Approaches considered
- **A (chosen): enable v6 endpoints.** Drop the two `is_ipv6()` rejections; make the
  unicast-quality check family-aware. Everything downstream is `IpAddr`-based and
  family-agnostic.
- **B: dual-stack per service** (multiple `local_addresses` / mixed families on one
  service) — rejected: the first Guard slice is bound to exactly one local address
  (`unsupported_topology_addresses`), and relaxing that touches the snapshot ABI and
  the single-scope inline invariant. A v6 service is configured as a second service
  entry instead.
- **C: separate v6 nft table** — rejected: the `inet` family table already carries
  both families; a second table would duplicate the lease/queue model for nothing.

## Changes
1. `apps/hydra-guard/src/config/scope.rs`
   - Remove the `is_ipv6()` rejection in the persisted-scope check and the
     `unsupported_address_family` rejection in the guard-backend check.
   - Family-aware unicast-quality rejection: v4 (loopback, unspecified, multicast,
     link-local, broadcast) and v6 (loopback `::1`, unspecified `::`, multicast
     `ff00::/8`, link-local `fe80::/10`, and v4-mapped `::ffff:0:0/96` — v4-mapped
     is rejected because `ip6` selectors never match v4 packets, so such a scope
     would silently never fire).
   - Error messages say "unicast IPv4 or IPv6 endpoint".
2. No changes expected in ruleset, queue parser, engine scope matching, or capture —
   verified by tests; any surprise is fixed in place.
3. Tests: v6 scope validation (accept global ULA/GUA, reject the quality classes),
   v6 selector JSON for both chains, v6 envelope parsing, engine v6 scope match and
   c2s/s2c drop probes. Selector batch dry-run validated with `nft -j -c` on team1.
4. Live verification (user-approved option 2): a temporary network namespace on
   team1 with a ULA address (`fd00::/8`) as the external vantage, packets genuinely
   traversing prerouting/DNAT; the real TCP+UDP drop matrix run for v6; namespace
   and fixtures removed afterwards. Anything that cannot be exercised is reported
   NOT RUN, never PASS.
5. Docs: `docs/guard-live-lab-check.md` addendum + DECISIONS entry.

## Non-goals
- Dual-stack services (one service, both families).
- Kernel capture changes: the classifier is IPv4-only by design, so v6 OBSERVE
  is refused rather than enabled; adding v6 frame classification is a separate,
  kernel-scoped change with its own privileged evidence.
- host-local vantage gap (nat output DNAT) is unchanged and stays documented.

## Left to the builder
- Exact predicate spelling for `ip6` payload matches (mirror the v4 form per family).
- Test placement following the existing `tests.rs` structure.
