# Relay with fake flags — design

Status: approved by operator instruction (`docs/OPERATOR_GOAL.md` §2), 2026-12-13.
This is an explicit product change to the 2026-12-12 "no forwarding" amendment and
is recorded in `DECISIONS.md` (DECISIONS065, narrowed to the nftables-redirect
model by DECISIONS067).

## Goal

For a service, the operator can choose **Relay** in the traffic-handling
dropdown. Guard then forwards every connection or datagram arriving for the
service's interface + port (+ address) to a destination the operator names
(another VM), using a firewall rule. Optionally, every match of the shared flag
regex in the relayed bytes is replaced by a fake value before the bytes
continue, so the other side receives fake flags.

It replaces the forwarding/flag-substitution feature that was deleted with the
proxy plane. It is **not** a restoration of that proxy: no WASM, no rewrite
crate, no HTTP framing, no TLS termination, no response selection.

## What the operator sees

- **Service form → Traffic handling:** `Capture in place` (default, today's
  behaviour) or `Relay to another host`.
- **With Relay:** destination host and port, and **Replace flags with fakes:**
  `Off`, `In responses only` (default), `In both directions`.
- **The real service keeps its port.** The form says so: Guard redirects the
  service port to its own relay listener with a firewall rule, so the service
  can stay exactly as it is.
- Streams, filters and search show relayed traffic like any other traffic.
- Guard status reports relay listeners as running or failed, per service,
  including whether the redirect rule is installed and which redirect port
  Guard listens on.

## Wire (additive, `contracts/hydra/guard/v1/guard.proto`)

```proto
message RelayConfig {
  string host = 1;              // IP literal or hostname named by the operator
  uint32 port = 2;              // 1..65535
  FlagSubstitution substitute = 3;
}
enum FlagSubstitution {
  FLAG_SUBSTITUTION_UNSPECIFIED = 0;   // behaves as RESPONSES
  FLAG_SUBSTITUTION_NONE = 1;
  FLAG_SUBSTITUTION_RESPONSES = 2;     // destination -> client
  FLAG_SUBSTITUTION_BOTH = 3;
}
// ServiceConfig: `RelayConfig relay = <next free number>;`
// ApplyServiceSnapshotRequest: `string flag_pattern = <next free number>;`
// RelayListenerStatus (DECISIONS067):
//   bool redirect_installed = 5;  // the Guard-owned redirect rule is live
//   uint32 redirect_port = 6;     // the high port Guard actually listens on
```

- `flag_pattern` carries the one system flag pattern from Core's settings. It is
  not service state: Guard accepts an updated pattern at an unchanged service
  revision, and an invalid pattern is rejected without touching the running plan.
- No field number is reused or renumbered. Generated Rust comes from the
  `hydra-wire` build only.

## Guard behaviour (`apps/hydra-guard/src/relay/`)

- **Guard never binds the service port.** For each relay service port Guard
  (a) listens on a high, unprivileged **redirect port** — allocated
  deterministically (FNV-1a over service id, transport and service port,
  collision-probed) inside the configured `[relay].redirect_port_min..max`
  range (default 20000–29999), so the same services always get the same ports
  across applies and restarts; assignments are persisted with the last-known-good
  plan (`Persisted.relay_redirect_ports`) and honoured on restore — and (b)
  installs ONE nftables rule in a Guard-owned table `hydra_relay_<instance>`
  (created and removed only by Guard, separate from the `hydra_inline_*` table)
  that **DNAT-redirects** packets arriving on the service's interface for the
  service's port and address to that listener. The real service may keep its
  port.
- **Rule shape.** `inet` family, base chain `prerouting`, type `nat`,
  priority `-150` — strictly ahead of other destination NAT (`dstnat`, -100,
  e.g. Docker's published ports; -110 is left to the separate INLINE table) and
  Docker's published ports) so container-published ports are redirected first,
  after conntrack (-200). One rule per service port, family and transport:
  `iifname == <service interface>`, `ip/ip6 daddr == <service address>`,
  `tcp/udp dport == <service port>`, then `redirect to :<redirect_port>`.
  IPv4 and IPv6 both; TCP and UDP both. No sysctl changes (no `route_localnet`);
  locally generated traffic never enters `prerouting`, so no loop can form;
  nothing beyond the service's own interface + port (+ address) is matched.
  **Replies:** the REDIRECT is a conntrack DNAT for the flow, so conntrack
  reverses it in the reply direction and Guard's responses leave with the
  original destination restored — no reply rule exists or is needed.
- **Apply semantics.** Listeners and rules are diffed together: new listeners
  bind first, then the owned table is rebuilt atomically (delete-then-add,
  like the INLINE lifecycle); on a bind or nft failure the started listeners
  are stopped, the previous table is restored and a typed error naming the
  service and port is returned (`relay_bind_failed`, `relay_nft_failed`,
  `relay_nft_unavailable`) with the previous plan still fully active
  (commit-or-restore). Kept listeners (same transport, redirect port,
  destination and substitution) keep running; an address change only rewrites
  the rule. Stale Guard-owned relay tables (from a crashed or renamed run) are
  cleaned at startup and shutdown; an empty relay plan removes the table.
- **TCP.** Each accepted connection opens one upstream connection to the
  destination. Bytes are copied in both directions. Limits: 256 connections in
  total, 5 s connect timeout, 300 s idle timeout, 64 KiB buffer per direction.
- **UDP.** Each client address maps to one upstream socket; mappings expire
  after 60 s idle, at most 1,024 mappings, datagrams at most 65,507 bytes.
- **Fake flags.** A streaming match of the flag pattern runs over the relayed
  bytes in the chosen directions, with a bounded tail (512 bytes) so a match
  split across reads is still found. Each match is replaced, in place, by a
  value of the **same byte length**: letters and digits become random letters
  and digits, every other byte is kept, so a fake still has the shape of a flag
  for the other side. No journal, no restoration, no storage of real values.
- **No blocking of the data path.** The relay never waits on Core, SQLite, the
  spool or telemetry. It hands bounded copies to the telemetry pipeline the same
  way capture does (at most the preview length per read) and continues.
- **No other capability.** No DNS SRV discovery, no wildcard attachment, no unrelated table modification.
  The destination is exactly what the operator entered for that service, and
  the redirect matches nothing beyond the service's own interface and port.
- **Persistence and restart.** The relay plan — destinations, substitution and
  assigned redirect ports — is part of last-known-good configuration and is
  restored on restart like the capture scope, after the stale-table cleanup.
- **Privileges.** Binding a port below 1024 needs a capability Guard may not
  have; the configured range is unprivileged by default and any nft failure is
  reported as a typed error, never worked around.

## Core behaviour

- `ServiceInput` gains an optional `relay` object; validation lives in
  `hydra_domain::Service::validate` (host non-empty and at most 253 bytes, port
  1..65535, known substitution value). Relay services stay Guard-backed, so the
  startup cleanup that removed proxy-backed services leaves them untouched.
- Core sends `relay` inside the service snapshot and the system `flag_pattern`
  with every service snapshot. Saving the flag pattern pushes it to Guard.
- The OpenAPI snapshot is regenerated; frontend types are regenerated.

## Tests

- Unit tests with loopback listeners only (the nft control is scripted, so no
  privileges are needed): relay forwards bytes unchanged; the client connects
  to the redirect port and the service port stays free; a flag split across
  reads is replaced; same length is preserved; `NONE` replaces nothing;
  `RESPONSES` leaves requests untouched; limits are enforced; a bind or nft
  failure keeps the previous plan; restart restores listeners with the
  persisted redirect ports; stale owned tables are cleaned. The nft batch text
  is asserted per family, transport and add/remove (deterministic document).
- Core validation tests for the service form payload.
- Frontend tests for the traffic-handling dropdown and its fields.
- Live evidence: isolated fixture on team1 only; production containers are never
  touched. Anything not exercised is reported **NOT RUN**.

## Explicitly out of scope

Restoring the proxy, HTTP or framing rewrite, TLS termination, flag journals or
restoration, blocking relayed traffic by filter rules, and any change to how
exploits are executed or flags are submitted.
