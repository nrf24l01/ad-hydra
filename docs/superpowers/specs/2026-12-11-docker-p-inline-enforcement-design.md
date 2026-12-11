# INLINE enforcement for docker-published services (docker -p) — design

Date: 2026-12-11 · Status: approved (approach A) · Scope: `hydra-guard` inline only

## Problem

A service published with `docker -p host_ip:port` is reachable only after
prerouting DNAT rewrites the destination to the container's bridge address.
Guard's INLINE selectors hook input/output at priority +10 — after the DNAT —
so the queued packet's tuple no longer matches the configured service
(host IP + published port). Result, proven live on team1: shadow observe sees
the traffic, but INLINE `drop_packet` never applies to docker-published
services. The packet sails through.

## Chosen approach (A): pre-DNAT prerouting selectors + conntrack reply matching

Keep the service config model unchanged (host address + published port).
Move the enforcement selectors from input/output to hooks that see the
original tuple:

```
table inet hydra_inline_<instance> {
  chain prerouting {            # type filter hook prerouting priority -110
    # R1 client -> service (original direction, pre-DNAT tuple intact)
    ip daddr <local> <tcp|udp> dport <ports> queue num Q1 bypass
    # R2 service -> client (reply direction of a DNATed connection)
    ct status dnat ct direction reply <tcp|udp>                  \
      ct original proto-dst <ports> queue num Q2 bypass
  }
  chain output {                # type filter hook output priority +10
    # R3 host-local service -> client (locally generated, never prerouting)
    ip saddr <local> <tcp|udp> sport <ports> queue num Q2 bypass
  }
}
```

Why these hooks cover every path exactly once:

| Path | Hook that queues it | Why no double-queue |
|---|---|---|
| external → docker -p service | prerouting (R1, pre-DNAT) | packet later traverses forward/input, where Guard has no rules |
| external → host service | prerouting (R1) | same |
| local client → any service | prerouting via `lo` (R1) | locally generated packets traverse output once; no to-local rule there |
| docker service → client | prerouting via `docker0` (R2) | arriving packets traverse prerouting once; not locally generated |
| host service → client | output (R3) | locally generated; never re-enters prerouting |

Priority −110 (`dstnat − 10`) is strictly before Docker's DNAT (−100), and
after conntrack attaches (−200), so `ct status dnat` /
`ct original proto-dst` are resolved. R2 keys on the **connection's original
destination port**, so no container IP or container-side port knowledge is
needed, and `-p 8080:80` (different ports) works.

## Direction attribution: two queues

- `Q1 = queue_start` — packets queued by R1: direction is
  `client_to_server`; scope is matched by envelope daddr/dport (existing
  matcher).
- `Q2 = queue_start + 1` — packets queued by R2/R3: direction is
  `server_to_client`; the nft rule already scoped them, so the engine skips
  address matching and attributes them to the single active scope.

Queue identity, not tuple guessing, decides direction: a client's ephemeral
source port colliding with a service port must never cause a mis-attributed
evaluation (and a wrong drop).

`MAX_CONCURRENT_QUEUES` is already 2; the backend binds both queues (same
non-blocking worker, alternate reads). Config gains no new keys;
`queue_start + 1` overflow is validated.

## Scope model constraint (honest refusal)

Inline supports **exactly one service scope** per activation (matches the
existing `single_attach` invariant). With more than one inline scope, Q2
packets cannot be attributed to a scope — activation is refused with a typed
error instead of mis-attributing. Made explicit in the activation path with a
unit test; the UI/service API is unchanged.

## Unchanged

- Owned-table lifecycle, lease/refresh, whole-plan install, idempotent
  teardown (`remove_batch` drops the whole table — new chains cascade).
- `bypass` fail-open semantics: no listener ⇒ traffic passes unqueued; error
  or timeout ⇒ the packet is released. Kernel decisions still apply only to
  the delivered packet; TCP retransmission re-inspection semantics unchanged.
- TCX kernel capture, userspace observe path, flow direction bookkeeping,
  Core/API/frontend: no changes. No new config keys, no proto changes.
- The `single_attach`, no-wildcard-attachment and no-unrelated-firewall-state
  rules: Guard touches only its own table.

## Non-goals

- IPv6: selectors stay family-generic (`ip6` variants emitted exactly as
  today), but live verification is IPv4-only (the lab has no v6 docker path).
- Container-to-container (bridge-internal) traffic that never leaves the
  bridge and never traverses a Guard hook stays out of scope, as today.
- DNAT'd services whose *published* port differs from the configured service
  port are a misconfiguration and behave as today (no match, no queue).

## Verification plan

1. Unit: ruleset JSON snapshots (chains, priorities, ct matches, queue
   numbers, no input/forward chains); engine direction attribution per queue;
   reply-queue skips address matching; >1-scope refusal; queue overflow
   validation; existing 300+ tests stay green.
2. Live (team1, authorized): docker `busybox`-style container publishing one
   TCP and one UDP port; inline services with enforce `drop_packet` regex
   rules; verify (a) client→service marker datagram/segment never reaches the
   container, (b) service→client marker response never reaches the client,
   (c) benign traffic flows both directions, (d) `rule_hits` increments,
   (e) `inline_counters` attributes drops; host-bound (non-Docker) echo
   regression from the earlier session still passes; teardown leaves no table.
3. Update `docs/guard-live-lab-check.md` (the DNAT finding gets its fix
   note) and DECISIONS.
