# Team2 → Team1 reversible flag forwarding (lab)

Status: **deployed and verified on Team2 (`10.58.57.3`) against Team1
(`10.58.57.1`)** for one bounded lab test on 2026-12-10. This is the documented
Proxy forwarding feature from [`flag-forwarding.md`](flag-forwarding.md); it is
**not** diagnostic mirroring and not a Guard capability. No M3 gate, release or
defense claim is changed by this run.

## What it does

A client connects to our listener. Proxy replaces every flag-shaped value with a
same-format, same-length substitute before the bytes leave for the other team's
VM, keeps the real→fake pair in protected local state, and restores known
substitutes in the reply. The client therefore always sees the real value while
the remote side only ever receives and stores the fake one.

| Fact | Value |
|---|---|
| Our listener | `10.58.57.3:19080/tcp` |
| Forwarding target | `10.58.57.1:18080` (Team1 Bazaar) |
| Framing | `http1` |
| Flag format | `[A-Z0-9]{31}=` |
| Service / team | `Bazaar -> Team1 (flag forwarding)` / `team1-lab` |
| Service ID | `da02a182-8e61-4ac8-af2f-2fc22f16b383` |
| Proxy binary | `hydra-proxy` SHA-256 `003999e5…`; Core `728a3517…` (release build with DECISIONS053) |
| Core snapshot revision | 6 |

Both VMs run the same Bazaar application, so a plain GET is a safe, read-only
probe. Team1 reflects an unknown path segment back in its own validation error
(`422`), which makes the reply a reliable carrier for the value we sent.

## Measured result

The test value is synthetic and pattern-conforming
(`HYDRATESTFLAG0123456789ABCDEFGH=`), never a competition flag.

| Check | Result |
|---|---|
| Direct request to Team1, bypassing Hydra | `422`, value echoed unchanged — Team1 performs no rewriting itself |
| Same request through our listener | `422`, body byte-identical to the direct reply |
| Wire capture of the forwarded connection (`ens18`, 12 frames) | Real value **absent**; exactly one 32-byte value matching the pattern present |
| Substitute | Same length and pattern as the original; recorded in the durable journal |
| Journal | `forwarding-mappings.jsonl`, mode `0600`, `hydra-proxy`-owned |
| Proxy counters | `mappings` 3, `reused` 6, `restored` 9, `errors` 0 (cumulative for this process) |
| Guard | Still OBSERVE; mirror revision 4 and both `eth0` hooks unchanged |
| Workloads | 8 containers with identical IDs/start times/restart counts; Core and the node firewall rule unchanged |

Evidence on Team2: `/var/tmp/team2-forwarding-1796921651/verification.json`,
SHA-256 `d0e088b71f9da90b1111b4bebe6e018aa98323952296c4752a331e74be5ba65e`.
The capture `wire.pcap` and the mapping journal stay on the VM; only aggregate
facts were copied out.

## Public-port cutover (18080 → Proxy 19080)

So that traffic arriving for *our* Bazaar is answered by the other team, inbound
IPv4 TCP to `10.58.57.3:18080` is redirected to the Proxy listener. The redirect
is a host-scoped nftables table owned by a one-shot unit; the Bazaar container and
Docker's own tables are untouched.

| Item | Value |
|---|---|
| Unit | `hydra-fwd-cutover.service` (oneshot, `PartOf=ctf-services.service`) |
| Rules file | `/etc/hydra/fwd-cutover.nft` |
| Owned table | `ip hydra_fwd_cutover` (removed when the unit stops) |
| Rule | `ip daddr 10.58.57.3 tcp dport 18080 counter dnat to 10.58.57.3:19080` |

Measured with a client inside Bazaar's namespace (an ordinary network client, not
the host):

| Check | Result |
|---|---|
| Public `18080` before the cutover | `200` from our own Bazaar |
| Public `18080` after the cutover, `/lots/<synthetic flag>` | `422` from Team1, real flag restored in the body |
| Wire to `10.58.57.1:18080` (12 frames) | Real flag absent, exactly one substitute present |
| Rule counter | Advanced by exactly 1 packet (the connection's first packet; conntrack handles the rest) |
| Our own Bazaar at `172.19.0.2:8080` | Still `200`; nothing was removed or restarted |
| Second identical request | Same restored body — the mapping is reused, not re-minted |
| Workloads | 8 containers, identical IDs/start times/restart counts; Guard and node firewall units still active |

Evidence on Team2: `/var/tmp/team2-forwarding-1796921651/cutover.json`.

**Consequences the operator must know:**

- The earlier node firewall test rule
  (`GET /?__hydra_block_probe=6f3b297a`) lives in the *container's* input chain.
  Redirected traffic never reaches the container, so that rule no longer affects
  requests to the public port. It still matches traffic delivered to
  `172.19.0.2:8080` directly — verified: the marker timed out and the container
  counter advanced `28 → 34`, while the same marker over `18080` returned `200`
  with no counter change.
- Guard observes the container's `eth0`. Redirected client traffic no longer
  enters the container, so Guard's mirror will not see it. The mirror policy and
  its archive stay valid, but they now cover only traffic that still reaches our
  Bazaar.
- If the target VM is unreachable, Proxy applies the service's configured
  `on_unavailable` policy (DECISIONS053). The service on Team2 currently uses
  `deny`: the client is refused and never sees our real service.

  Measured live on the deployed pair (Core `728a3517…`, Proxy `003999e5…`) with a
  deliberately closed target port `18099`:

  | Policy | Client result |
  |---|---|
  | `deny` | connection refused; the local Bazaar was never reached |
  | `fallback_local` | `200` served by our own Bazaar, with no substitution |

  The target was then restored to `10.58.57.1:18080` with `deny`, and the
  substituted/restored path re-verified: `422` with the real flag restored, real
  flag absent from the wire, exactly one substitute.

  `fallback_local` is a product setting, not a per-request switch, and it has no
  health probe: it triggers only when the target connection fails.

Rollback of the cutover alone (keeps forwarding on `19080` available):

```sh
systemctl disable --now hydra-fwd-cutover.service
```

## Configuration

### In the UI

1. **Farm → Teams:** add the other team with its numeric IP and enable it.
2. **Services:** choose **TCP mirroring** on the service's row (or **Edit** and enable the
   forwarding checkbox).
3. In the forwarding section set the **target team**, **target service port**, **flag format**
   and, for TCP, the **message framing**.
4. Choose **If the target team is unreachable**: *Refuse the connection* (default) or *Serve
   from this service's own backend*.
5. Save and wait until the service shows as applied.

The failure-policy control was added on 2026-12-10. The deployed Core `728a3517…` serves the
bundle that contains it; the earlier `1d7bcdcd…` did not.

Relaying needs a **Proxy-backed** service with its own listener. A Guard-backed service is
observed in place and cannot relay; the UI hides the forwarding controls for it.

Both settings are ordinary Core resources, so the UI drives them exactly like any
other service:

- **Farm → Teams:** team `team1-lab`, host `10.58.57.1`, enabled.
- **Services → Edit:** *Forward to another team with flag substitution*, target
  port `18080`, flag format `[A-Z0-9]{31}=`, framing **HTTP/1.1**. The form is
  `frontend/src/features/services/ForwardingForm.vue`.

API equivalent: `PUT /api/v1/farm/teams`, then `POST /api/v1/services` with a
`forwarding` object (see `docs/flag-forwarding.md`). Deleting a service uses the
`expected_revision` query parameter; team deletion uses `revision`.

## Operating notes and limits

- The listener itself binds only `10.58.57.3:19080`. Public `18080` reaches it
  through the cutover table described above; without that unit, `18080` is served
  by `docker-proxy` and our own Bazaar again.
- Flag substitution needs plaintext HTTP/1.1 framing. TLS, compressed or encoded
  values, HTTP upgrades/CONNECT/Expect and payloads covered by application
  signatures are refused rather than silently forwarded.
- Every new service ID is a new mapping namespace, so recreating the service
  leaves the previous journal entries behind. Mappings are bounded
  (8,192 mappings / 16 MiB for the whole Proxy) and never evicted while a remote
  copy may still reference them.
- The mapping journal contains real values. Protect it as service state and back
  it up with Proxy state; losing it prevents restoring previously sent substitutes.
- Core has **no active user account** on Team2. Create one with
  `hydra-core --database /var/lib/hydra-core/hydra.sqlite3 --key /var/lib/hydra-core/jwt.pem create user <name>`
  before using the UI.

## Rollback

On Team2 as root:

```sh
/usr/bin/python3 -IB /var/tmp/team2-forwarding-1796921651/deploy.py rollback
```

It deletes the forwarding service and the `team1-lab` team through the
authenticated API using a throwaway account, then disables and stops
`hydra-proxy.service`. Guard, the mirror policy and the node firewall are
untouched by rollback.
