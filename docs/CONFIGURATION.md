# Configure Hydra after installation

Every service is observed in place by the **Guard** data plane. There is no proxy listener: a service declares interfaces, local addresses, service ports, an inspection mode and an unavailable policy instead of a listener/upstream pair. `backend` is required in every service document; the startup migration deletes stored proxy-backed (or backend-absent) service documents with an audit entry each.

## 1. Create a guard service

Give the service a name, choose TCP or UDP transport, then fill the Guard scope:

- **Observation interfaces** — up to 8 existing Linux interfaces; wildcards are refused.
- **Local service addresses** — concrete unicast addresses the service listens on; `0.0.0.0` and multicast are refused.
- **Service ports** — up to 32 ports from 1 to 65535.
- **Inspection mode** — `observe`, `shadow`, `fast`, or `inline` (kernel NFQUEUE; `strict_response` is unavailable until its acceptance gates pass). There is no implicit default mode.
- **When Guard cannot inspect the service** — `allow` keeps the service reachable (fail-open), `deny` refuses it (fail-closed). The consequence is shown in the UI, not just the policy name.

Choose the built-in decoder (`raw`, `utf8`, `http`) and whether completed stream history is retained. Enabling a service asks the Guard to apply the snapshot; the applied revision is the Guard's own, never a fabricated one.

## 2. Rules and modes

`observe`/`shadow` never enforce. `fast` enforces supported packet/network predicates synchronously. `inline` enforces packet-local checks through NFQUEUE and can defer a decision to the bounded Python checker pool (`filter_type: python`), applying the rule's **on inspection error** policy when a checker cannot answer: allow releases the packet (fail-open), deny drops it (fail-closed). Both outcomes are counted in `/system/guard`'s INLINE counters.

### Create a Python filter

1. Choose **Filters → Add filter → Python**. Name the rule and select its service.
2. Choose **Shadow** to count matches, or **Enforce** and **Drop packet** on an
   **INLINE** service. Set the direction and the fallback for inspection errors.
3. Edit the starter program, then choose **Save filter**. Guard validates the
   module before installation. If validation fails, correct the source in place
   and save again. Closing the dialog after a failed create can leave a disabled
   draft; use **Edit** to resume. Check the applied revision before relying on enforcement.

```python
from hydra_filters import ACCEPT, DROP, RawPacket

def raw_filter(packet: RawPacket):
    if packet.is_input is False and b"test-marker" in packet.data:
        return DROP
    return ACCEPT
```

`DROP` matches the configured action; `ACCEPT` continues evaluation. The example
matches outgoing packets only. `data` contains bytes, `transport` is `tcp` or
`udp`, `direction` is `client_to_server` or `server_to_client`, and `truncated`
marks partial observations. Split TCP messages can pass a packet-level rule.
Only `raw_filter` runs today. Old `check(request)` modules are rejected.

New installs configure the pool. For an existing installation, ensure Python 3,
bubblewrap and libseccomp are installed, add this section to `/etc/hydra/guard.toml`
and restart Guard once:

```toml
[capture.python]
program_root = "/var/lib/hydra-guard/programs"
deadline_ms = 250
```

Use a dedicated, private Guard-owned directory. Core synchronizes up to 16
programs of 64 KiB each and removes orphaned `.py` files from that directory.
Keep manual backups elsewhere. Later program changes take effect without restarting.

## 3. Settings ownership

| You change | Where it takes effect | When |
|---|---|---|
| **Services** and **Filters** in the console | Guard scope and compiled rules | When the Guard acknowledges the new revision |
| Flag pattern and history budgets in **Settings** | Core operations config, applied live | On save |
| `/etc/hydra/guard.toml` | Guard socket, state file, capture/inline sections | When `hydra-guard` starts |

An omitted `flag_pattern` in Core operations configuration defaults to `[A-Z0-9]{31}=`, the ForcAD flag format. Set a custom regex for another format or `null` to turn off traffic markers. See [traffic flag detection](traffic-view.md).

## 4. Troubleshooting

- **Service stays pending** — check `/system/guard` for `last_error`; a default (objectless) build refuses every snapshot with `kernel_unavailable`, honestly, and never reports the revision applied. Kernel capture requires the kernel build and its narrowly privileged attach.
- **Duplicate guard scope refused** — two services claiming the same interface+port overlap; the observation would be duplicated, so validation refuses it.

```sh
sudo systemctl status hydra-core hydra-guard
sudo journalctl -u hydra-core -u hydra-guard -n 100 --no-pager
```

> **Updated 2026-12-12 (proxy removal).** The proxy data plane was deleted product-wide (see `DECISIONS.md` 061). The historical proxy/TLS/forwarding configuration guide survives in git history.
