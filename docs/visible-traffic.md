# Visible traffic capture (raw bytes first)

This guide is for an operator who wants to see **what bytes were actually on the wire**, even when
the parser does not understand the message. Parsed fields are supplemental; the captured raw prefix
is the primary artifact.

> **Status at this revision.** Capture is **opt-in**: the compiled default is off, and a new install
> turns it on by writing an explicit `capture` block with a path the systemd unit can write. An
> upgrade preserves the existing `proxy.json`, so an older host stays off until an operator adds that
> block. The pipeline is wired end to end: Proxy advertises capture protocol v1, Core's
> `CaptureConsumer` reads the durable spool and ACKs only committed batches, `GET
> /api/v1/system/proxy` reports the store, worker and spool counters, and the spool opens at Proxy
> startup. Evidence and remaining gaps:
> [the current handoff](HANDOFF.md#capture-rework--current-state-2026-11-29). Decisions and bounds:
> [ADR-C](adr/ADR-C-capture-rework.md).

## What it does and does not do

- **Does:** keep up to **8 MiB of raw bytes per captured message** (HTTP request, response or UDP
  datagram, per direction) in a bounded Proxy store, re-parse that prefix from byte 0 at geometric
  milestones and at EOF, and show the raw bytes, parsed fields, and explicit
  completeness/availability states.
- **Does not:** block, delay, rewrite, or drop traffic based on capture. Forwarding is unchanged and
  capture limits only end capture, never the connection.
- **Does not:** prevent large or streamed bodies from being forwarded. That is a separate open
  product decision (PD-1). Seeing 8 MiB of a message is not the same as blocking it.
- **Does not:** decrypt TLS, decode HTTP/2 semantics, or decode plugin/WASM messages above the
  64 KiB ABI limit. Those bytes stay visible; parsed fields stay incomplete.
- **Does not:** guarantee retention. The store is a bounded cache (quota + TTL), not an archive.

## Install (no Rust, Node, or Git on the target)

Hydra ships as two static x86_64 musl binaries with the Vue console embedded. The target must be
**x86_64 Linux with a running systemd**; the installer refuses anything else.

```bash
# copy scripts/install-hydra.sh to the host, then:
sudo bash install-hydra.sh --source github
```

`--source github` downloads the public `hydra-latest` release archive (no token) and verifies the
release tag, the archive's SHA-256 checksums and the static x86_64 ELF headers. Do **not** omit the
flag on a host without S3 credentials: the default source is S3 and will prompt for an endpoint,
bucket and keys (S3 also verifies a build-commit metadata field).

The console serves HTTPS on `127.0.0.1:8080` by default (open `https://localhost:8080`). If that port
is already taken — Docker commonly publishes it — pass `--core-port` and the installer uses the new
port everywhere (unit, health check, console URL):

```bash
sudo bash install-hydra.sh --source github --core-port 18080
```

`--core-port` changes only the port; the address stays loopback. The installer checks the port
before downloading anything and fails early, naming the process holding it, rather than rolling back
after a failed start. Ports below 1024 need root. On an upgrade the unit file is preserved, so a
changed `--core-port` prints a warning with the exact edit and `systemctl` commands instead of being
silently ignored.

Other sources, upgrade and rollback behaviour, and the console tunnel are documented in
[INSTALL.md](INSTALL.md). First credentials are written root-only to
`/root/hydra-install-credentials.json`.

To review exactly what the installer will write without touching the host (no root, no network):

```bash
bash install-hydra.sh --config-only /tmp/hydra-config
# optional: render allowed_core_uid without a hydra-core account
HYDRA_CONFIG_CORE_UID=1001 bash install-hydra.sh --config-only /tmp/hydra-config
```

This writes `proxy.json`, `operations.json` and both unit files into the directory and preserves
any file that already exists there.

## Enable capture

Capture is configured **only** in the Proxy config file; Core never configures the store path.

- **Compiled default: off.** `capture.enabled` defaults to `false`, so a legacy config, an
  unprivileged development run, or any config without a `capture` block does not capture. This is
  deliberate: capture is opt-in.
- **New install:** the installer writes an explicit `capture` block with `enabled: true` and
  `path: /var/lib/hydra-proxy/capture-store`, which is inside the unit's writable paths. That
  explicit block — not the compiled default — is what turns the feature on.
- **Existing install / upgrade:** the installer never rewrites an existing `/etc/hydra/proxy.json`.
  An upgraded host keeps its own settings, and a config without a `capture` block **stays off**.
  Enabling it there is an explicit operator step, not an automatic upgrade effect.

1. Back up the database and both binaries (the installer already keeps a root-private rollback
   backup under `/var/backups/hydra/`).
2. On an upgrade, add a `capture` block to `/etc/hydra/proxy.json`, owned by `hydra-proxy`, mode
   `0600`:

```json
{
  "capture": {
    "enabled": true,
    "path": "/var/lib/hydra-proxy/capture-store",
    "quota_bytes": 268435456,
    "ttl_ms": 3600000
  }
}
```

Omitted keys keep their compiled defaults. The remaining keys and their validated ranges:

| Key | Compiled default | Installer-written (new installs) | Validated range |
| --- | --- | --- | --- |
| `enabled` | `false` | `true` | `true` / `false` |
| `path` | `/var/lib/hydra-proxy/capture-store` | `/var/lib/hydra-proxy/capture-store` | required, non-empty |
| `quota_bytes` | 268435456 (256 MiB) | 268435456 (256 MiB) | 32 MiB – 2 GiB |
| `ttl_ms` | 3600000 (1 h) | 3600000 (1 h) | 1 s – 24 h |
| `ram_bytes` | 67108864 (64 MiB) | 67108864 (64 MiB) | 1 MiB – 1 GiB |
| `ram_threshold` | 262144 (256 KiB) | 262144 (256 KiB) | 4 KiB – 8 MiB |
| `append_chunks` | 256 | 256 | 1 – 4096 |
| `append_bytes` | 8388608 (8 MiB) | 8388608 (8 MiB) | 64 KiB – 64 MiB |
| `workers` | 2 | 2 | 1 – 4 |
| `jobs` | 64 | 64 | 1 – 1024 |
| `metadata_bytes` | 8388608 (8 MiB) | 8388608 (8 MiB) | 64 KiB – 64 MiB |
| `gate_ms` | 250 | 250 | 0 – 5000 |
| `spool_path` | `/var/lib/hydra-proxy/capture-spool` | not written | required, non-empty |
| `spool_quota_bytes` | 67108864 (64 MiB) | not written | 8 MiB – 512 MiB |

3. **Keep the path under `/var/lib/hydra-proxy/`.** The installer's unit runs with
   `ProtectSystem=strict` and only `/var/lib/hydra-proxy` and `/run/hydra-proxy` writable. A legacy
   path such as `/var/lib/hydra/proxy/capture-store` is outside that set and cannot be created on an
   installed host unless the unit is changed. The installer's fresh config and this guide use
   `/var/lib/hydra-proxy/capture-store` (and the event spool defaults to
   `/var/lib/hydra-proxy/capture-spool`). The store creates its own directory `0700`, owned by the
   Proxy user; a symlinked or foreign-owned path is refused, and Proxy then logs
   `capture root is unusable; using the state directory` and falls back to
   `/var/lib/hydra-proxy/capture`. If the fallback also fails, capture is marked unavailable and the
   relay continues without it.
4. Keep `ram_bytes` well under the unit's `MemoryMax=512M`. Config validation does not know about
   the unit limit.
5. Restart Proxy (skip on a fresh install, where the installer already restarted it) and check the
   journal:

```bash
sudo systemctl restart hydra-proxy
sudo journalctl -u hydra-proxy -n 20 | grep -E 'capture store opened|capture disabled by config'
```

Capture config is read at startup; there is no hot reload. An out-of-range value fails startup
with the key name in the error (`capture_store.*`); it is never silently ignored.

## Upgrade order

For capture, **upgrade Core first, then Proxy**; capture delivery is gated by
`capture_protocol_version` so an older Core is never sent capture events. This is the
capture-specific exception to the general Proxy-first rule in [HANDOFF.md](HANDOFF.md). Roll back in
the reverse order and keep the database backup: the spool/ACK tables are additive, but a downgrade
still needs a matching pre-migration backup.

Upgrading does not enable capture. The installer preserves the existing `proxy.json` verbatim, and
the compiled default stays off, so a host without a `capture` block remains uncaptured until an
operator adds the block above and restarts Proxy. That explicit step is the intended opt-in, not an
upgrade side effect.

## What the operator sees

The console shows captured traffic as **raw bytes first**: hex is the default view, UTF-8 and ASCII
are explicit views, and parsed headers/fields appear alongside when a pass succeeds. States are
independent, so a message can be `final` and `evicted` at the same time.

| Group | Labels | Meaning |
| --- | --- | --- |
| Parse state | Capturing, Parsing, Partial, Complete, Opaque, Incomplete, Aborted | How far the re-parse got. `Opaque` means the bytes are visible but not parsed. |
| Body availability | Available, Evicted, Expired, Unavailable | Whether the raw bytes can be fetched **now**. Evaluated at fetch time, not a promise. |
| Retention | Retained, Partially retained, Expired | Whether the store still holds the record. |
| Completeness | `entire_parse`, `capture_incomplete`, `capture gap` | Full-prefix parse succeeded; capture stopped early; events were lost. |

A partial, opaque, incomplete or aborted message carries a **reason** rendered from an allowlisted
set (for example `message_cap`, `append_queue_full`, `ram_budget`, `store_quota`, `store_tail_lost`,
`worker_queue_full`, `http2_passthrough`, `conflicting_framing`, `evicted`, `expired`). An unknown
reason is shown as a generic state, never as raw server text. The UI must not show "no decoded
messages" as if no traffic existed: an `opaque` or `incomplete` message shows its observed bytes
and the cause.

Byte totals come from the server (`wire_bytes`, `entity_bytes`, `parsed_through`, `reparse_count`,
`bytes_reparsed`). The UI never infers them from a preview, and never claims completeness it did
not receive.

The traffic page polls `GET /api/v1/system/proxy` every 5 s (hidden tabs skip) and shows a
**Capture halted** banner only when the Proxy reports `spool_halted: true`, with lifetime refusals
(`spool_halt_rejections`) and total halted time (`spool_halted_ms`, all episodes). The status block
also carries `spool_degraded`, `spool_degraded_events` and `spool_resumes`, but those are not yet
rendered. A missing `capture` block (older Proxy) or a failed poll shows nothing.

## Bounded body fetch

Full bodies are never sent over the WebSocket or as one JSON row. They are read through the
authenticated route `GET /api/v1/traffic/messages/{id}/body?offset=&limit=&generation=` with
`limit ≤ 262144` bytes per request (default 65,536), chunked by offset. Pass the row's `generation`
to pin the prefix the operator is looking at; a mismatch returns `409` instead of serving a
different prefix. Expired/evicted returns `410` with a reason, unknown returns `404`, pending
returns `409`. Each read is audited and uses the same permissions as decoded traffic — there is no
anonymous or bulk-export path.

## Hard limits

- **8,388,608 bytes per message.** Above it, capture stops, the message is `incomplete`
  (`message_cap`), and forwarding continues unchanged. Exactly at the cap the final parse runs.
- **512 simultaneously active messages** (admission cap; the quota-derived value is clamped to
  16–512). Past it, new messages are not captured until active ones finish — a temporary rejection
  that recovers, never a permanent stop. Forwarding is unaffected.
- **8,192 retained terminal messages**, plus the 512 active slots (8,704 hard index ceiling). The
  worker reclaims the oldest terminal, unpinned messages first; at the hard ceiling new messages are
  refused until slots free.
- **256 MiB store quota** (default). Oldest finalized messages are evicted first; an active message
  evicted under pressure is marked explicitly.
- **1 h retention after final**, or earlier under quota pressure.
- **64 MiB durable event spool** (separate budget) for parsed events when the spool is active;
  ACK-trimmed, not a raw archive.
- These are capture limits. Nothing here retains arbitrary history or produces a complete
  transcript, and no zero-loss claim is made.

## Troubleshooting

| Symptom | Cause to check |
| --- | --- |
| No captured traffic at all | Check the journal for `capture disabled by config`. Capture is opt-in: an upgraded host keeps its old `proxy.json`, so it stays off until the `capture` block is added. On a fresh install the installer writes `enabled: true`; if the journal says `capture unavailable; relay continues without capture`, the store or spool could not open and the error names why. |
| Proxy fails to start after enabling | An out-of-range value in the `capture` block; the error names the key (`capture_store.*` or `capture_spool.*`). A missing or unusable path is not fatal — Proxy falls back and logs a warning instead. |
| Store opens but the console stays empty | Check the `capture` block on `GET /api/v1/system/proxy`. `store_messages`/`store_bytes` above zero means the Proxy is storing bytes, so the gap is on Core ingest: compare `spool_durable_sequence` with `spool_acked_floor` and check the Core journal. Zero `store_messages` with zero `store_evicted` means nothing reached a captured flow. |
| Messages stuck at `Parsing` | Worker queue saturated or a final job could not be admitted; the state carries `worker_queue_full`. |
| Body fetch returns `410` | The record was evicted or expired; the last known byte count is shown, not an empty view. |
| Body fetch returns `409` | Wrong `generation`, or the message is still pending. Reload and retry with the current generation. |
| Bytes look truncated | `incomplete` with a reason (`message_cap`, `ram_budget`, `append_queue_full`, `store_tail_lost`, …). |

Related references: [traffic view](traffic-view.md), [configuration](CONFIGURATION.md),
[install](INSTALL.md), [ADR-C](adr/ADR-C-capture-rework.md), [decisions 039](../DECISIONS.md).

> **Retired history (2026-12-12).** The proxy data plane was deleted product-wide (see `DECISIONS.md` 061); this document describes the removed mechanism and is kept only as history.
