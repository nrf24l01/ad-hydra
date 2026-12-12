# Linux systemd deployment

The supplied units run the two actual release executables, with independent restart policies and private state. They use separate `hydra-core` and `hydra-guard` identities. Only Core can traverse its private SQLite/key/upload directories. A shared `hydra-control` group grants access to the mode0660 UDS; Guard still requires the exact configured Core peer UID. Core and Guard have no process dependency: Core retries an absent Guard and reports it as "not installed"; Guard observes with its own spool state while Core is down. No ACL helper or third permanent process is required.

Provision as an operator; do not execute these administrative commands as part of a build:

```sh
groupadd --system hydra-control
useradd --system --user-group --groups hydra-control --home-dir /nonexistent --shell /usr/bin/nologin hydra-core
useradd --system --user-group --groups hydra-control --home-dir /nonexistent --shell /usr/sbin/nologin hydra-guard
install -m 0755 target/release/hydra-core target/release/hydra-guard /usr/local/bin/
install -d -m 0755 -o root -g root /etc/hydra
install -d -m 0700 -o hydra-core -g hydra-core /var/lib/hydra-core
install -m 0644 deploy/systemd/hydra-core.service deploy/systemd/hydra-guard.service /etc/systemd/system/
```

Copy and edit `config/guard.example.toml` as `/etc/hydra/guard.toml`: set `socket_mode` to 0o660 with `allowed_core_uid` set to the numeric output of `id -u hydra-core` for a Core-managed deployment, owner hydra-guard (root when the unit needs kernel capabilities) and mode0600. The Guard unit in `deploy/systemd/hydra-guard.service` carries `CAP_BPF`/`CAP_NET_ADMIN` for kernel capture and TCX attach; an observation-only build without the `kernel` feature needs neither. Copy `config/operations.example.json` to `/etc/hydra/operations.json`, owner hydra-core mode0600; configure the actual competition flag pattern or keep it disabled. Provision a trusted TLS certificate and private key at the paths in the Core unit, readable only by hydra-core, with key mode0600. Change `--origin` to the exact HTTPS origin exposed to users. Core binds loopback, so remote operators need an authenticated local tunnel or appropriately configured HTTPS frontend.

Create the initial account through the CLI hidden prompt:

```sh
runuser -u hydra-core -- /usr/local/bin/hydra-core --database /var/lib/hydra-core/hydra.sqlite3 --key /var/lib/hydra-core/jwt.pem create user alice
systemctl daemon-reload
systemctl enable --now hydra-guard.service hydra-core.service
```

## Upgrading from a proxy installation

The proxy data plane was removed product-wide. On a host that still runs it, stop, disable and remove the unit, binary and state before (or during) the Core+Guard install:

```sh
systemctl stop hydra-proxy.service || true
systemctl disable hydra-proxy.service || true
rm -f /etc/systemd/system/hydra-proxy.service /usr/local/bin/hydra-proxy
rm -rf /var/lib/hydra-proxy /run/hydra-proxy /etc/hydra/proxy.json
userdel hydra-proxy || true
systemctl daemon-reload
```

`scripts/install-hydra.sh` performs the same cleanup automatically on reinstall. `scripts/redeploy-core-remote.sh`/`scripts/redeploy-remote.sh` stage only Core and Guard.

Exploits run as ordinary host child processes of Core's OS user; there is no sandbox mode to provision. To enable exploit execution, set a `host_runtime` block in `operations.json` (see [Farm](../docs/farm.md#host-process-execution)): an absolute private work directory such as `/var/lib/hydra-core/farm-host` (Core creates it mode 0700), an absolute `uv` path, and the launcher choice (`python_runtime`: `uv` or `system`, plus the absolute `system_python` path for the latter). No cgroup delegation, user-namespace setup, or broker configuration is required. Without `host_runtime`, run attempts fail closed with a clear "host runtime not configured" error.

Stop Core for backup, then archive the whole `/var/lib/hydra-core` directory preserving modes/ownership. Archive `/var/lib/hydra-guard` separately. Core signing key and flag database are secrets. Restore matching state/key files together; do not replace Guard state while it is running. Guard's private directory holds its last-known-good configuration and capture spool; keep its owner/mode intact.

For Python workers install a trusted `uv` release (for the `uv` launcher), system Python and CA certificates. Set `host_runtime.uv` to its absolute executable path if it is not `/usr/bin/uv`; for the `system` launcher set `host_runtime.system_python` and ensure `pip` is available for that interpreter. First-run wheel preparation requires HTTPS/DNS access to PyPI; exploit execution itself remains offline apart from its explicit target broker. Keep the private work directory on persistent storage when resolved Python environments must survive restarts, and provision a filesystem quota if a hard disk cap is required. See [Python launchers](../docs/farm.md#python-and-command-arguments).

## Farm host runner

Host execution is the only mode. Configure it as described in [Farm](../docs/farm.md#host-process-execution); host jobs run with Core's OS-user and systemd permissions. Python uses the selected launcher (`uv`, or system python with Core-managed packages), a persistent host-runner home/cache and a temporary run directory. See the Farm guide for the actual storage scope.

The [installer guide](../docs/INSTALL.md) is the reference for standard generated units and `/etc/hydra/core-settings/operations.json`. The hand-installed example above deliberately uses `/etc/hydra/operations.json`; always inspect the active unit arguments to find the effective path before backup or recovery.
