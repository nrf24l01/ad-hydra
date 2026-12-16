# Hydra

Hydra is a lightweight operations console for authorized Attack/Defense CTF competitions. Use it to observe your own services in place on the wire with the Guard data plane, inspect captured conversations, and filter traffic.

Hydra runs as **two native processes** — `hydra-core` (control plane) and `hydra-guard` (data plane) — on x86_64 Linux. Its design target is **2 vCPU and 2 GiB RAM**. The Vue console is built into the Core binary, and Core uses local SQLite. The VM needs no frontend runtime, external database, or container daemon.

> **2026-12-12:** the proxy data plane and the WASM decoder surface were removed product-wide (`DECISIONS.md` 061). Every service is observed in place by the Guard.

## What you can do

- **Inspect traffic.** Follow live and captured TCP streams and UDP conversations. View decoded fields, HTTP headers, terminal-style text, or captured bytes in hex.
- **Decode your protocols.** Use the built-in HTTP, UTF-8, and raw profiles; parsers extend at compile time in native Rust (the WASM decoder surface is retired).
- **Filter traffic.** Add a rule as one regex over the captured scope, or as a Python script decided by the bounded Guard checker pool; richer AND/OR conditions stay one click away. See desired and applied revisions, match counts, and author history.
- **Enforce in place.** Guard modes are `observe` (capture only), `shadow` (verdicts without enforcement), `fast` (synchronous packet/network enforcement) and `inline` (NFQUEUE packet drop, optionally python-decided). `strict_response` stays unavailable until its acceptance gates pass.
- **Mirror diagnostics.** Copy selected traffic to approved collectors or a bounded local archive — never a service response, never forwarding.
- **Manage the workspace.** Manage users and settings through the console, review audit events, and use the documented HTTPS API.

## Architecture

```mermaid
flowchart LR
    Game["Your game services"] -->|observed in place| Guard["hydra-guard (kernel capture + userspace inspection)"]
    Operator["Operator browser"] <-->|HTTPS on loopback via SSH tunnel| Core["hydra-core"]
    Core -->|Configuration and rules over local gRPC| Guard
    Guard -->|Parsed events and counters over local gRPC| Core
    Core --> DB[("SQLite: users, configuration, audit, traffic index")]
    Guard --> Spool[("Bounded capture spool and last applied configuration")]
```

**Guard** owns kernel capture (Aya-first TC eBPF), flow identity, inspection, and supported enforcement. It keeps only bounded local state and its last applied configuration, and it runs with exactly the kernel/attachment capabilities it needs. A missing Guard is a reported "not installed" state, never a fabricated backend.

**Core** serves the console and API, manages configuration, owns SQLite, and indexes telemetry. Core and Guard communicate over a Unix socket. Telemetry sends parsed events, not a raw packet feed. Swagger is available at `/docs/` and the OpenAPI contract at `/openapi.yaml`.

## Install and open the console

On an **x86_64 Linux VM running systemd**, including guests that report
**Common KVM processor**, download the installer from GitHub:

```bash
wget -O install-hydra.sh https://raw.githubusercontent.com/nrf24l01/ad-hydra/main/scripts/install-hydra.sh
```

Put your verified build archive in the same directory and run the installer as root.

```bash
sudo bash install-hydra.sh --archive ./hydra-linux-x86_64-musl.tar.gz
```

The installer validates the archive before replacing binaries and installs the Core+Guard pair. It installs missing prerequisites on supported apt or dnf systems. See the [installation guide](docs/INSTALL.md) for source options, prerequisites, and recovery details. On a host that still runs the removed proxy plane, the installer stops, disables and deletes its unit, binary and state.

On first install, read the generated administrator credentials on the VM.

```bash
sudo cat /root/hydra-install-credentials.json
```

From your workstation, open an SSH tunnel. Replace `user@your-vm` with your SSH login.

```bash
ssh -N -L 8080:127.0.0.1:8080 user@your-vm
```

Open **https://localhost:8080** and log in. A fresh install uses a self-signed localhost certificate. Follow the [configuration guide](docs/CONFIGURATION.md) to connect your first service, check captured traffic, and set up filters and retention.

## Maintain an installation

| Installed item | Purpose or location |
| --- | --- |
| `hydra-core.service` | Runs the HTTPS console and API on `127.0.0.1:8080` under the `hydra-core` account. |
| `hydra-guard.service` | Runs Guard as root for kernel capture and Inline enforcement. |
| Binaries and unit files | `/usr/local/bin/hydra-{core,guard}` and `/etc/systemd/system/hydra-{core,guard}.service`. |
| Core state | SQLite, the signing key, and other private files under `/var/lib/hydra-core/`. |
| Guard state | Bounded spool and the last applied configuration under `/var/lib/hydra-guard/`. |
| Configuration | `/etc/hydra/guard.toml`, `/etc/hydra/core-settings/operations.json`, and TLS files under `/etc/hydra/`. |
| Local control socket | `/run/hydra-guard/guard.sock`. The installer creates a `hydra-control` group for socket access. |
| Python runtime tooling | The installer reuses an available `uv` or installs its pinned version to `/usr/local/bin/uv` by default. It is not a systemd service. |

Check unit health and follow logs from the VM.

```bash
sudo systemctl status hydra-core hydra-guard
sudo journalctl -u hydra-core -u hydra-guard -f
```

Use the console to change service scopes, rules, and retention. When `flag_pattern` is omitted in Core's operations config, the ForcAD `[A-Z0-9]{31}=` pattern highlights traffic. Set a custom pattern for a different format or set it to `null` to disable these markers.

For a standard installation, rerun the installer with the new verified archive to upgrade. It preserves existing users, settings, certificates, and systemd units, and removes any leftover proxy unit/binary/state from pre-removal installations. It backs up the existing database and installation files under `/var/backups/hydra/`, checks both services and the console, and restores the prior installation if the health check fails. For full recovery, also back up the private Core and Guard state directories and `/etc/hydra/` with ownership and permissions intact. Stop Core before taking file copies of its state, including SQLite sidecar files. Use the deployment procedure for your installation if you customized Core's paths.

## Build from source

Development requires Linux, the pinned Rust and Bun versions, Node 22.18 or later, a native linker, and `protoc`. Build the frontend before Cargo so Core can embed the console.
