# Install Hydra from a build

Use an x86_64 Linux machine running systemd (Debian/Ubuntu or a dnf-based distribution). Hydra runs as two services; Rust, Node and Docker are not needed on the machine.

The static Core and Guard builds target baseline x86-64, including **Common KVM
processor** (`kvm64`). They do not require SSSE3, SSE4.2, POPCNT or AVX.
The guest kernel still needs eBPF and TCX for capture (Linux 6.8 is a tested
example), plus nftables and NFQUEUE for Inline blocking. Changing the virtual
CPU model does not add missing kernel features.

Copy the single [install-hydra.sh](../scripts/install-hydra.sh) file onto the VM, then run:

```bash
sudo bash install-hydra.sh
```

No Git checkout, AWS CLI, Rust or Node is required. On supported apt/dnf systems, the script installs missing curl, Python 3, OpenSSL, CA certificates, nftables, bubblewrap, libseccomp and service-account tools automatically. curl 7.75 or newer is required for built-in AWS Signature V4.

Enter these values when prompted, one line at a time:

| Prompt | Value |
| --- | --- |
| Endpoint URL | Your HTTPS S3 API endpoint |
| Region | Your bucket region |
| Bucket | Your bucket name |
| Access key ID | Your read-capable S3 key ID |
| Secret access key | Your S3 secret |
| Session token | Press Enter for ordinary keys; supply a token for temporary credentials |

Access-key, secret and token prompts hide typed input. All S3 values are read from stdin; credentials are passed to curl through its stdin configuration, never command arguments or credential files. They are not stored in Hydra configuration, service units or installer logs. For automation, supply the same six newline-separated values from an existing secure stdin source; EOF after the fifth field also means no session token. Do not put credential literals into shell history or command arguments. Save the script first rather than piping its source into bash: stdin is needed for the S3 answers.

To download the complete public toolkit directly from the latest successful main build, run:

```bash
sudo bash install-hydra.sh --source github
```

The installer downloads the full Core and Guard archive from the latest public GitHub Release without a token. The release contains SHA-256 checksums and build commit metadata. Set `HYDRA_GITHUB_REPOSITORY=owner/name` for a fork (default `nrf24l01/ad-hydra`). Use `--source github-auth` to select an unexpired Actions artifact, which requires an Actions-read token. `--source s3` selects S3 explicitly; S3 remains the default.

curl downloads exactly `hydra-core` and `hydra-guard` using path-style signed HTTPS GET requests. The key needs read/GetObject access to those objects; CI's write-only publisher key will not work. No bucket-listing or write permissions are needed.

Before any installed files or services change, both downloads must pass SHA-256 checks against the `x-amz-meta-sha256` object metadata, have matching `x-amz-meta-commit` values, declare target `x86_64-unknown-linux-musl`, and contain x86_64 ELF binaries. If CI replaces one object while downloading, a mixed pair is rejected: rerun after publication finishes. Missing metadata, HTTP errors and redirects fail clearly. Each binary is limited to 64 MiB and each curl invocation to 300 seconds, with a process-level file-size bound for older curl versions too.

To download/verify without installing, run:

```bash
bash install-hydra.sh --download-only /tmp/hydra-verified
```

The output directory must not exist. It contains the two verified binaries plus locally generated `SHA256SUMS` and `BUILD.txt`; no S3 credentials are saved.

To review fresh defaults before installing, render both service units,
`operations.json` and `guard.toml` in a new directory without root or network:

```bash
HYDRA_CONFIG_CORE_UID=1234 bash install-hydra.sh --config-only ./hydra-preview
```

`1234` is an example for review. The installer uses the actual `hydra-core`
account ID. Existing files are preserved, so use a new directory to compare
defaults when upgrading.

For offline installation, download the `hydra-linux-x86_64-musl-<commit SHA>` artifact from a successful `Rust verification` run in the repository's Actions tab. Pass its ZIP directly, or extract the contained `hydra-linux-x86_64-musl.tar.gz` and pass that:

```bash
sudo bash install-hydra.sh --archive /path/to/actions-artifact.zip
# or
sudo bash install-hydra.sh --archive /path/to/hydra-linux-x86_64-musl.tar.gz
```

The public release contains the static x86_64 Linux binaries and SHA256 checksums. `--source github-auth` downloads the Actions ZIP and requires a token. For noninteractive authenticated downloads, `HYDRA_GITHUB_TOKEN`, `GH_TOKEN` or `GITHUB_TOKEN` can provide it. `HYDRA_ARCHIVE_SHA256` optionally pins an offline archive. `HYDRA_DOWNLOAD_URL` remains a legacy HTTPS index override.

## Installer output and download errors

Installer status and error messages use ANSI colors when output is attached to a terminal with a usable `TERM`. Redirected output remains plain text. Set `NO_COLOR=1` to disable color.

A public GitHub install downloads the newest versioned release. Pass `--version vX.Y.Z` to install a chosen release instead; the installer refuses when the server returns a different version. HTTP 404 means no release with the Linux archive is available. Check the repository's Actions page for the build result. Authenticated workflow artifacts use `--source github-auth`.

## Run Core for Farm only

Add `--mode farm` to install Core in Farm-only mode:

```bash
sudo bash install-hydra.sh --source github --version v0.2.0 --mode farm
```

Core then serves Farm, flags, flag submission and settings, and does not start traffic capture, filters, mirroring or a Guard connection. Guard is still installed and verified, but its unit is neither enabled nor started. To switch an existing installation between modes, edit `--mode` in `/etc/systemd/system/hydra-core.service` and restart `hydra-core`; the database and login are the same in both modes. Never run two Core processes on one database.

If `sudo` prints `unable to resolve host`, check that the VM's hostname resolves locally. On Debian/Ubuntu, `/etc/hostname` and an appropriate hostname entry in `/etc/hosts` should agree. This warning is separate from a GitHub download error.

## Open the console

The installer creates private state, service users, a localhost TLS certificate, systemd units, and a random initial account through Hydra's CLI. Read its credentials as root:

```bash
sudo cat /root/hydra-install-credentials.json
```

From your workstation, forward the console port and open **http://localhost:14488**:

```bash
ssh -L 14488:127.0.0.1:14488 root@YOUR_MACHINE
```

Accept the generated certificate for your own machine. Configure Services with each listener/upstream pair, choose its decoder and enable it. Configure authorized Farm teams explicitly. Competition service applications are installed separately; this script installs Hydra itself. Swagger is at `/docs/`.

Python execution uses pinned `uv` (installed if absent). Exploits run as host child processes; choose the Python launcher (`uv` or system python) in Settings. No submission destination is preconfigured. The default flag pattern is ForcAD's `[A-Z0-9]{31}=`; configure another pattern when the competition differs.

## Upgrade and recovery

Running the same command again upgrades binaries while preserving existing users, database, certificates, settings, service units and their drop-ins, and removes a leftover proxy unit/binary/state from pre-removal installations. Existing accounts are never reset; the initial credential file is only created when the database has no users. Use your existing credentials after an upgrade.

Compare older `/etc/hydra/guard.toml` files with a fresh preview. Check for
an old `preview_bytes` override, an object digest pinned to another release,
and missing `[capture.python]` or `[inline]` settings. See
[Python filter setup](CONFIGURATION.md) before enabling Python rules.

The installer stops Core before taking a consistent SQLite backup, then verifies both services and the HTTP console. Failed installation restores the prior binaries, configuration and database and restarts services that were previously running. Backups are root-private under `/var/backups/hydra/`; retain or remove old backups according to your recovery needs. Newly installed OS packages, service users and directories remain after rollback.

Standard paths are `/etc/hydra/`, `/var/lib/hydra-core/`, `/var/lib/hydra-guard/` and `/usr/local/bin/hydra-{core,guard}`. Existing deployments with custom Core database, key or operations paths must use their normal deployment procedure. This script does not overwrite custom unit files. Console access stays on loopback. Reinstalling on a host that still runs the removed proxy plane stops, disables and deletes its unit, binary and state.

### Single plane (2026-12-12)

The proxy data plane is removed product-wide; Core + Guard is the only supported pair. The startup migration deletes stored proxy-backed (and backend-absent) service documents with an audit entry each and rewrites the surviving guard services into the strict shape; `backend` is required from then on. A `strict_response` mode is still refused explicitly.

Before downgrading to a Core build from before this change, restore a coherent pre-upgrade Core database and configuration backup: an older Core cannot deserialize the narrowed service documents. Never delete rows or tables in SQLite by hand.


See [service backends and downgrade safety](service-backends.md) for the applied-state, registry and backup details.
