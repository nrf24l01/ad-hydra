# Farm host-only execution + Python launcher selector — design

Date: 2026-12-11. Status: approved by product owner.

## Intent and why

Fresh-VM deployments must not depend on bwrap/cgroup sandbox provisioning.
Farm exploitation runs as ordinary host child processes of Core's OS user
(the previously "host" mode). The sandbox execution mode is removed. Python
exploits can run under **uv** (dependency resolution from the registry) or
**system python** (dependencies pre-installed by Core into a persistent
PYTHONPATH directory), selected by one global setting.

This is a product amendment to SPEC.md's 2026-10-17 farm note ("retain
sandbox mode as an alternative") — recorded in SPEC.md and DECISIONS.md.

## Goals

- Host execution is the only execution mode.
- Global `python_runtime` selector: `uv` (default) or `system`.
- `system` launcher supports the same `python_packages` manifest field via
  a persistent pip `--target` directory (`pylibs/` under `work_dir`),
  installed by a bounded Core child when the package list changes.
- Existing `operations.json` files containing `execution_mode` / `sandbox`
  keep parsing (accepted-and-ignored, dropped on next save).
- Flag submitter uses the same runtime; `system` + packages is validated.

## Non-goals / anti-goals

- No per-exploit launcher override.
- No per-run pip installs (too slow mid-round).
- No changes to run semantics, flag capture, Proxy or Guard.

## Approaches considered

- **Per-exploit launcher** — most flexible, extra manifest field + UI; rejected
  (owner chose global).
- **Persistent PYTHONPATH dir (chosen)** — pip `--target` into a shared dir,
  `PYTHONPATH` injected per run; instant start, survives restarts; needs pip
  present (explicit error if missing, same class as missing uv).
- **Persistent venv** — cleaner isolation, harder recovery; rejected.
- **Sandbox removal depth** — owner chose full removal with compat parsing of
  old fields over a hard config break or deprecation-only.

## Config surface (after)

```json
{
  "host_runtime": {
    "uv": "/usr/bin/uv",
    "python_runtime": "uv" | "system",
    "system_python": "/usr/bin/python3",
    "work_dir": "/var/lib/hydra-core/farm-host"
  }
}
```

- `execution_mode` / `sandbox`: parse-and-ignore, never re-saved.
- Host is the only mode; the "host requires host_runtime" gate disappears;
  `host_runtime` is required for farm/submitter execution.

## Execution behavior

- `uv` branch: unchanged (`uv run --no-project --with … python -u exploit.py HOST PORT`).
- `system` branch: `system_python -u exploit.py HOST PORT` with
  `PYTHONPATH=<work_dir>/pylibs`; same env vars, timeouts, kill-group.
- Package install (`system`): on first use or when the effective package list
  changes, run `<system_python> -m pip install --target <work_dir>/pylibs …`
  as a bounded child (same timeout/cancel handling as a run). Missing pip is
  a clear configuration error.
- Manifest `memory_mib` / `cpu_percent` fields stay in the schema (validated,
  unused) because stored DB rows contain them.

## Removals

- `infrastructure/sandbox/` module and its tests; `SandboxSettings`; sandbox
  wiring in `app.rs`, farm service, and e2e fixtures; sandbox UI copy.

## UI / contracts

- Settings page: mode toggle removed; launcher selector added; packages field
  notes the launcher. OpenAPI snapshot regenerated (`contracts/openapi.yaml`).

## Docs / governance

- Dated amendment in `SPEC.md`; entry in `DECISIONS.md`; `docs/farm.md`
  rewritten for host-only config; verification commands updated.

## Verification

`cargo test -p hydra-core --lib`, `cargo clippy -p hydra-core --all-targets -- -D warnings`,
`cd frontend && bun test && bun run build`, e2e `farm_host.py` and
`python_submitter.py` fixture updates, `scripts/check-contracts.sh`.
Runtime/network evidence stays deferred to the team1 VM (standing
restriction); local runtime tests report NOT RUN.
