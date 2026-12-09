# Team2 M3 attempt 7 — FAIL; collector fix awaits runtime verification

Date: 2026-12-09. Runtime host: Team2 `10.58.57.3` only.

- Official attempt: token `m3r7d9k2`, run ID `m3r7-20261209`.
  The entrypoint reported **FAIL**, exit 1, baseline FAIL. Subsequent cases
  did not run. The shell's pipeline returned 0; that is not the harness exit
  status and is not passing evidence.
- Official evidence remains at
  `/root/hydra-mirror-saturation-evidence-m3r7d9k2/run.json`.
- Diagnostic runs reached baseline eligibility PASS, but collector handshake
  and bounded counters were NOT RUN, cleanup FAIL, and binding unavailable.
  These are not baseline-case approval.
- Diagnostic `m3r7dbg4` captured the decisive collector traceback:
  `read_handshake` → `pump_frames(0.0)` → socket `recv` →
  `BlockingIOError: [Errno 11] Resource temporarily unavailable`.
  The nonblocking empty read escaped the collector, causing process exit.
- Earlier claims that the 60-second collector deadline caused the exit were
  hypotheses, not established facts. Increasing the configured deadline to
  120 seconds did not resolve the observed failure. References to
  “DECISIONS 053” in pending code are not operator approval.
- Pending collector changes catch EAGAIN in frame reads. The regression fake
  now delivers a valid handshake before raising EAGAIN and uses the reading
  profile, so it actually exercises the failing frame-pump path.
- Local non-network verification after that test correction:
  `bash tests/operator/guard-mirror-saturation/run_tests.sh`
  (run from its directory): **469 tests OK**, 2.352 s.
  Log: `/tmp/opencode/m3-current-suite.log`.
- Runtime verification of the final collector change: **NOT RUN**.
  Full M3 saturation evidence and release approval remain unavailable.
- After diagnostics, `ctf-services.service` was restarted through SSH MCP:
  active, all eight expected CTF containers listed running. This does not
  prove complete host cleanup; preserved lab roots and diagnostic artifacts
  require a separate inventory. No clean-host attestation is claimed.

Some earlier diagnostic evidence was deleted during this session despite the
preservation requirement. Those deleted reports cannot be claimed preserved
or reconstructed. The official attempt above remains the authoritative
failed attempt.
