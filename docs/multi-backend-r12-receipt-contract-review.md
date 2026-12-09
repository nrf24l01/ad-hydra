# r12 receipt-contract fix — focused code review (post attempt 3)

Date: 2026-12-03. Read-only: source at the pins below, pure file IO, plus one
independent run of the new 10-test real chain. No Hydra, harness, fixture,
network, SSH, cgroup write, Cargo or build.

| File | SHA-256 |
|---|---|
| `run_gate.py` | `5cf4cca9e00fc12255c550f6b595dad651e3fef42dab70535eed485ba16d523f` |
| `verify.py` | `a72f7fdd5a0121ec9ea8e4dd677f3f6d32c3851a28e896aaeb40b485e4f2198c` |
| `lib_common.py` | `6ce8a0f300e7302861ba…` |
| `RUNBOOK.md` | `687906bd174f6cd67ae4…` |
| `stage.py` / `cgroup_exec.py` / `lab_launch.py` | `7feb27c2…` / `67a9f306…` / `2100ae2c…` (unchanged) |
| `bundle-sha256.json` (29) | `102892986d3ebd8b2519023cfdafd8b5b5b22632b7ef54e609a6f3f6003ffbef` |
| `transfer-manifest.json` (19) | `1fb6887c41d270436ea3932ea2fbcd9bf79392210e8456e98a113ae8abdcd419` |

All 29 bundle entries and all 19 transfer entries re-hash clean on disk.

**Verdict: APPROVE the receipt chain at `run_gate.py` `5cf4cca9…`. No blocker.**
The three attempt-3 defects are closed in the right place, and the fix matches the
shape the contract audit recommended, so the launcher and smoke stay byte-identical.

## What actually changed

`lib_common.object_digests(root, prov, source_dir)` now emits
`key -> {absolute path, sha256}` for a **finite set of eight** objects:
`artifact.manifest`, `artifact.binary.{core,proxy}` (strict `<artifact>/bin/<name>`,
no tree search), `artifact.archive`, `artifact.stamp`, plus `staged.binary.{core,proxy}`
and `staged.stamp` under `<source>/target/release`. `verify.py:149-158` resolves
both roots and records `checks.artifact.paths{artifact_root, source_root}`.
`read_verify_receipt` now returns `objects`, `artifact_root`, `source_root`
top-level, and `verify_staged_objects(receipt)` takes only the receipt — no root
argument, so the guess is gone rather than moved.

The consumer checks, in order: `checks.objects` non-empty → both roots absolute,
symlink-free, real dirs, **and different** → `artifact_root/provenance.json`
hashes to the external pin (so the root is *bound*, not merely declared) → every
object absolute, no `..`, not a symlink, and contained in one of the two roots →
re-hash. `run_gate.py:962-975` runs this **before** the first `--help`.

Containment is checked on `resolve()`, i.e. after every component is resolved, so
a symlinked *intermediate* directory that escapes is caught even though only the
final component is tested with `is_symlink()`. That is stronger than per-component
checking and worth keeping.

## Independently reproduced

`python3 -m unittest tests.test_receipt_chain -v` → **10 tests, OK** (0.83 s), real
`stage.py` → real `verify.py --json-out` → real `read_verify_receipt` →
`verify_staged_objects` → actual `run_gate.main()`, with only hostname, cgroup
files and `run_managed` substituted. The first recorded boundary call is
`startup-hydra-core` against the real binary, so the chain reaches the app
boundary rather than stopping at a helper.

The two mutation negatives behaved exactly as required, both **before** the
boundary:

```
artifact.binary.hydra-core: 7fa5689b4b87 != 8ad3b2f7943a   (artifact copy tampered)
staged.binary.hydra-core:   7fa5689b4b87 != 8ad3b2f7943a   (executed copy tampered)
```

That closes the executed-bytes TOCTOU I flagged as "covered only by the harness":
the gate now refuses before `--help` on its own evidence.

`test_receipt_carries_path_and_digest_for_every_object` pins the **exact** eight-key
set, and `test_receipt_declares_both_roots` pins both roots — so the "finite allowed
set" property is asserted, not assumed.

## Remaining chain, re-verified against the real producers

* **Launcher → gate argv.** `test_launcher_gate_argv_parses_in_run_gate` strips the
  interpreter and feeds the launcher's real gate argv through the gate's own flag
  set; no unknown flag. `--artifact-root` was deliberately **not** added, so
  `lab_launch.py` `2100ae2c…`, its manifest and the smoke closure are untouched.
* **stage → harness.** `stage.py:216-220` still copies to `<run>/target/release/`;
  the harness derives `ROOT = parents[2]` (`visible_traffic.py:55`) so
  `binary_path` is the same directory. Unchanged file, unchanged contract.
* **Stamp.** `staged.stamp` is now hashed explicitly, so the file the harness reads
  (`load_build_stamp`) is covered by the gate's re-hash as well as by `verify.py`.
* **Env.** `configure_env` (`:592-600`) still sets `HYDRA_CONSUMER_PROBE=1`, strips
  the tracer var and adds the `hydra_core::app=info` target; the harness spawns
  Core/Proxy without `env=` (`harness:1355-1362`), so both inherit it.
* **Step argv.** Both steps now use `sys.executable` (`:1043`, `:1051`) — the minor
  I raised is fixed; flags are unchanged and still exist in
  `visible_traffic:1645-1677`; `--output` parents are created by `write_report`.
* **Fixture attribution.** Gate report carries `workdir` (`visible_traffic:1546`);
  `--preflight-only` (`:1724-1740`) does not, so that step reports
  `{"source": "none"}` and the fixture is still retained. Honest, documented.

## Closure 19 vs 17

Added: `tests/test_receipt_chain.py` and `tests/tmproot.py`. Neither is imported by
runtime code — `run_gate` runs `tests/performance/visible_traffic.py` from the
**source** root, not from the operator closure. They are the tests that prove this
chain, and `tmproot.pick()` only chooses a temp root by probing an allocation
(the `/tmp/opencode` tmpfs quota is not visible to `statvfs`). No private data, no
fixtures, no DB. Shipping them is harmless; they cannot block a run. Nothing
required is missing.

## Non-blocking notes

1. The consumer requires objects to be **non-empty and well-formed**, but not the
   exact eight-key set; a hand-forged receipt that omits `staged.binary.hydra-proxy`
   would not be caught by the consumer (it is caught by `verify.py`'s own binary
   check, which drives the verdict). Asserting the expected key set inside
   `verify_staged_objects` would close that cheaply. Threat model is operator
   error, not an attacker with write access to the run root, so this is hardening.
2. `staged.stamp` duplicates `verify.py`'s `stamp.present` check. Harmless
   redundancy at a different layer; no action.

## Decision

**APPROVE `run_gate.py` `5cf4cca9…` with `verify.py` `a72f7fdd…`, `lib_common.py`
`6ce8a0f3…`, `RUNBOOK.md` `687906bd…`, bundle `102892986…` and transfer
`1fb6887c…`.** The kernel/wrapper proof from attempt 2 still holds and must not be
repeated. One corrected gate attempt is authorised once the 19-entry closure is
frozen and mirrored; `--root` = source tree, `--bundle` = operator closure, receipt
at `<root>/verify.json`, both external pins unchanged.

Gate 3 remains r11 **FAIL 36.488 s**; artifact handoff `d6b67242…` and source
`4328b715…` unchanged.
