# Guard load-only probe — run-2 verifier-log diagnosis & logging-only revision

> **Current artifact is v4** (`guard-load-only-v4-6c1d94da3b30`,
> `6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2`, 967 560 B, GLIBC 2.34).
> It differs from v3 only in the compiled approved-object pin, refreshed to the review-#5 object
> `013e95e4…`; it also adds the executable old-object-refusal test. v3 pinned `ff02c40c…`, which was
> valid for run 4 but is **superseded, not verifier-rejected**. Everything below documents the
> **historical** v2 logging revision and the rejected `56585906…` object; it is preserved unchanged
> as evidence, not as the current pin.

**Status:** test-tool **logging-only** revision built and statically inspected; **not executed** (no
BPF syscall). No production binary/object/source/tar changed. The kernel verifier rejection of
`56585906…` on 6.8 is a **real** finding whose fatal reason is **not yet captured** — this revision
makes the helper able to capture it on the next operator run.

## Run-2 fact (from `docs/team1-guard-runtime-run2.md`)

On `6.8.0-149-generic`, the Aya loader created all **4 maps** (`maps_created=4`, obj `56585906…`), but
both programs failed `BPF_PROG_LOAD` with **EACCES** (os error 13). Each captured verifier log was
**8,205 bytes ending in the kernel's `[truncated]` marker**, so the fatal verdict line never
appeared. Deterministic and reproducible from a native pinned SSH shell with no netns — a genuine
kernel verifier rejection, not a capability problem (same process created the maps).

## Root cause of the *missing* reason (Phase 1–3, actual source)

The helper requested `VerifierLogLevel::VERBOSE | VerifierLogLevel::STATS`
(`src/backend.rs`). Aya maps bits directly to the kernel `log_level` (`bpf_load_program`: `u.log_level
= verifier_log_level.bits()`), and:

| flag | bits | kernel effect |
|---|---|---|
| `DEBUG` | 1 | basic verifier log (the rejection reason) |
| `VERBOSE` | 2\|1 = **3** | per-instruction verbose **state dump** |
| `STATS` | 4 | verifier statistics |

`VERBOSE | STATS` = **7** → maximal verbosity. The kernel writes its log into a fixed buffer; when
the reserved output overflows it writes what fits **plus a `[truncated]` suffix** and returns the
error. At level 7 the per-instruction state dump fills the buffer (~8 KiB) **before** the final fatal
line, so the reason is lost. Aya's `retry_with_verifier_logs(10, …)` grows the buffer **only when the
error is `ENOSPC`**; an `EACCES` return stops after the single 10 KiB attempt — so more retries would
not have helped.

Two independent losses compounded: the kernel truncated at ~8.2 KiB (over-verbosity), and the helper
then kept the **first** 8 KiB of that (`bound()` truncated the head, dropping the tail where the
verdict lives).

## Fix (logging only; no object/kernel change)

1. **Log level `DEBUG` (basic, kernel `log_level` bit 1)** instead of `VERBOSE|STATS` (7). This drops
   the per-instruction state spam while keeping the verifier's rejection reason, so the fatal line
   fits in Aya's 10 KiB buffer. This is *not* disabling the log — it selects the supported
   non-instruction-verbose error mode.
2. **Tail-retained bounded error.** `bound(text, max)` now keeps the **last** `max` bytes (on a UTF-8
   char boundary) and prepends an explicit marker
   `[truncated <total> bytes; showing tail, limit <max>]`, so if a capture ever overflows the fatal
   line is still preserved with total-size metadata. Whole string is `<= max` (8 KiB,
   `MAX_VERIFIER_LOG_BYTES`) — no unbounded growth, no OOM.

Protocol unchanged: `program.error` is still `string | null`; `stage` stays `program_load` for a
verifier rejection; single JSON object on **stdout**, diagnostics on stderr. The driver parser
(`load_report.py`) is unaffected (it reads `stage`/`programs[].loaded`; `error` is informational).

## Tests (17 pure, mock backend; no `Ebpf::load`)

(v3 keeps these 17 and adds `approved_pin_is_the_reviewed_object_and_never_a_rejected_one`, a static
tripwire on the compile-time pin ⇒ **18 passed**. v4 adds
`superseded_approved_object_is_refused_before_any_load`, which is RED against the review-#4 pin and
GREEN after the refresh ⇒ **19 passed**.)

Existing 14 preserved (pin/sha/oversize/parse/map-create/program-missing/program-type/success/
second-program-failure/drop/JSON-keys/non-ELF) plus 3 new:
- `long_verifier_error_keeps_the_fatal_tail_and_total_size` — a >8 KiB log whose fatal verdict is the
  last line survives, with the `[truncated <n> bytes; showing tail…]` marker, bounded to the limit.
- `truncation_respects_utf8_char_boundaries_and_stays_bounded` — multi-byte chars at the cut do not
  split a codepoint; output `<= max`; fatal tail present.
- `short_error_is_unmodified` — short errors pass through byte-identical.

clippy `-D warnings` clean; `cargo fmt --check` clean.

## Artifact (new, versioned; old probe kept as historical)

- Current: `$HOME/.guard-build/artifact/capture-fixes-20261205/guard-load-only/guard-load-only-v4-6c1d94da3b30`
  (also copied to `…/capture-fixes-20261205/bin/guard-load-only` so the driver default resolves)
  sha256 `6c1d94da3b3063c3920d4726717e1944877d29f2b3c1612e3bda86e934eee1e2`, size **967 560 B**,
  `ELF 64-bit LSB pie x86-64`, stripped; NEEDED `libc.so.6`, `libgcc_s.so.1` only; **GLIBC_2.34**;
  arch `x86_64`. Compile-time pin `013e95e4…`. Source manifest:
  `source-manifest-v4-6c1d94da3b30.txt`.
- Historical: v3 `guard-load-only-v3-7e2214ba67c6`
  (`7e2214ba67c64e6744d2bd040f0b3199ab69b55ea44a848bcdaadc7d3895e7b4`, 967 064 B) pinned
  `ff02c40c…`, valid for run 4 and **superseded** (not rejected); v2
  `guard-load-only-v2-b4e56d970339` (`b4e56d97…`, 967 064 B) and v1 `a611d897…` (966 784 B) pin
  the rejected `56585906…` object. None may be used for a new run.
- Source manifest: `source-manifest-v2-b4e56d970339.txt` (historical v2: toolchain + per-file sha256
  + the log-level decision). Toolchain `rustc 1.100.0 (0ef1bc386)` — pinned 1.99 not enforced here,
  disclosed.

## Fixtures re-validated

The 6 protocol fixtures (`fixtures/report-*.json`) were regenerated (mock backend) and each evaluated
through the **actual** `load_report.py`: `report-ok`→verifier PASS; `report-program-load`→loader PASS
+ verifier FAIL; `report-object-load`/`map-create`/`program-missing`/`sha-mismatch`→loader FAIL,
verifier NOT RUN. Harness `test_load_report.py`: **16/16 pass**.

## Capture is still PENDING on the VM (no speculative kernel fix)

The kernel verifier's **actual fatal reason** for `56585906…` on 6.8 is still unknown — this revision
only makes it capturable. Next: parent review of this logging-only delta, then an operator-authorized
**bounded verifier-only** re-run (`--phase crash` unchanged) to capture the fatal line before any
capture/TCX work. No object rewrite, no production Guard change, no speculative kernel fix.

## NOT RUN

Actual helper execution, `BPF_PROG_LOAD`, map creation, TCX attach, capture, SIGKILL cleanup, VM run.
The helper binary was not executed here (not even `--help`). No SSH/VM/runtime/Git/subagents.
