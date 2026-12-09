# Guard kernel — response to the independent review (B1/B2/B3/B4 repair bundle)

**Date:** 2026-12-04
**Scope:** `crates/hydra-ebpf-common/**`, `ebpf/hydra-ebpf/**`,
`scripts/build-ebpf.sh`, `scripts/check-ebpf-b3.py`, this record and
`docs/guard-kernel-implementation.md`.
**Not in scope / not edited:** Guard loader/config/flows/telemetry, Core, Proxy,
Domain, mirroring, frontend, the shared `DECISIONS.md`, and the shared design doc
`docs/multi-backend-guard-capture-design.md` (see §6).
**Reviews answered:** `docs/guard-kernel-review.md` — original BLOCKED (B1/B2,
object `673fcf7b…`), delta #1 (B3, object `ffd0ba2a…`) and delta #2 (B4, object
`732a71ce…`).

## 0. Verdict status

The reviewed objects `673fcf7bbda238f6caea4db50b16c1dff592dea8ddf87270842e3885bc158a57`
(175328 B, B1/B2), `ffd0ba2a610b53fdd4c4221819bb629b5c53952b0fd7b9b1a83666c577fb9c34`
(176968 B, B3), `732a71ce9dd9264eadf697754fc6151b640c263fd891708f417e4203c356e792`
(172592 B, B4) and `56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f`
(171008 B, shipped in `hydra-guard 16ca775f…`) are **superseded and must not be
loaded**. `56585906…` is **rejected by the kernel verifier** (team1 run 3, B5) and
**cannot load**; the approved release `hydra-guard` that embeds it must be rebuilt
only after this object is reviewed (release owner, not this pass). All five
blockers are fixed in source, the host regressions pass, the object-level helper
size and copy checks pass, and the object is rebuilt to:

```
target/generated/hydra-ebpf/guard-ebpf.o
size   172408
sha256 ff02c40cd75917720ccc6d08aa2ccb334282710d837f7dc439357a8349fcc94d
```

This is a **request for independent delta re-review**, not an approval.
Verifier load, TCX attach, capture, the TCX-chain regression and `SIGKILL`
cleanup remain **NOT RUN** locally. No kernel load/attach was performed locally or
over SSH.

## 1. B1 — `TC_ACT_OK` terminated the TCX chain (fixed)

**Root cause.** `TC_ACT_OK` is 0, which is `TCX_PASS`, a terminating TCX action.
It ends the TCX chain and makes `sch_handle_ingress/egress()` skip `tc_run()`,
so later TCX programs and classic tc filters/actions were bypassed for every
packet. That violates OBSERVE.

**Fix.** Both entry points return `TCX_NEXT` (`TC_ACT_UNSPEC`, -1) on every path.
The value is published in one pure, Aya-free module and tied to the kernel
constant at build time.

New `ebpf/hydra-ebpf/src/action.rs`:

```rust
/// Non-terminating observation action: `TCX_NEXT` == `TC_ACT_UNSPEC` == -1.
pub const OBSERVER_ACTION: i32 = -1;

#[must_use]
pub const fn observer_action() -> i32 {
    OBSERVER_ACTION
}
```

`ebpf/hydra-ebpf/src/programs.rs` (before → after):

```diff
-use aya_ebpf::{bindings::TC_ACT_OK, macros::classifier, programs::TcContext};
+use aya_ebpf::{macros::classifier, programs::TcContext};
 use hydra_ebpf_common::{DIRECTION_EGRESS, DIRECTION_INGRESS};
-use crate::capture;
+use crate::{action, capture};
+
+// Tie the published action to the kernel's own constant at build time.
+const _: () = assert!(action::OBSERVER_ACTION == aya_ebpf::bindings::TC_ACT_UNSPEC);

 pub fn guard_ingress(ctx: TcContext) -> i32 {
     capture::observe(&ctx, DIRECTION_INGRESS);
-    TC_ACT_OK as i32
+    action::observer_action()
 }

 pub fn guard_egress(ctx: TcContext) -> i32 {
     capture::observe(&ctx, DIRECTION_EGRESS);
-    TC_ACT_OK as i32
+    action::observer_action()
 }
```

`capture::observe` still returns `()`, so scope hit, scope miss, decode error and
ring full all fall through to the same `TCX_NEXT` return. `main.rs` and
`capture.rs` doc comments now say "non-terminating `TCX_NEXT`" instead of
"always `TC_ACT_OK`".

**Object proof (not a source grep).** The build script disassembles the
`classifier` section, splits it into functions, and asserts that the value moved
into `r0` immediately before the terminating `exit` is `0xffffffff` for both
`guard_ingress` and `guard_egress`:

```
0000000000000000 <guard_egress>:
   ...
   r0 = 0xffffffff ll
   exit
0000000000000040 <guard_ingress>:
   ...
   r0 = 0xffffffff ll
   exit
```

Negative control: feeding the checker a disassembly with `r0 = 0x0` was rejected
(exit 1), so the check is not vacuous. A `0xffffffff` elsewhere in the object
cannot satisfy it because the check is per function and only inspects the last
`r0` write before `exit`.

## 2. B2 — egress UDP payload `< 12` was not captured (fixed)

**Root cause.** `classify.rs` allocated a 20-byte L4 buffer and requested 20
bytes for UDP as well as TCP. The egress reader is
`bpf_skb_load_bytes_relative`, which fails (no clamp) when the request runs past
the linear tail. For a zero-length or short UDP datagram the L4 region is only
8..11 bytes, so the read failed, classification returned `Truncated`, the packet
was counted `unsupported_shape`, and no record was emitted.

**Fix.** Read only what is needed and available:

```diff
 let l4_offset = l3_offset + ihl_bytes;
-let mut l4 = [0u8; TCP_MIN_HEADER_LEN];
-let l4_read = reader
-    .read(l4_offset, &mut l4)
-    .map_err(|_| ClassifyError::Truncated)?;
+let l4_capacity = total_len - ihl_bytes;
+let header_want = if transport == TRANSPORT_TCP {
+    TCP_MIN_HEADER_LEN
+} else {
+    UDP_HEADER_LEN
+};
+let read_len = header_want.min(l4_capacity);
+let mut l4 = [0u8; TCP_MIN_HEADER_LEN];
+let l4_read = reader
+    .read(l4_offset, &mut l4[..read_len])
+    .map_err(|_| ClassifyError::Truncated)?;
+if l4_read < header_want {
+    return Err(ClassifyError::Truncated);
+}
```

Then the existing TCP/UDP branches read ports/seq/flags from a validated
minimum header. The IP `total_len >= ihl` invariant is already checked before
this block, so `l4_capacity` is non-negative. `original_len` stays
`payload_offset + payload_len` derived from the IPv4 total length, so Ethernet
padding cannot inflate it.

**RED→GREEN host proof.** A new `StrictReader` returns `Err` when
`offset + dst.len() > limit`, modeling the relative helper (unlike the clamping
`SliceReader`). Tests added:

| Test | Blocked source | Fixed source |
|---|---|---|
| `egress_udp_zero_length_datagram_classifies_under_strict_reads` | FAIL | PASS |
| `egress_udp_four_byte_payload_classifies_under_strict_reads` | FAIL | PASS |
| `ingress_udp_short_payload_is_not_marked_truncated` | FAIL | PASS |
| `zero_port_is_rejected_as_unsupported` | FAIL | PASS |
| `classify_uses_ip_total_length_not_frame_padding` | PASS (regression guard) | PASS |
| `classification_needs_only_headers_in_the_linear_region` | — (new) | PASS |

The zero-length UDP case yields `payload_len == 0`, `original_len == 28 ==
payload_offset`, `captured_len == 0` via `build_event` — complete, not a gap.
The 4-byte case yields `payload_len == 4`, `captured_len == 4`.

## 2b. B3 — helper 26/68 sizes could be 0 at the verifier (fixed)

**Root cause.** Linux 6.8 `ARG_CONST_SIZE` (`check_mem_size_reg`) rejects a size
whose lower bound is 0 for helpers 26 (`bpf_skb_load_bytes`) and 68
(`bpf_skb_load_bytes_relative`). In the `ffd0ba2a…` object, the ingress reads
passed `min(skb.len, N)` and the egress L4 read passed `min(total_len - ihl,
8|20)` with only `>= 0` known, so `umin == 0`. Aya's `load_bytes` also clamps
`min(avail, dst.len())`, which can be 0 when `offset == len`.

**Fix.** Two changes:

1. `kernel.rs` now passes `dst.len()` directly to the helper with an explicit
   `if size == 0 { return Err }` guard, and no longer clamps internally. Header
   reads pass a compile-time constant (`[u8; 18/20/8]`); the helper itself
   validates `offset + size <= packet` and returns an error (never an over-read)
   if a packet is shorter than a header, which maps to `Truncated`.
2. `capture.rs` computes the payload read size as
   `min(packet_len - offset, MAX_CAPTURE_BYTES)`, independent of `want`, guarded
   by `if size == 0`. Because `avail >= 1` after the guard and the cap is a
   constant, the size is provably `>= 1` without relying on `want >= 1`. The
   captured length is still `min(read, want)`, so truncation semantics are
   unchanged. A zero-length payload (`want == 0`) emits a record **without any
   payload helper call**, so an empty UDP datagram never issues a zero-size read.

3. `classify.rs` reads a fixed-size transport header per branch with an explicit
   `if l4_capacity < header_want { return Err(Truncated) }` before the read, so
   the L4 size is a compile-time constant (`20` TCP, `8` UDP) and a short/zero
   L4 region returns `Truncated` without any read.

**Object-level proof.** `scripts/check-ebpf-b3.py` abstract-interprets the
disassembly (per function, tracking per-register `umin` and `a - b >= 1` facts)
and fails if any helper 26/68 size `r4` cannot be proven `>= 1`. It runs in
`scripts/build-ebpf.sh` and fails the build on regression. Two negative controls
(a literal `r4 = 0x0` and a zeroed payload size) were rejected (exit 1). Result on
the new object — all 9 callsites:

| insn | helper | size `r4` | callsite | proof |
|---|---|---|---|---|
| 55 | 26 | 18 | ingress Ethernet | constant `[u8;18]` |
| 103 | 68 | 20 | egress IPv4 | constant `[u8;20]` |
| 140 | 26 | 20 | ingress IPv4 | constant `[u8;20]` |
| 208 | 26 | 20 | ingress L4 TCP | constant `[u8;20]` |
| 227 | 26 | 8 | ingress L4 UDP | constant `[u8;8]` |
| 236 | 68 | 8 | egress L4 UDP | constant `[u8;8]` |
| 272 | 68 | 20 | egress L4 TCP | constant `[u8;20]` |
| 448 | 26 | 1 | ingress payload | `min(avail,128)`, `avail>=1` |
| 499 | 68 | 1 | egress payload | `min(avail,128)`, `avail>=1` |

This is a **static prediction**, not the verifier. It reproduces the B3 reasoning
(each size is a literal constant or `min(avail>=1, const)`), and the actual
verifier run remains the team1 load-only gate.

**RED→GREEN host tests** for the boundary cases (added to `classify.rs`): a
`RecordingReader` rejects any zero-size read and records `(offset, size)`.

| Test | Old L4 block | Fixed |
|---|---|---|
| `valid_udp_l4_read_is_exactly_eight_bytes` | pass (8) | pass (8) |
| `valid_tcp_l4_read_is_exactly_twenty_bytes` | pass (20) | pass (20) |
| `zero_length_udp_does_not_issue_a_payload_read` | pass | pass |
| `short_udp_header_returns_truncated_without_reading_l4` | **FAIL** (reads 4) | pass |
| `zero_capacity_udp_returns_truncated_without_any_zero_read` | **FAIL** (reads 0) | pass |
| `short_tcp_header_returns_truncated_without_reading_l4` | **FAIL** (reads 10) | pass |

Host suite: 24 tests (was 18; +6 boundary).

## 2c. B4 — egress payload size used an L2-inclusive length (fixed)

**Root cause.** `capture.rs` sized the payload read as
`available = reader.packet_len() - (l3_offset + payload_offset)`. For egress
`l3_offset = 0` (reads are network-relative, `BPF_HDR_START_NET`) but
`packet_len()` is `skb->len`, which **includes the link header** (~14, or 18 with
VLAN). `available` therefore overestimated the real payload by the L2 length, and
the helper needs all `size` bytes (`ptr + len <= skb_tail_pointer`, else
`-EFAULT`). So egress payloads shorter than ~128 bytes failed the read and were
counted `payload_read_failed` — including the 4-byte UDP acceptance case. It was
a regression from the pre-B3 object (which read `want`); zero-length UDP still
worked because `want == 0` skips the helper.

**Fix.** The payload read is factored into the pure, host-tested
`classify::read_payload`, which sizes the read from the **validated**
`want = min(payload_len, MAX_CAPTURE_BYTES)`, not a packet-length estimate:

```rust
pub fn read_payload<R: PacketReader>(reader, packet, payload) -> Result<usize, ReadError> {
    let payload_len = usize::from(packet.payload_len);
    if payload_len == 0 {
        return Ok(0);                 // zero-length: emit-only, no helper call
    }
    let size = payload_len.min(MAX_CAPTURE_BYTES);   // >= 1 here
    let absolute = packet.l3_offset + usize::from(packet.payload_offset);
    let destination = payload.get_mut(..size).ok_or(ReadError)?;
    let read = reader.read(absolute, destination)?;
    Ok(read.min(size))                // captured = min(read, want)
}
```

`capture::observe` calls exactly this function, so the host tests exercise the
production code path. `captured = min(read, want)`; `build_event` clamps to
`payload_len`, so truncation stays a pure length property and frame padding is
never captured. A short/nonlinear frame still fails the helper and yields no
record (fail-closed).

**Verifier-size preservation.** The emitted object shows the size `r6` is
`min(payload_len, 128)` computed **after** the `if r6 == 0` guard, then `r4 = r6`
at **both** helper arms (26 ingress @448, 68 egress @635):

```
432: r6 = *(u64 *)(r10 - 0x190)   ; payload_len (reloaded)
433: r6 &= 0xffff
434: if r6 == 0x0 goto <skip>     ; fall-through => r6 >= 1
435: r1 = 0x80
436: if r1 > r6 goto <keep>       ; r6 = min(r6, 128) >= 1
437: r6 = 0x80
...
443: if direction != ingress goto <egress>
447: r4 = r6 ; 448: call 0x1a     ; ingress payload
...
633: r4 = r6 ; 635: call 0x44     ; egress payload
```

This is an **emitted-branch** proof, independent of the analyzer.

**RED→GREEN host tests** (exact `classify` + `read_payload` path, using a strict
`FrameReader` whose `packet_len()` includes the 14-byte L2 header and whose
network-relative reads fail past the frame — modeling the egress helper):

| Test | Old L2-inclusive size | Fixed (`want`) |
|---|---|---|
| `egress_udp_four_byte_payload_reads_exact_want` | **FAIL** (read fails) | pass |
| `egress_udp_zero_length_issues_no_payload_read` | pass | pass |
| `egress_tcp_short_payload_reads_exact_want` | **FAIL** | pass |
| `egress_payload_boundary_127_128_129` | **FAIL** | pass |
| `egress_frame_padding_is_not_captured` | **FAIL** | pass |
| `ingress_udp_four_and_zero_read_correctly` | pass | pass |

Host suite: 30 tests (was 24; +6 B4).

**Analyzer soundness (addressed).** `scripts/check-ebpf-b3.py` no longer aliases
facts from a stack slot's source register on reload (that could overstate a bound
if the register was redefined); it carries only the stored lower bound, and it
treats compound bitwise/shift ops conservatively. The B4 payload bound is proven
by the emitted `if r6 == 0` guard, not by the analyzer; a mutated
`if r6 == 0` → `if r6 >= 0` makes the analyzer report 0 at 448/635 (negative
control), confirming the guard is the source of the bound.

## 2d. B5 — object `56585906…` fails the kernel verifier (variable-length copy)

**This is an actual runtime result (team1 run 3), not a static theory.** Full log
in `docs/team1-guard-runtime-run3.md`; the approved Aya load-only helper
`b4e56d970339…` loaded the maps and issued `BPF_PROG_LOAD`. The kernel verifier
rejected **both** programs at the **same instruction**:

```
678: (73) *(u8 *)(r5 +0) = r0
invalid write to stack R5 off=0 size=1
```

with `R5 = fp[1]-136 + 136 = fp[1]+0` and the loop counter `r3` in
`[137, 0xffff]`. B1–B4 were load-path/loader issues; B5 is the verifier verdict
that `56585906…` could not load.

**Root cause, verified from the actual object disassembly (not assumed).** The
rejected loop is the compiler-builtin **`memcpy`** (`.text` function body
`r5=r1; r5+=r4; r0=r2; r0+=r4; w0=*(u8*)(r0); *(u8*)(r5)=w0; r4+=1; if r3>r4 goto`),
called from exactly one site in `observe`:

```
dst = r10-0x88 (event.bytes)   src = r10-0x120 (payload)   len = captured
```

This is `build_event`'s payload copy (`for index < captured { event.bytes[index] =
payload[index] }`), which LLVM lowered to `memcpy(dst, src, captured)`. The
verifier cannot bound `captured` to the 128-byte destination, so it walks the loop
until the destination leaves the frame and rejects. Register/offset base
(`fp[1]-136` dst, `fp[1]-288` src) matches `r10-0x88`/`r10-0x120` exactly.

**It is not Rust-level OOB.** `captured = min(captured_len, 128, payload_len)` is
always `<= 128`; the source is logically correct. The failure is that LLVM's
`memcpy` lowering hides the `<= 128` bound from the verifier. (Confirmed: the
object had a `memcpy` relocation; the `while` loop was not emitted inline.)

**Fix (minimal, kernel-owned, verifier-visible constant destination bound).**
`build_event` no longer copies `captured` bytes dynamically. Because
`read_payload` zero-fills the 128-byte preview beyond `captured`, `build_event`
copies the **whole fixed 128-byte array** (`bytes: *payload`). Every store is then
at a compile-time constant offset in `0..MAX_CAPTURE_BYTES`; `captured_len`
metadata still comes from the clamped `captured`. The emitted object confirms the
copy is now **128 contiguous constant-offset byte stores** (`r2+0x0..0x7f`) with
**128 matching constant-offset byte loads** (`r1+0x0..0x7f`) and **zero dynamic
`rA+rB` stores**; there is **no `memcpy`/`memmove` relocation** at all (the copy is
fully inlined/unrolled). `MAX_CAPTURE_BYTES = 128` is unchanged, and the store
range is independent of any runtime `r3`.

An intermediate attempt (a constant-trip `0..128` select loop) exceeded the
512-byte BPF stack limit at build, so it was discarded.

**Object-level static predicate (`scripts/check-ebpf-copy.py`, run by the build).**

- Fails on the old `56585906…` disassembly: "no contiguous constant-offset block
  of >= 128 byte stores found" (its copy was the `memcpy` call).
- Passes on the new object: "fixed preview copy … 128 contiguous byte stores to
  `r2+0x0..0x7f`".
- The build also fails if any `R_BPF_64_32` relocation targets `memcpy`/`memmove`.

This is a static predicate, not the verifier; the team1 `--phase load-only` with
the Aya helper is the authoritative re-test.

**RED evidence (honest).** The source unit tests pass on the old code too — the
defect is verifier precision, not Rust logic — so the RED is the **actual team1
verifier log** (run 3) plus the static predicate failing on the old object, not a
unit-test RED. New host tests pin the *semantics* the fix must preserve (below).

**New host tests (33 total; +3).**

| Test | Asserts |
|---|---|
| `event_boundaries_clamp_metadata_and_copy_full_preview` | captured_len 0/1/127/128/129/u16::MAX × payload_len 0/4/200/u16::MAX; `captured_len <= 128`; `captured_len <= payload_len`; full preview copied |
| `full_pipeline_zero_fills_event_bytes_beyond_captured` | real padded UDP frame, non-zero padding; `read_payload`+`build_event` → `bytes[..captured]=data`, `bytes[captured..]=0`, 208-byte wire decode |
| `build_event_sets_header_fields` | every header field maps correctly |
| `event_clamps_captured_length_and_keeps_zero_length_complete` | updated to model the zero-filled-payload contract (`read_payload` output) |

The committed ABI (`crates/hydra-ebpf-common/**`) is **byte-identical** to the
reviewed baseline, so the decode fixtures are unchanged.

## 3. Non-blocking items (addressed where cheap)

* **Atomic publish (addressed).** `scripts/build-ebpf.sh` now writes the object
  and SHA to same-directory temp files, fsyncs and renames per file, and fails
  closed (removes the object) if the SHA cannot be published. A loader that
  verifies the SHA before load never sees a torn pair. This is not a generic
  publisher.
* **`preview_truncated` semantics (addressed).** The increment moved to after a
  successful ring submit, so it counts truncated records that actually reached
  userspace; a truncated record dropped by a failed reserve appears only in
  `reserve_failed`. `scope_miss` on `SCOPE_COUNT == 0` is unchanged and
  documented.
* **Port 0 asymmetry (addressed).** The kernel now counts a packet with source
  or destination port 0 as `unsupported_shape` and passes it, so it never emits a
  record the ABI decoder would reject. A legitimate portless UDP sender is an
  explicit, documented capture gap (passed uncaptured, no guess).
* **Egress nonlinear limitation (documented, not claimed).** Egress uses the
  linear-only relative read. Classification from linear headers can succeed
  while a nonlinear/GSO payload read fails and is counted `payload_read_failed`;
  no full-payload-completeness claim is made for nonlinear egress. The new
  `classification_needs_only_headers_in_the_linear_region` test pins the header
  behavior without claiming payload completeness.
* **Unsupported, unchanged:** IPv6 capture, multiple VLAN tags, fragments,
  non-TCP/UDP, Docker/bridge/DNAT, multiple NICs, loopback, strict/FAST,
  mirroring. No protocol/parser/regex/Python/WASM/filesystem logic in the kernel.

## 4. Verification actually run in this bundle

```text
cargo test (hydra-ebpf-common, standalone copy outside the workspace)   19 passed; 0 failed
cargo test (ebpf/hydra-ebpf/host-tests, exact classify.rs + action.rs)  33 passed; 0 failed
cargo clippy --all-targets -- -D warnings (host harness)                clean
rustfmt --check (common + kernel + harness)                             clean
scripts/build-ebpf.sh                                                   exit 0, no warnings
  check-ebpf-b3: 9 helper 26/68 callsites, every size lower bound >= 1
  check-ebpf-copy: fixed preview copy: 128 contiguous byte stores to r2+0x0..0x7f
  check-ebpf-copy: no dynamic-offset stores; memcpy/memmove relocation absent
  object  target/generated/hydra-ebpf/guard-ebpf.o
  size    172408 bytes
  sha256  ff02c40cd75917720ccc6d08aa2ccb334282710d837f7dc439357a8349fcc94d
```

Two clean isolated rebuilds (empty `$HOME/.guard-tools/target/hydra-ebpf`)
reproduced the same SHA. Object static checks:

* ELF64 LSB relocatable, `EM_BPF`, little endian, `.text`/`classifier` (0x80)/
  `maps` (0x70)/`.BTF`/`.BTF.ext` present, not stripped.
* Symbols: `guard_ingress`, `guard_egress`, `SCOPES`, `SCOPE_COUNT`, `EVENTS`,
  `COUNTERS`.
* Maps unchanged: `COUNTERS` type 6 key 4 value 8 max 8; `EVENTS` type 27 max
  1048576; `SCOPES` type 2 key 4 value 1024 max 1; `SCOPE_COUNT` type 2 key 4
  value 4 max 1.
* Helper IDs: 1, 2, 5, 8, 26, 68, 131, 132 only (map lookup/update, ktime, CPU
  id, skb load bytes, skb load bytes relative, ring reserve/submit). No
  store/adjust/redirect/clone/inject.
* All 9 helper 26/68 sizes are literal constants or `min(payload_len>=1, 128)`;
  see §2b/§2c. The payload size no longer depends on `skb->len`.
* Preview copy is 128 contiguous constant-offset byte stores (`r2+0x0..0x7f`) and
  128 matching constant-offset byte loads (`r1+0x0..0x7f`); no `rA+rB` stores; no
  `memcpy`/`memmove` relocation (§2d).
* Both classifier stubs end `r0 = 0xffffffff; exit` (`TCX_NEXT`, unchanged).
* Max stack `r10 - 440`; call chain `8 + 440 = 448` (< 512).

The ABI crate (`crates/hydra-ebpf-common/**`), `maps.rs`, `action.rs`,
`programs.rs`, `main.rs`, `kernel.rs`, `capture.rs` are **unchanged** from the B4
hashes (byte-identical ABI ⇒ decode fixtures unchanged). B5 changed only
`ebpf/hydra-ebpf/src/classify.rs` and `scripts/build-ebpf.sh`, and added
`scripts/check-ebpf-copy.py`.

## 5. Per-file source hashes (for delta diff against your baseline)

```sh
find crates/hydra-ebpf-common ebpf/hydra-ebpf -type f \
  \( -name '*.rs' -o -name '*.toml' -o -name 'Cargo.lock' \) | sort \
  | xargs sha256sum
sha256sum scripts/build-ebpf.sh scripts/check-ebpf-b3.py scripts/check-ebpf-copy.py
```

Combined bundle SHA-256 (same method as review Appendix A, including both checkers):
`57e0747f6142ffc110139d38dfe309007e0080bf963e0b1941d7aad88d4f35cc`.

| File | SHA-256 | vs B4 |
|---|---|---|
| `crates/hydra-ebpf-common/*` (5 files) | unchanged | unchanged (ABI/decode fixtures identical) |
| `ebpf/hydra-ebpf/{Cargo.toml,Cargo.lock,.cargo/config.toml,rust-toolchain.toml}` | unchanged | unchanged |
| `ebpf/hydra-ebpf/src/maps.rs` | `888b8d54…9adf2e4` | unchanged |
| `ebpf/hydra-ebpf/src/action.rs` | `c4b4eedb…c01421c` | unchanged |
| `ebpf/hydra-ebpf/src/programs.rs` | `c76fc7f4…12477f5f` | unchanged |
| `ebpf/hydra-ebpf/src/main.rs` | `0af11ea1…2b38247` | unchanged |
| `ebpf/hydra-ebpf/src/kernel.rs` | `6e4e2099…a4c4dd9a62ac` | unchanged |
| `ebpf/hydra-ebpf/src/capture.rs` | `a6bd83d0…6d28a1f42` | unchanged |
| `ebpf/hydra-ebpf/host-tests/{Cargo.toml,Cargo.lock,src/lib.rs}` | unchanged | unchanged |
| `ebpf/hydra-ebpf/src/classify.rs` | `f2e9adaf…f9f530649` | changed (B5 `bytes: *payload` fixed 128-byte copy + 3 tests) |
| `scripts/build-ebpf.sh` | `c2a236c5…d339b95778` | changed (B5 copy check invocation) |
| `scripts/check-ebpf-b3.py` | `edbc14bb…46da895f0` | unchanged |
| `scripts/check-ebpf-copy.py` | `24a2dcba…73f1965c` | **new** (B5 copy predicate) |

## 6. Shared-document follow-ups (not edited by me)

* `docs/multi-backend-guard-capture-design.md` still says both programs "always
  return `TC_ACT_OK`". OBSERVE must be `TCX_NEXT`. I did not edit this shared
  approved design; the integration owner should correct that line.
* The shared `DECISIONS.md` is integration-owned; the rulings are written here as
  D-K6/D-K7/D-K8/D-K9/D-K10 in `docs/guard-kernel-implementation.md` for the owner
  to consolidate. D-K10 records that the B5 fix (fixed 128-byte preview copy)
  is a verifier-visibility change, not an ABI change.

## 7. Required team1 TCX-chain regression (TEST-ONLY, NOT RUN)

B1 is invisible on a clean interface with no other TC attachments, so the first
team1 capture run alone cannot prove it. This regression is an **acceptance
gate** and must run on team1 inside an **isolated netns/veth** only. It makes no
host qdisc/policy changes and does not touch production units.

Setup (isolated, per run; nothing on the host NICs):

```sh
ip netns add hydra-tcx-reg
ip -n hydra-tcx-reg link add veth0 type veth peer name veth1
ip -n hydra-tcx-reg addr add 10.213.88.1/30 dev veth0
ip -n hydra-tcx-reg addr add 10.213.88.2/30 dev veth1
ip -n hydra-tcx-reg link set veth0 up
ip -n hydra-tcx-reg link set veth1 up
# service on veth1:21080/tcp and :21090/udp, Guard scope = veth1, observe mode
```

Primary variant (no extra BPF object): attach Guard TCX ingress+egress on
`veth1`, then add a classic `clsact` filter on the same interface/direction with
a counting action, all inside the netns:

```sh
ip -n hydra-tcx-reg link set veth1 clsact
tc -n hydra-tcx-reg filter add dev veth1 ingress matchall action pass
tc -n hydra-tcx-reg filter add dev veth1 egress  matchall action pass
# send an OUT-OF-SCOPE packet (different port/addr) through veth1, then:
tc -n hydra-tcx-reg -s filter show dev veth1 ingress
tc -n hydra-tcx-reg -s filter show dev veth1 egress
```

Assertions:
1. Out-of-scope packet: the classic filter packet counter increments on the same
   direction, proving Guard did not terminate the chain, and Guard emits **no**
   record for it (Guard counters show `scope_miss`, not `scope_matched`).
2. In-scope packet (10.213.88.x:21080/tcp or :21090/udp): Guard still emits a
   record (`scope_matched` increments) **and** the classic counter still
   increments.
3. Repeat for ingress and egress. A zero-length UDP datagram and a 4-byte UDP
   datagram are captured as complete records (B2 acceptance).

Optional stronger variant (second TCX program instead of classic): build a
**separate TEST-ONLY** counter object with its own entry name (for example
`tcx_count`) and a private counter map, attach it *after* Guard with a higher TCX
order on the same interface/direction, and assert its counter increments for
out-of-scope packets. This test object is not part of the production object and
adds no production entry names.

**B3 load-only gate (NOT RUN, must precede attach).** Load the object with
`bpftool prog load` (or the Guard loader's load-only path) into the isolated
netns and confirm the verifier accepts both `guard_ingress` and `guard_egress`.
The static `check-ebpf-b3.py` prediction is not a substitute; the verifier is the
authority for `ARG_CONST_SIZE`.

`SIGKILL` cleanup (`bpftool net` before/after) remains a separate NOT RUN gate.

## 8. Explicit status

* Old objects `673fcf7b…` (B1/B2), `ffd0ba2a…` (B3), `732a71ce…` (B4) and
  `56585906…` (B5, shipped in `hydra-guard 16ca775f…`): **DO NOT LOAD**.
  `56585906…` is rejected by the kernel verifier (team1 run 3) and cannot load;
  the release that embeds it must be rebuilt only after this object is reviewed.
* New object `ff02c40c…`: **awaiting independent delta re-review**; not approved.
  Only after that: team1 `--phase load-only` verifier gate (Aya helper), then TCX
  attach / capture / crash.
* Local: only static build, host unit tests (33), clippy, fmt, ELF/disassembly
  inspection and the `check-ebpf-b3.py` + `check-ebpf-copy.py` static predicates.
* **NOT RUN locally:** verifier load (`BPF_PROG_LOAD`), TCX attach, packet
  capture, byte integrity, the TCX-chain regression, saturation/loss, `SIGKILL`
  cleanup. The verifier verdict for the new object exists only after a real team1
  load.
* No Guard/Core/Proxy/mirror/frontend code, root Cargo/lock, driver/helper/pin or
  shared DECISIONS/design-doc was edited. No Hydra/Guard process, capture fixture,
  e2e, network runtime, SSH, VM, cgroup write or subagent was used.

## Addendum 2026-12-05 — delta #5 narrows the nonlinear-egress caveat

The historical text above is preserved as written. Since it was written, the
review-#5 object `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410`
(182 368 B) supersedes `ff02c40c…`; the latter was valid for its own bounded load
test (run 4) and is **superseded, not verifier-rejected**. See
`docs/guard-kernel-review.md` delta #5.

The §2c/§7 statement that a nonlinear egress frame simply yields no record is now
too strong. The current program keeps helper 68 as the primary read; **on a
failed egress read only** it issues one bounded `bpf_skb_pull_data` (helper 39)
of `min(skb->len, 320)` and retries helper 68 **exactly once**. Ingress never
pulls, and zero-length payloads never read or pull. The exact guarantee is the
inequality

```
captured iff  L2 + payload_offset + min(payload_len,128) <= min(skb->len, 320)
```

not a fixed "18 + 60 + 60 + 128 = 266" header sum. Payload ends beyond the pulled
prefix, `L2 > 72` layouts, failed pulls and `ENOMEM` remain explicit, counted
`payload_read_failed` gaps. This is **not** a universal nonlinear-coverage or
performance claim, and no runtime gate has been run for the new object.
