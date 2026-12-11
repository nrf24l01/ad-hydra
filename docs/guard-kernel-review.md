# Guard kernel + ABI v1 — independent static review (frozen unit)

**Date:** 2026-12-04
**Reviewer:** independent subagent (static review only; no rebuild, no root Cargo)
**Scope:** `crates/hydra-ebpf-common/**`, `ebpf/hydra-ebpf/**`,
`scripts/build-ebpf.sh`, `docs/guard-kernel-implementation.md`.
**Not in scope:** Guard loader/config/flows/telemetry, Core, Proxy, mirroring and
frontend (peer-owned, still moving). No application, Guard/Hydra process, BPF
load/attach, capture fixture, local cgroup, SSH or network runtime test was run.

## Verdict

**BLOCKED — do not load or deploy the current object.**

The ABI layout, codec, scope table, map definitions, helper set and stack bound
pass static review. Two source-level defects violate the OBSERVE contract and
will not be caught by the planned first team1 run (which has zero pre-existing
TC attachments):

1. **B1:** both programs return `TC_ACT_OK` (0 = `TCX_PASS`), which is a
   **terminating** TCX action. It skips later TCX programs and the classic tc
   filter/action path for every packet, including out-of-scope packets.
2. **B2:** the egress reader requests a 20-byte L4 header for UDP as well as TCP.
   `bpf_skb_load_bytes_relative` fails a short read, so egress UDP with payload
   `< 12` bytes (including the approved zero-length datagram) is classified
   `Truncated`, counted `unsupported_shape`, and not captured for the normal
   unpadded egress skb.

Verifier load, TCX attachment, packet/byte-integrity capture, saturation and
`SIGKILL` cleanup remain **NOT RUN**. Nothing here is a verifier or runtime PASS.
After B1/B2 are fixed, the object must be rebuilt, re-hashed and re-reviewed; the
most this unit can then be approved for is the team1 verifier/attachment/capture
test, not a runtime PASS.

## Reviewed identity

- Object: `target/generated/hydra-ebpf/guard-ebpf.o`
  - SHA-256 `673fcf7bbda238f6caea4db50b16c1dff592dea8ddf87270842e3885bc158a57`
  - size `175328` bytes; ELF64 LSB **EM_BPF** relocatable, with `.text`,
    `classifier` (0x70), `maps` (0x70), `.BTF`, `.BTF.ext`; not stripped.
- Source bundle SHA-256 `86795d263a81168a0414c8730421464d1dfe4224e7167b4543bfc443f9d308e6`
  (method: sorted `sha256sum` of every `*.rs`, `*.toml` and `Cargo.lock` under
  the two directories, plus `scripts/build-ebpf.sh`; command in Appendix A).
- `docs/guard-kernel-implementation.md` SHA-256
  `25735fdc079bdba50360981bf765c62238c2f0bd4a1598b54c05b8e1ed205855`.
- Pinned tools present and matching the record: rustc
  `1.101.0-nightly (7189d39d9 2026-10-22)` (LLVM 23.1.4), `bpf-linker 0.13.0`.
- The unit is new/untracked (`git status` shows `??` for the source, script and
  implementation-doc paths); the integration owner still has to register the
  member/exclude. The source hashes above identify the exact bytes reviewed.
- Recorded evidence (not rerun here): 19 `hydra-ebpf-common` tests, 11 exact
  `classify.rs` host tests, clippy/rustfmt clean, `scripts/build-ebpf.sh` exit 0
  producing the SHA above. I counted 19 and 11 source tests; no rebuild was
  performed.

## What the static review confirmed

- ABI: `HEADER_SIZE=80`, `EVENT_SIZE=208`, preview `128`, `ABI_VERSION=1`; all
  multi-byte reads explicit little-endian (`from_le_bytes`), no transmute, no
  Aya `Pod`, ordinary crate `#![forbid(unsafe_code)]`.
- Decode rejects wrong size/version/kind/transport/direction/family, zero
  ifindex/ports, `captured_len > 128`, `captured_len > payload_len`,
  `original_len != payload_offset + payload_len`, non-zero reserved fields and
  non-zero IPv4 address tails, before exposing the payload prefix.
- Length semantics: `original_len = payload_offset + payload_len`; truncation is
  exactly `captured_len < payload_len`; zero-length UDP is `Complete`; record
  coverage is explicitly not TCP-flow completeness.
- `scope_words` is the single encoder; the flat `SCOPES` table is one
  `[u64; 128]` value (1024 B), `SCOPE_COUNT` 0..=32, `MAX_SCOPES=32`,
  `SCOPE_WORDS=4`; kernel and userspace compare the same four words.
- Object maps match the contract exactly: `COUNTERS` type 6 key 4 value 8
  max 8; `EVENTS` type 27 max 1048576; `SCOPES` type 2 key 4 value 1024 max 1;
  `SCOPE_COUNT` type 2 key 4 value 4 max 1.
- Programs are `guard_ingress`/`guard_egress` in section `classifier`, names
  match the loader contract; no attach, pin, qdisc, netlink or lifecycle code in
  the object (its only state is the four maps).
- Helper call IDs in the object: 1 (map lookup), 2 (map update, counters),
  5 (`ktime_get_ns`), 8 (`smp_processor_id`), 26 (`skb_load_bytes`, ingress),
  68 (`skb_load_bytes_relative`, egress `BPF_HDR_START_NET`), 131/132
  (ringbuf reserve/submit). No store, adjust, redirect, clone, inject or
  trace-print helper.
- Bounded work: IPv4 header options and TCP data offset are bounded; payload
  capture is `min(payload_len, 128)`; loops are bounded by 128/32; max stack
  `r10 - 440` in `observe`, call chain `8 + 440 = 448` (< 512); helper frames
  use 0 stack.
- Classification: Ethernet (14) + one optional VLAN/QinQ tag (4) for ingress;
  IPv4 at offset 0 for egress (`BPF_HDR_START_NET`); any fragment, non-IPv4,
  non-TCP/UDP, short/malformed header is counted `unsupported_shape` and passed;
  no application parser, regex, Python, WASM or filesystem access.

## Blockers

### B1 — `TC_ACT_OK` is a terminating TCX verdict, not transparent observation

**Source positions**

- `ebpf/hydra-ebpf/src/programs.rs:9` imports `TC_ACT_OK`;
  `:19` (`guard_ingress`) and `:27` (`guard_egress`) return
  `TC_ACT_OK as i32`.
- `ebpf/hydra-ebpf/src/capture.rs:3-5`, `:38-39` and
  `docs/guard-kernel-implementation.md:127-128,148,221` state "always
  `TC_ACT_OK`". `docs/multi-backend-guard-capture-design.md:46-47` records the
  same design assumption; it must be corrected to `TCX_NEXT` for OBSERVE
  (terminating actions only for a later decision mode).
- Object disassembly confirms both stubs set `r0 = 0` before `exit`.

**Kernel semantics (Linux 6.8, the team1 kernel generation)**

- `include/uapi/linux/bpf.h`: `TCX_NEXT = -1`, `TCX_PASS = 0`,
  `TCX_DROP = 2`, `TCX_REDIRECT = 7`; `TC_ACT_UNSPEC = -1`.
- `include/net/tcx.h` `tcx_action_code()`: `TCX_PASS` (0) is returned as a
  terminating code.
- `net/core/dev.c` `tcx_run()` breaks the chain on any return other than
  `TCX_NEXT`; `sch_handle_ingress()`/`sch_handle_egress()` then do
  `if (sch_ret != TC_ACT_UNSPEC) goto ..._verdict;`, which **skips**
  `tc_run()` (the classic tc filter/action path).
- The upstream tcx commit describes `TCX_NEXT` as non-terminating and
  `TCX_PASS` as terminating.

**Impact.** For every packet, in scope or not, Guard's `TC_ACT_OK` ends the TCX
chain and suppresses later TCX programs and classic tc filters/actions on the
same interface and direction. A later drop/redirect/count is silently bypassed.
`LinkOrder::last()` does not mitigate this, and the loader cannot compensate by
rejecting existing *TCX* attachments because ordinary qdisc/clsact policy
remains. This contradicts `SPEC.md` §15 "Enforcement modes" (OBSERVE: no
intentional enforcement) and §15 "Identity and capture" ("do not modify ...
other applications' BPF attachments"), and the review requirement that
observation never modifies the original path or unrelated policy. The team1 preflight records zero existing TC/XDP/clsact
attachments, so the planned first run would pass without exposing this.

**Minimal fix.** Return `-1` (`TCX_NEXT`, equivalently `TC_ACT_UNSPEC`) from both
programs; `aya_ebpf::bindings` exposes `TC_ACT_UNSPEC: i32 = -1` (and
`TCX_NEXT`). Update `main.rs`/`capture.rs`/kernel doc wording to "non-terminating
observation; terminating actions only in a later decision mode". Add a static
assertion or object check that both stubs set `r0 = -1` before `exit`.

**Regression (required on team1, isolated netns/veth).** Attach an independent
second TCX program *after* Guard (or a classic clsact filter with a count/drop
action) on the same interface and direction; send an out-of-scope packet; assert
the second program/filter still runs and Guard emits no record. Repeat for
ingress and egress, and keep an in-scope packet case to prove capture still
works. This test must be explicit because the preflight has no pre-existing
attachments.

### B2 — egress UDP with payload `< 12` bytes (including zero) is not captured

**Source positions**

- `ebpf/hydra-ebpf/src/classify.rs:186-190` allocates `l4` as
  `[u8; TCP_MIN_HEADER_LEN]` (20) and reads 20 bytes for **both** TCP and UDP;
  the UDP minimum is 8 (`:211`, `:214-225`).
- `ebpf/hydra-ebpf/src/kernel.rs:69-91`: the egress path calls
  `bpf_skb_load_bytes_relative` with `dst.len()` and maps any non-zero return to
  `ReadError`; it does not clamp to the available bytes. (Ingress uses Aya's
  `TcContext::load_bytes`, which clamps `len` to `skb->len - offset` and returns
  `Ok(short)`; that is why ingress zero-length UDP works.)
- `ebpf/hydra-ebpf/src/capture.rs:59-65` maps every `ClassifyError` (including
  `Truncated`) to `COUNTER_UNSUPPORTED_SHAPE` and emits no record.
- Object disassembly: the egress `call 0x44` (helper 68,
  `BPF_HDR_START_NET`) for the L4 header uses `r4 = 0x14` (20 bytes).

**Kernel semantics.** In Linux 6.8 `bpf_skb_load_bytes_relative()` computes
`end = skb_tail_pointer(skb)`, `ptr = skb_network_header(skb) + offset`, and
copies only if `ptr + len <= end`; otherwise it returns `-EFAULT`. For a
zero-length UDP datagram the IP L4 region is 8 bytes, so a 20-byte request fails
on an unpadded skb; the same is true for payloads 0..11. Trailing padding can
mask the failure by making the byte range fit, but that is not a guarantee.
Ingress is unaffected because Aya clamps the read.

**Impact.** Egress zero-length and short UDP datagrams are silently absent from
capture (the normal locally generated, unpadded case) and counted as unsupported
shapes, contradicting the approved "zero-length UDP is complete" ABI rule and
the team1 acceptance cases for empty/small samples. This is a functional capture
gap, not merely a preview truncation.

**Minimal fix.** Cap the L4 read to `min(TCP_MIN_HEADER_LEN, total_len - ihl)`
before calling `reader.read` (or read 8 bytes for UDP and 20 for TCP). The IP
`total_len >= ihl` invariant is already checked at `classify.rs:166`. This keeps
ingress behavior and makes egress UDP reads fit the real L4 region.

**Regression (host test, no root).** Add a strict short-read `PacketReader` that
returns `Err` when `offset + dst.len() > packet_len` (modeling the relative
helper), then assert that egress zero-length UDP and 4-byte UDP classify
successfully with `payload_len` 0/4 (and, via `build_event`, `captured_len`
0/4). The current source fails this test; after the cap it passes. The existing
`SliceReader` returns short reads as `Ok`, which is why the 11 tests do not
catch this.

## Non-blocking observations

- `scripts/build-ebpf.sh:69-75` publishes the object with `cp` and then writes
  the SHA; the pair is not atomic. A reader can observe a new object with an old
  SHA (fail-safe only if the loader verifies the SHA before load). Recommend
  temp-file + rename and a loader-side `sha256sum -c` check. Not a blocker for
  this artifact.
- Counter semantics: `preview_truncated` is incremented before the ring reserve,
  so a record dropped by `reserve_failed` is also counted as truncated;
  `scope_miss` is counted when `SCOPE_COUNT == 0`; a failed counter map
  read/update is silently ignored. These are diagnostic counters, not loss
  proofs; the doc already says a zero counter is not proof of no loss.
- The kernel can emit a record whose remote port is 0; `decode` rejects
  `ZeroPort`, so such a record is lost at userspace. Fail-safe, but consider
  counting it in the kernel or documenting the ABI asymmetry.
- Egress `bpf_skb_load_bytes_relative` is linear-only; nonlinear/GSO egress
  payload reads can fail. This is already outside the claimed scope (GSO not
  claimed) and must be measured on team1.
- Not supported/not claimed by this unit: IPv6 **capture** (kernel emits IPv4
  only; as of DECISIONS059 the Guard config accepts IPv6 for INLINE
  enforcement — whose nft selectors are family-independent — but still refuses
  IPv6 OBSERVE with `capture_unavailable_for_family`, so no IPv6 service is
  ever silently blind), multiple VLAN tags, fragments, non-TCP/UDP,
  Docker/bridge/DNAT, multiple NICs, loopback, STRICT_RESPONSE/SHADOW/FAST
  decision paths, mirroring. No protocol/parser behavior is in the kernel.

## NOT RUN / unknown

- BPF verifier acceptance, object load, TCX ingress/egress attach, packet
  observation, byte integrity, original-port checks, saturation/loss,
  `SIGKILL` auto-detachment and all team1 execution are **NOT RUN**.
- Static ELF/BTF/disassembly checks are not verifier acceptance. The egress
  `BPF_HDR_START_NET` behavior and the bounded-loop verification are team1
  checks, not local claims.
- The current object hash is the reviewed-but-blocked artifact. Any source fix
  changes the object; rebuild, re-hash, rerun the host regressions and repeat
  this review before any privileged load.

## Loader contract (peer-owned, not approved here)

The loader must resolve the exact program names `guard_ingress`/`guard_egress`
and map names `SCOPES`/`SCOPE_COUNT`/`EVENTS`/`COUNTERS`, publish
`SCOPE_COUNT = 0` → `SCOPES` table → `SCOPE_COUNT = n`, keep both TCX links
fd-owned and unpinned, attach only to the configured interface, verify the
object SHA before load, probe TCX on Linux ≥ 6.6, and handle existing tc policy.
B1 means the loader cannot make `TC_ACT_OK` transparent; the program itself must
return `TCX_NEXT`. The loader snapshot inspected only for this contract is not
part of this unit's approval.

## Appendix A — baseline source hashes (old object `673fcf7b…`, superseded)

This table is the bundle reviewed in the first pass. The current bundle is
`e06b11bc…` (delta section above); its per-file hashes are in
`docs/guard-kernel-review-response.md` §5, and the six files that changed are
listed in the delta section. Verify with the same method:

Method:

```sh
find crates/hydra-ebpf-common ebpf/hydra-ebpf -type f \
  \( -name '*.rs' -o -name '*.toml' -o -name 'Cargo.lock' \) | sort \
  | xargs sha256sum
sha256sum scripts/build-ebpf.sh
```

| File | SHA-256 |
|---|---|
| `crates/hydra-ebpf-common/Cargo.toml` | `95180cc12a47aeec5c80da9298a7884be7dbdd9fb1f13d9cb9abcd49b439a6aa` |
| `crates/hydra-ebpf-common/src/lib.rs` | `8b28c81be8de4378d2cdee4129dcb0a4f035ea43407121798e7a7439682b6c29` |
| `crates/hydra-ebpf-common/src/codec.rs` | `a14924a01e33bd8eed7f60a9fc98eae80eeee5fa2ef22c8fa59689d6613899e0` |
| `crates/hydra-ebpf-common/src/scope.rs` | `d05a84aee350ff842efeb76fde61bbaaebdb33a98d7e59a01f54c67efcbac9de` |
| `crates/hydra-ebpf-common/src/tests.rs` | `dddf804ac4803287719b83b142ca9323729c265f8a5492e7f18a20cc7945c141` |
| `ebpf/hydra-ebpf/Cargo.toml` | `96627bcc23746f766e29b370b398b434206e4a350bc9488e391579e0f90cda73` |
| `ebpf/hydra-ebpf/Cargo.lock` | `23fa3429393b0768574aa17577bcedadf8f051b46944cb868ead3fe15a14a615` |
| `ebpf/hydra-ebpf/.cargo/config.toml` | `a038368df033ebc05ecfd5cc03b6cbc367d534888de4ab3350f34e80f2e172a6` |
| `ebpf/hydra-ebpf/rust-toolchain.toml` | `9f2046481afa3e7c39be3d191bb3b349d2295368df10b6c6efff5902af0c6f3f` |
| `ebpf/hydra-ebpf/src/main.rs` | `c8cffd30c3c2f07b0b96af375d7d11674ac25a1ecbda83ce1b362cb139afe0db` |
| `ebpf/hydra-ebpf/src/classify.rs` | `eb503acac75cb208f0e3b2278c2448c4421ff0eb72f28bee8506a35f9fa7227c` |
| `ebpf/hydra-ebpf/src/kernel.rs` | `357354361227c91b9646a600a22600a4eea9e8ae74ab70196b53243d9a890ba6` |
| `ebpf/hydra-ebpf/src/maps.rs` | `888b8d54c07baae18798f1f5eaac6d2fa5af323e085c1b47402ab3ea89adf2e4` |
| `ebpf/hydra-ebpf/src/capture.rs` | `ecfe1b10140d411c0405208687425e1c6723109d3474930b02102382946c0a16` |
| `ebpf/hydra-ebpf/src/programs.rs` | `d69aa1cb0a92c33c1b75962c6ef9454dd957513244b29e65fc74d4e698b4e250` |
| `ebpf/hydra-ebpf/host-tests/Cargo.toml` | `d591b839a61fa84c9d50079e5d00680a2a24efdb541d1e408b6250f00fe24ac7` |
| `ebpf/hydra-ebpf/host-tests/Cargo.lock` | `7f4de715f748a9f4eb20849796232cac018af422b2f727aa4b707e5742ba5052` |
| `ebpf/hydra-ebpf/host-tests/src/lib.rs` | `845b96078440493106d0e7f1bd6c7a92ca10e079bd5c7f7727ad112f7bec9f2d` |
| `scripts/build-ebpf.sh` | `f0697763c152fc3b62d2b58c1934c79027518a40e454aaf5db8d5ee697626631` |

Combined source hash (the `86795d…` above) is the SHA-256 of this sorted
`sha256sum` output including the `scripts/build-ebpf.sh` line.

## Delta re-review 2026-12-04 — object `ffd0ba2a…` (B1/B2 repair)

**Verdict: NOT APPROVED — B1/B2 fixed, one remaining load-blocking defect (B3).**
Object `ffd0ba2a610b53fdd4c4221819bb629b5c53952b0fd7b9b1a83666c577fb9c34`,
176968 B, ELF64 LSB EM_BPF, `.BTF`/`.BTF.ext`, `classifier` 0x80, `maps` 0x70.
Source bundle `e06b11bce055209eb04f5c060f45fd8c6a5dd1bae85ec7a0ca541a4e19414cd0`;
13 of 19 baseline files byte-identical (ABI crate, `maps.rs`, `kernel.rs`,
manifests/locks/toolchain); changed exactly `action.rs` (new), `main.rs`,
`classify.rs`, `capture.rs`, `programs.rs`, `host-tests/src/lib.rs`,
`build-ebpf.sh`. Old `673fcf7b…` stays DO NOT LOAD.
**B1 fixed, verified in the object.** Both stubs end `r0 = 0xffffffff ll; exit`;
`OBSERVER_ACTION = -1` with a compile-time `== aya::TC_ACT_UNSPEC` assert. I ran
the script's checker on the real disassembly (exit 0) and on three doctored
copies (`r0=0` ingress, `r0=0` egress, stray `0xffffffff` with `r0=0` at exit):
all exit 1, so it is not vacuous (it checks only the first `exit` per stub).

**B2 fixed at classification level.** L4 read is `min(20 TCP | 8 UDP, total_len
− ihl)`; the `StrictReader` tests genuinely fail on the old source (old code
read 20 B at the L4 offset, past the strict limit for 0/4-byte egress UDP).
Host tests 17 classify + 1 action = 18; common 19 unchanged. Port 0 is now
`UnsupportedShape` before a record exists; `preview_truncated` counts only
submitted records; object+SHA publish is temp+rename, fail-closed.

**B3 (new, load-blocking): every `skb_load_bytes` call passes a size whose lower
bound is 0.** Linux 6.8 `check_mem_size_reg` (verifier.c:7286) rejects
`umin_value == 0` when `zero_size_allowed` is false, which is the case for
`ARG_CONST_SIZE` (verifier.c:8684) used by helpers 26 and 68. In the object the
first call (`.text:60`, helper 26) passes `min(skb->len, 18)`; `.text:53`
reloads `skb->len`, so the earlier `packet_len` check no longer bounds it →
umin 0. The new egress L4 call (`.text:241`, helper 68) passes
`min(total_len − ihl, 8|20)` with the difference only known `>= 0` → umin 0.
Both are expected to fail load with "R4 invalid zero-sized read" (the same
`if r1 > r4; call bpf_skb_load_bytes` shape is a documented real-world
rejection). Static prediction; verifier **NOT RUN**.

**Minimal fix.** `classify.rs`: `if l4_capacity < header_want { return
Err(Truncated) }`, then read `&mut l4[..header_want]` (constant 20/8; keeps B2
semantics). `kernel.rs` ingress: replace Aya's clamping `load_bytes` with a
manual clamp — `avail = len.checked_sub(offset)`, `if avail == 0 { return Err }`,
call the helper with `min(avail, dst.len())` so umin ≥ 1 (egress payload reads
already have `want ≥ 1`). Rebuild, re-hash, re-review.

**Conditions for any team1 approval (all NOT RUN).** (1) B3 fixed, rebuilt
object SHA reviewed. (2) Load-only verifier test first, then TCX
ingress/egress attach on team1 in an isolated netns/veth. (3) Physical chain
proof: with a classic clsact counter on the same interface/direction, an
out-of-scope packet must increment that counter *after* Guard (it would not if
Guard terminated the chain) and emit no Guard record; an in-scope packet must
increment both. Repeat both directions. (4) 0-byte and 4-byte UDP captured as
complete; byte-integrity, saturation, SIGKILL cleanup still required.

## Delta re-review #2 2026-12-04 — object `732a71ce…` (B3 repair)

**Verdict: B3 fixed (load concern cleared); NOT APPROVED — one remaining
capture-correctness blocker (B4).** Object
`732a71ce9dd9264eadf697754fc6151b640c263fd891708f417e4203c356e792`, 172592 B,
ELF64 LSB EM_BPF, `.BTF`/`.BTF.ext`; source bundle
`4ba28833a69e8531916a0d6184a45a40d1eff786c261a2085c2a23e30e16a631`. The seven
changed files match `docs/guard-kernel-review-response.md` §5 exactly; 12 of 19
baseline files are byte-identical (whole ABI crate, `maps.rs`, manifests, locks,
toolchain). `673fcf7b…` and `ffd0ba2a…` remain DO NOT LOAD.

**B3 fixed, independently verified.** `kernel.rs` passes `dst.len()` directly,
rejects `size == 0`, and no longer clamps. `classify.rs` checks
`l4_capacity < header_want` then reads a constant `[u8;20]`/`[u8;8]`. In the
object the seven header callsites carry literal sizes (insn 55=18, 103=20,
140=20, 208=20, 227=8, 236=8, 272=20) and the two payload callsites (448, 499)
sit behind `if r8 > r2` (strict `>`), so `r8 - r2 >= 1`. That emitted branch, not
the analyzer, is the proof. Both stubs still end `r0 = 0xffffffff ll; exit`
(TCX_NEXT); maps byte-identical; helpers still `{1,2,5,8,26,68,131,132}`; stack
448, chain 456 < 512.

**Analyzer review.** `check-ebpf-b3.py` is a conservative per-function abstract
interpreter (unknown = 0, merge = min, facts intersected); it is non-vacuous —
it reports 0 at the old `673fcf7b…` and `ffd0ba2a…` sites, and a mutated
`if r8 >= r2` flips 448/499 to 0. One theoretical unsoundness: loading a stack
slot aliases facts from the stored source register without invalidating them if
that register is later redefined, so it could overstate a bound. That does not
affect this verdict because the payload bound comes from the emitted strict
branch and the header sizes are literals. It is a static prediction, not a
verifier PASS.

**B4 (remaining, capture correctness): egress payload size uses an L2-inclusive
length against an L3-relative base.** `capture.rs:91-93` computes
`absolute = l3_offset + payload_offset` and `available = packet_len - absolute`.
For egress `l3_offset = 0` (reads are `BPF_HDR_START_NET`) but `packet_len()` is
`ctx.len()` = `skb->len`, which includes the link header: `__dev_queue_xmit`
does `skb_reset_mac_header(skb)` after the L2 header is built, so
`skb_network_header = data + 14`. `available` therefore overestimates by the L2
length (14, 18 with VLAN). The helper needs all `size` bytes
(`ptr + len <= skb_tail_pointer`, else `-EFAULT`), so for egress
`size = min(L2 + payload + padding, 128)` exceeds the real bytes and the read
fails unless `size` clamps to 128 and `payload + padding >= 128`. Result: egress
payloads shorter than ~128 bytes are never captured (counted
`payload_read_failed`), including the 4-byte UDP acceptance case; zero-length UDP
still works because `want == 0` skips the helper. This is a regression from the
pre-B3 object, which read `want` bytes. It is fail-closed — no false-complete and
no over-read — but it breaks the stated capture acceptance and loses short
responses.

**Minimal fix.** Use `want` (already `>= 1` after the `want == 0` branch) as the
read size instead of `packet_len - absolute`, keeping `captured = min(read, want)`
and the `size == 0` guard; the helper still fails closed for short/nonlinear
frames. (Direction-aware `available` would need the L2 length, which
`__sk_buff` does not expose.) Regression: a team1 assertion that a 4-byte and a
0-byte egress UDP both yield records with `captured_len == 4`/`0`; a host test
can pin the pure size rule if it is factored out of `capture::observe`.

**Note (not a blocker).** For egress the classify bound
`l3_offset + total_len > packet_len` is also lenient by the L2 length, so a frame
up to ~14 B short can pass classification; the subsequent read then fails
explicitly. No record is emitted, so completeness is never overstated.

**Status.** B3 was the only load concern and it is fixed; the verifier is still
**NOT RUN**. Team1 order remains: load-only verifier test, then TCX chain proof,
then 0/4-byte UDP capture — which B4 currently fails for egress. Approve for the
load test only after B4 is fixed and the rebuilt SHA is re-reviewed; Linux
verifier authority remains with team1.

## Delta re-review #3 2026-12-04 — object `56585906…` (B4 repair)

**Verdict: APPROVE_COMPONENT_FOR_LOAD_TEST.** No remaining load-blocking or
capture-correctness defect found in this frozen unit. Object
`56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f`, 171008 B,
ELF64 LSB EM_BPF; source bundle
`b63ea01201c678a5c0cbd6bca67882548121e60803fcf3ad21a0a05b1439c34e`. Delta vs
B3 is exactly `classify.rs` (`b47672f6…`), `capture.rs` (`a6bd83d0…`) and
`check-ebpf-b3.py` (`edbc14bb…`); the other 13 source files, including
`kernel.rs`, `action.rs`, `programs.rs`, `maps.rs` and the ABI crate, are
byte-identical. `673fcf7b…`, `ffd0ba2a…`, `732a71ce…` remain DO NOT LOAD; the
new object is approved for the load test only, not for runtime acceptance.

**B4 fixed — verified from emitted code, not the analyzer.**
`capture.rs:85` calls the pure `classify::read_payload`, which returns `0`
without any helper when `payload_len == 0`, otherwise reads
`size = min(payload_len, 128)`. In the object: `r6 = payload_len & 0xffff`
(insn 432-433); `if r6 == 0 goto L24` (434) skips the read; `min(r6, 0x80)`
(435-437); `r4 = r6` at both arms (447-448 ingress 26, 633-635 egress 68). Both
sizes are therefore `>= 1` on entry and `<= 128`, and the read length is the
validated payload length — not `skb->len - offset`, which was the B4 bug. Offset
basis is intact: `r2 = payload_offset; r2 += l3_offset` (438-440), with
`l3_offset = 0` for egress (`BPF_HDR_START_NET`) and 14/18 for ingress (data
pointer = L2 start). `captured = min(read, size)`, `build_event` clamps to
`payload_len`, and `original_len = payload_offset + payload_len` is unchanged, so
`captured_len`, `original_len` and truncation remain a pure length property.

**Ordering/ABI/limits.** Event fields written at their ABI offsets (kind/version
1/1 at +0..2, ifindex +8, ports +12/+14, captured_len +56, original_len +58,
payload_offset +60, payload_len +62, timestamp +64, cpu +72, reserved2 +76), the
payload at +80 after a 128-byte zero fill, then `ringbuf_submit` (583); the
`preview_truncated` slot (6) is bumped only after submit (584-587), reserve
failure uses slot 5 (483) and read failure slot 7 (638). Both stubs still end
`r0 = 0xffffffff ll; exit`; maps byte-identical; helpers still
`{1,2,5,8,26,68,131,132}`; stack 464, call chain 472 < 512; the 128-byte payload
buffer is zeroed before the variable-size read, so the verifier's
`ARG_PTR_TO_UNINIT_MEM` region is a constant 128-byte stack window.

**Analyzer review (independent).** `check-ebpf-b3.py` now carries only a stored
lower bound on stack reload (no source-register fact aliasing), and treats
compound bitwise/shift ops as unknown. It reports 0 at both payload sites when I
mutate `if r6 == 0` to `if r6 >= 0`, and when I replace `r4 = r6` with `r4 = 0x0`;
it is non-vacuous but still only a build-time prediction. Residual (non-blocking):
facts derived from `rA > rB` are not invalidated by a later `rB += …`, so the
analyzer could overstate a bound in some other program; this artifact's payload
bound comes from the `== 0` guard plus the constant min, so it is unaffected.

**Host evidence.** 29 `classify` + 1 `action` = 30 host tests, 19 common tests.
`FrameReader::packet_len()` returns the L2-inclusive frame length and
network-relative reads fail past the frame, so the B4 tests are genuinely RED on
the `732a71ce…` sizing: for a 4-byte egress UDP the old size was 18 at base
offset 42 into a 46-byte frame; the fixed size is 4. Boundary 127/128/129 and the
60-byte-padded case follow the same arithmetic. Zero-length payload takes the
no-helper path.

**Residual, non-blocking.** Egress classification still permits a
`total_len` up to one L2 header beyond the real IP bytes; a malformed frame with
trailing bytes could therefore be captured as payload. It is malformed-input only,
the bytes are real frame bytes, and no false "complete" claim arises for valid
traffic. Verifier load, TCX attach, the TCX-chain proof, 0/4-byte UDP capture,
byte integrity, saturation and SIGKILL cleanup are **NOT RUN**; the Linux
verifier remains the authority. Team1 order: load-only verifier test, then the
chain proof, then the capture acceptance cases.

## Delta re-review #4 2026-12-04 (20:40 MSK) — object `ff02c40c…` (B5 fixed-preview-copy repair)

**Verdict: APPROVE_COMPONENT_FOR_LOAD_TEST.** The fixed 128-byte preview copy is
present in the emitted object, the variable-length `memcpy` class that the 6.8
verifier rejected in run 3 is gone, and no other verifier-relevant delta is
visible in the artifact. This is a narrow approval to spend a **load-only**
team1 verifier test on this object. It is **not** a verifier, TCX, capture,
byte-integrity, `SIGKILL`, mirroring or production PASS; every runtime gate
remains **NOT RUN** and the Linux verifier remains the authority.

**Reviewer:** independent delta reviewer #4. **Scope:** static review, isolated
local builds and non-network unit tests only. No Hydra/Guard process, capture or
e2e fixture, BPF load/attach, SSH/VM or network operation was run. No kernel,
product, script or pin file was edited; no commit or push. Working tree
preserved (231 entries before and after). Evidence directory:
`/tmp/opencode/kernel-review4-20261204/` (`README.txt` indexes every file).

### Identity (independently re-derived)

| Item | Value |
|---|---|
| Object | `target/generated/hydra-ebpf/guard-ebpf.o` |
| Size | `172408` bytes |
| SHA-256 | `ff02c40cd75917720ccc6d08aa2ccb334282710d837f7dc439357a8349fcc94d` |
| `.sha256` sidecar | same digest, `guard-ebpf.o`, matches `sha256sum` |
| Source bundle | `57e0747f6142ffc110139d38dfe309007e0080bf963e0b1941d7aad88d4f35cc` |
| ELF | ELF64 LSB relocatable, `EM_BPF`, `.text`/`classifier` (0x80)/`maps` (0x70)/`.BTF`/`.BTF.ext`, not stripped |
| Symbols | `guard_ingress`, `guard_egress`, `SCOPES`, `SCOPE_COUNT`, `EVENTS`, `COUNTERS` |

The full expected bundle hash and method are in
`docs/guard-kernel-review-response.md` §5 (not the summary): the digest is the
SHA-256 of the sorted `sha256sum` output of every `*.rs`/`*.toml`/`Cargo.lock`
under `crates/hydra-ebpf-common` + `ebpf/hydra-ebpf`, **plus**
`scripts/build-ebpf.sh scripts/check-ebpf-b3.py scripts/check-ebpf-copy.py`.
I reproduced it exactly. Note for future reviewers: the Appendix-A method above
(no checkers) gives `7dfa0f25…`, not `57e0747f…`; the response's phrase "same
method as Appendix A" is loose, but the §5 command is explicit and reproduces.

Per-file hashes (all reproduce the documented values):

| File | SHA-256 | vs baseline / B4 |
|---|---|---|
| ABI crate (5 files) | `95180cc1…`, `a14924a0…`, `8b28c81b…`, `d05a84ae…`, `dddf804a…` | byte-identical to Appendix A baseline |
| `src/maps.rs` | `888b8d54…9adf2e4` | byte-identical to baseline |
| `src/capture.rs` | `a6bd83d0…6d28a1f42` | equals delta #3's recorded full hash ⇒ byte-identical to B4 |
| `src/kernel.rs` | `6e4e2099…a4c4dd9a62ac` | claimed unchanged vs B4; **no B4 bytes available to diff** |
| `src/action.rs` | `c4b4eedb…c01421c` | claimed unchanged vs B4; no B4 bytes |
| `src/programs.rs` | `c76fc7f4…12477f5f` | claimed unchanged vs B4; no B4 bytes |
| `src/main.rs` | `0af11ea1…2b38247` | claimed unchanged vs B4; no B4 bytes |
| `src/classify.rs` | `f2e9adaf…f9f530649` | **changed** (delta #3 had `b47672f6…`) |
| `host-tests/src/lib.rs` | `04553915…2fc5ea97` | changed vs original baseline; no B4 bytes |
| `scripts/build-ebpf.sh` | `c2a236c5…d339b95778` | **changed** (adds copy check) |
| `scripts/check-ebpf-b3.py` | `edbc14bb…46da895f0` | equals delta #3's full hash ⇒ unchanged |
| `scripts/check-ebpf-copy.py` | `24a2dcba…73f1965c` | **new** |

**Evidence gap stated explicitly:** there is no B4 source snapshot in the
checkout (the kernel crate is untracked) and I found no `732a71ce…` object or
B4 tree in the checkout, `/tmp` or `~/.guard-build`, so "unchanged vs B4" for
`kernel.rs`, `action.rs`, `programs.rs`, `main.rs` and
`host-tests/src/lib.rs` rests on the recorded hashes in the response plus the
object-level comparison below, not on a byte diff. The object-level comparison
is the stronger evidence for the actual artifact.

### Delta vs the rejected object `56585906…` (authentic artifact, not git diff)

The old object used here is `/tmp/opencode/guard-ebpf-extract.o`, 171 008 B,
SHA-256 `56585906e244a03209a4579652ad156abae6ef948adacad85734566076c3967f`.
I proved its provenance rather than assuming it: it is embedded **byte for byte**
at offset 488 390 in `bundle/bin/hydra-guard`
(`16ca775f1c53d211d95c835a7b57abe45fbda92ada3c8679707e6d0b92ca7503`) extracted
from `hydra-core-guard-candidate-FINAL-9127b193d699.tar.gz`. So the RED control
is the object the 6.8 verifier actually rejected in run 3.

| Property | `56585906…` (rejected) | `ff02c40c…` (this unit) |
|---|---|---|
| `.text` size | `0x16d8` | `0x1e50` |
| `observe` body | 5240 B | 7152 B |
| `classifier` section bytes (normalized hex dump) | `df2cc7d2…` | `df2cc7d2…` (**identical**) |
| `maps` section bytes (normalized hex dump) | `57589422…` | `57589422…` (**identical**) |
| compiler-builtin bodies (`memcpy`/`memmove`/`memset`/`bcmp`/`memcmp`, disassembly) | — | **byte-identical** to old |
| helper IDs | `{1,2,5,8,26,68,131,132}` | `{1,2,5,8,26,68,131,132}` (**identical**) |
| header store offsets/widths in the ring record | 0x0…0x4c | **identical** |
| reserve size / submit | `0xd0`, helper 131/132 | `0xd0`, helper 131/132 |
| both stubs before `exit` | `r0 = 0xffffffff` | `r0 = 0xffffffff` (`TCX_NEXT`) |
| max stack | `r10-0x1d0` (464) | `r10-0x1b8` (440) |
| preview copy | `call memcpy` (reloc `.text:0xee0`) | 128 constant-offset byte moves |
| `memcpy`/`memmove` relocation | `memcpy` present | **none** |

So the delta is confined to `observe`'s event construction; program names,
return action, maps, header layout, helper set and the ABI are unchanged.

### Emitted proof of the preview copy

Old (the rejected class), `.text` insn 476:

```
471: r1 = r10 ; 472: r1 += -0x88      ; dst = fp-0x88 (event.bytes)
473: r2 = r10 ; 474: r2 += -0x120     ; src = fp-0x120 (payload)
475: r3 = *(u64 *)(r10 - 0x130)       ; len = captured (runtime)
476: call -0x1                        ; reloc .text:0xee0 -> memcpy
```

New, in `observe`:

```
455: r1 = r10 ; 456: r1 += -0x118     ; payload buffer (memset to 0, 128 B)
457: r2 = r10 ; 458: r2 += -0x98      ; event.bytes stack copy
459..714: 128 × { w3 = *(u8 *)(r1 + 0xN); *(u8 *)(r2 + 0xN) = w3 }
      with N = 0x0 … 0x7f, both offsets constant, both bases constant
715-719: r1 = map; r2 = 0xd0; r3 = 0; call 0x83   ; ringbuf_reserve(208)
790-824: r7 = r6 + 0x50; 16 × u64 copy  fp-0x98 -> r7+0x0..0x78 (128 B)
825-827: r1 = r6; r2 = 0; call 0x84               ; ringbuf_submit
```

Independent checks on the whole object: 128 contiguous `u8` loads at
`r1+0x0..0x7f` and 128 contiguous `u8` stores at `r2+0x0..0x7f`; **no store
instruction uses register-offset addressing** (`*(u8 *)(rA + rB)` appears
nowhere); all `call -0x1` sites (9) relocate to `memset` (7) or `observe` (2);
`llvm-readelf -r` shows no `memcpy`/`memmove` relocation, only `memset`
(`R_BPF_64_32`) and map pointers (`R_BPF_64_64`).

**Precision on "no dynamic stores".** The object still contains one
variable-index write *loop class*: the compiler `memset`
(`r5 = r1; r5 += r4; *(u8 *)(r5 + 0) = w2; r4 += 1; if r3 > r4 goto`). That is
not the rejected class because every one of its 7 call sites passes a **literal**
length and a provably in-bounds destination: insns 50 (`0x12`, stack),
97 (`0x14`, stack), 134 (`0x14`, stack), 199 (`0x14`, stack), 430 (`0x80`,
payload buffer), 754 (`0xc`, ring record +0x14), 767 (`0xc`, ring record +0x24).
The rejected `memcpy` had a runtime length (`captured`). In run 3 the verifier
accepted the same `memset` shape at the same call sites (431/460) before it
failed at the `memcpy` loop, so the bounded-literal memset is empirically
verifier-accepted on the team1 6.8 kernel for the stack destinations; the two
12-byte ringbuf destinations sit after the old failure point and are therefore
static-only (see N4).

### Zero initialization and stale-byte disclosure

Traced from source to emitted code, not assumed:

1. `capture.rs:80` declares `let mut payload = [0u8; MAX_CAPTURE_BYTES]`. In the
   object this is `memset(fp-0x118, 0, 0x80)` at insn 430, **before** both
   direction arms and before the copy; it is on every path to the copy
   (`r6 == 0` at 433 jumps to 451, which is still after 430).
2. `read_payload` returns `0` without a helper for `payload_len == 0`, else
   writes `size = min(payload_len, 128)` bytes at the buffer start (helper 26 at
   447 ingress / 68 at 882 egress). It does not write beyond `size`; the bytes
   there keep the memset zero.
3. `build_event` copies the full 128-byte buffer (`bytes: *payload`), so
   `event.bytes[captured..]` is zero and `captured_len` is
   `min(captured, 128, payload_len)` (object: 775-783).
4. Record completeness: the 208-byte ring record is **fully written** before
   submit — header 0x0..0x4f (including the two 12-byte zero fills of the IPv4
   address tails at +0x14 and +0x24) and preview 0x50..0xcf. I recomputed the
   byte coverage from the store list: 208/208, no gap. A ring reservation is not
   zeroed by the kernel, so this coverage is what prevents stale ring bytes from
   entering a record.

No uninitialized or stale byte is disclosed by this artifact. Residual: the
"zero after captured" guarantee now depends on the caller's zero-initialized
buffer plus the unconditional full copy; the host test that pins it supplies its
own zeroed buffer, so a future caller change could regress it without a test
failure (N3).

### Helper sizes, stack and return action

- Nine helper 26/68 callsites: literal `18` (Ethernet), `20` (egress IPv4),
  `20` (ingress IPv4), `20` (TCP), `8` (UDP), `8` (egress UDP), `20` (egress
  TCP), and the two payload sites with `r4 = r6 = min(payload_len, 0x80)` behind
  the emitted `if r6 == 0` guard (insns 431-437, 447, 882). All four
  `skb_load_bytes_relative` sites pass `r5 = 0x1` (`BPF_HDR_START_NET`).
- Stack: max `r10-0x1b8` (440); classifier stub frame 8; `memset` frame 0 ⇒ call
  chain 448 < 512.
- Both stubs end `r0 = 0xffffffff ll; exit` (`TCX_NEXT`); `action.rs` still ties
  the value to `aya_ebpf::bindings::TC_ACT_UNSPEC` at compile time.

### Static predicates (RED/GREEN with real artifacts)

```sh
python3 scripts/check-ebpf-copy.py /tmp/.../10-old-objdump-full.txt   # exit 1 (RED)
python3 scripts/check-ebpf-copy.py /tmp/.../05-objdump-full.txt       # exit 0 (GREEN)
python3 scripts/check-ebpf-b3.py   /tmp/.../05-objdump-full.txt       # exit 0
```

- `check-ebpf-copy.py` on the rejected object: "no contiguous constant-offset
  block of >= 128 byte stores found" (exit 1). On this object: "fixed preview
  copy … 128 contiguous byte stores to r2+0x0..0x7f" (exit 0).
- Three doctored controls are all rejected (exit 1): 128-block removed,
  `*(u8 *)(r2 + 0x40)` changed to `*(u8 *)(r2 + r3)`, and one store removed
  (gap). Both rules are non-vacuous.
- `check-ebpf-b3.py` is also non-vacuous on this object: mutating
  `if r6 == 0` → `if r6 >= 0` and `r4 = r6` → `r4 = 0x0` each report lower bound
  `0` at insns 447 and 882 and exit 1.

Predicate limits (not blockers): rule 1 only sees a store whose *addressing
form* is base+reg, so an inline loop that computes `r5 = r1 + r4` and stores at
`r5+0` is caught only by rule 2's block requirement; rule 2 requires a ≥128-byte
contiguous block **anywhere** in the function, does not tie it to the live copy,
and its "matching byte loads" branch is a no-op (`pass`), so the docstring
overstates that part. The predicates are build-time regression tripwires; the
emitted-branch evidence above is the primary proof.

### Reproducibility (isolated outputs, checked-in artifact untouched)

`scripts/build-ebpf.sh` publishes into the repository-relative
`target/generated/hydra-ebpf`, so I did not run it unmodified in the checkout. I
used a scratch wrapper (`build-ebpf-isolated.sh`, a copy with **only** the
`repo_root=` and `out_dir=` lines changed) and fresh `CARGO_TARGET_DIR`s:

| Build | Source path | Result |
|---|---|---|
| clean #1 | `/home/…/ad-hydra` | `172408`, `ff02c40c…` (matches) |
| clean #2 | `/home/…/ad-hydra` | `172408`, `ff02c40c…` (matches) |
| isolated copy | `/tmp/opencode/…/rebuild` | `172440`, `5d789be5…` (different) |

The isolated-copy build has a **byte-identical** `.text`, `classifier` and
`maps` and an identical instruction stream (967 instructions); only `.debug_str`
(+8 B), `.BTF` (+15 B) and `.strtab` differ, because the Rust crate
disambiguator/symbol hash includes the package path
(`…CsjlHRnllwFRr_…` vs `…CseFxljZg0yme_…`). So the recorded SHA reproduces from
the same absolute checkout path and toolchain, not from an arbitrary copy — a
reproducibility caveat (N1), not a defect. Toolchain used: isolated
`nightly-2026-10-23` (rustc `1.101.0-nightly (7189d39d9 2026-10-22)`, LLVM
23.1.4), `bpf-linker 0.13.0`, and the `/usr/bin` LLVM tools (23.1.5) for
disassembly; no registry fetch was logged (no `Updating`/`Downloading` lines).
The checkout object still hashes `ff02c40c…` with its original mtime; `cmp`
confirms the rebuild is byte-identical.

### Host regression evidence (fresh runs, not the historical counts)

| Check | Result |
|---|---|
| `cargo test` (hydra-ebpf-common, standalone copy) | **19 passed**, 0 failed |
| `cargo test --locked` (`ebpf/hydra-ebpf/host-tests`) | **33 passed**, 0 failed |
| `cargo clippy --all-targets -- -D warnings` (both) | clean |
| `rustfmt --check` (kernel + common + host-tests) | clean |
| root workspace `cargo check -p hydra-ebpf-common` | finished; only the pre-existing unrelated `hydra-protocol-runtime` manifest warning |

The 33 include the B5 tests that pin the new contract:
`event_boundaries_clamp_metadata_and_copy_full_preview` (captured_len
0/1/127/128/129/`u16::MAX` × payload_len 0/4/200/`u16::MAX`, `captured_len ≤ 128`
and `≤ payload_len`, `bytes == payload` verbatim — this fails if the copy is
reduced to `captured`), `full_pipeline_zero_fills_event_bytes_beyond_captured`,
`build_event_sets_header_fields`, and the `action.rs` non-terminating-action
test. `host-tests` uses the exact `classify.rs`/`action.rs` via `#[path]`.

### Findings, graded by effect

- **Load-blocking / capture-correctness blocking: none found** in this frozen
  unit by static review. The rejected `memcpy` class is absent; the copy is a
  constant 128-byte stack block; the record is fully initialized; ABI, maps,
  action, helper sizes and stack are unchanged or improved.
- **N1 (non-blocking, reproducibility):** the object SHA is path-sensitive; only
  same-path builds reproduce it. Documented rebuilds must therefore stay in
  place, and a copied-tree build must not be used to "verify" the pin.
- **N2 (non-blocking, tooling):** `check-ebpf-copy.py` rule 2 does not verify the
  matching loads, reachability or that the block is the live copy; treat it as a
  regression tripwire, not a proof.
- **N3 (non-blocking, latent):** "zero after captured" is now enforced by the
  caller's `[0u8; 128]` plus the full copy; the host test pins it only through a
  test-owned zeroed buffer. Stale stack bytes beyond `captured_len` would not be
  exposed by `decode` (it returns `captured_len` bytes) but would sit in the ring
  record. Keep the object-level check or add a caller-side test.
- **N4 (evidence gap, low risk):** the two 12-byte `memset`s into the reserved
  ring record (+0x14, +0x24) occur after the old object's failure point, so their
  verifier acceptance is static reasoning only (PTR_TO_MEM size 208, literal
  length 12, offsets in range), not empirical.
- **N5 (unchanged from delta #3):** egress classification still tolerates a
  `total_len` up to one L2 header beyond the real IP bytes (malformed-input
  only; the payload read then fails closed). Not re-scored here.

### Verdict and conditions

**APPROVE_COMPONENT_FOR_LOAD_TEST.** Suitable for the next step only: a bounded,
narrowly authorized team1 `--phase load-only` verifier test of this exact
object (`ff02c40c…`, 172 408 B) through the approved Aya helper. The approval
does **not** imply verifier acceptance, TCX attach/chain, capture, byte
integrity, preview boundaries, `SIGKILL` cleanup, saturation, mirroring or
production readiness — all remain **NOT RUN**. If the verifier rejects, capture
the full fatal tail and stop; do not weaken the gates.

Downstream status for the process log: the kernel-object review condition in
`PROCCESS.md` §8 item 1 is satisfied by this delta. Item 2 (update the approved
object pin in probe/driver, rebuild the diagnostic helper and the
kernel-enabled Guard, refresh hashes) is **not** done here and remains with the
release/integration owners; this pass made no pin, package or binary change.

## Delta re-review #5 2026-12-05 — object `013e95e4…` (bounded egress payload pull + one retry)

**Verdict: APPROVE_COMPONENT_FOR_LOAD_TEST.** This is the independent review
recorded at `/tmp/opencode/kernel-egress-review-20261205/report.md` (reviewer
delta #5), adopted here with its evidence paths. It approves **only** a bounded
team1 `--phase load-only` verifier test of the exact object
`013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410`
(182 368 B). It is **not** verifier acceptance, TCX attach/chain, capture,
byte-integrity, UDP, `SIGKILL`, saturation, mirroring or production readiness;
every runtime gate remains **NOT RUN** and the Linux verifier is the authority.
The reviewer wrote no repo file; the integration pass below promoted the object
and refreshed the pins after the review.

### Identity (independently re-derived by the reviewer)

| Item | Value |
|---|---|
| Candidate object | `/tmp/opencode/kernel-egress-fix-20261205/out/guard-ebpf.o` |
| Size | `182368` bytes |
| SHA-256 | `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410` |
| Sidecar | `out/guard-ebpf.o.sha256` (`ca893c3d…`), content `013e95e4…  guard-ebpf.o` |
| Source bundle (delta-#4 method) | `8c43b9fb3acb5f9ce7e5b60aa7dc7a265a02ee45104c89900e2b033918cf3661` |
| Superseded object | `ff02c40c…`, 172 408 B (unchanged in the checkout at review time) |
| ELF | ELF64 LSB relocatable, `EM_BPF`, `.text` 0x1f30 (7 984 B), `classifier` 0x80, `maps` 0x70, `.BTF`, `.BTF.ext` |

Changed source (four files; everything else in the kernel bundle byte-identical):

| File | Post SHA-256 | Size |
|---|---|---|
| `ebpf/hydra-ebpf/src/kernel.rs` | `ed2e0e80…9c8e59c2` | 6 041 |
| `ebpf/hydra-ebpf/src/capture.rs` | `32c70796…cd11289b` | 4 009 |
| `ebpf/hydra-ebpf/src/classify.rs` | `57ea82d0…527c7f77` | 70 360 |
| `scripts/build-ebpf.sh` | `84cfa3c0…6217dffa` | 8 436 |

The reviewer reproduced the patch from `pre/` with `patch -p1` and obtained the
checkout bytes exactly; `llvm-dwarfdump` shows the inlined
`read_payload → TcReader::pull_data → TcContext::pull_data → SkBuff::pull_data →
bpf_skb_pull_data` chain at `0x1be8..0x1bf8`, and `strings` contains
`bpf_skb_pull_data` (absent from the old object). **No new `unsafe` block** was
introduced in `kernel.rs`; the helper call is inside Aya 0.3.0's safe wrapper, so
the workspace `unsafe_code = "forbid"` posture is intact.

### Delta (classified)

1. `classify.rs`: `pub const MAX_PULL_BYTES: usize = 320` plus two compile-time
   `const _: () = assert!(…)` contracts.
2. `classify.rs`: default `PacketReader::pull_data` that returns `Err`, so a
   reader that cannot pull never issues a helper call.
3. `classify.rs`: `read_payload` gains the classified `direction`. On a failed
   read: ingress returns the original `Err` **before** any pull; otherwise
   `pull_len = min(reader.packet_len(), 320)`, refuse 0, **one** `pull_data`,
   **one** retry of the read.
4. `kernel.rs`: `TcReader::pull_data` refuses ingress, clamps to `skb->len`,
   refuses 0, calls Aya's safe `TcContext::pull_data` (helper 39).
5. `capture.rs`: passes `direction`; comment/plumbing only.
6. `scripts/build-ebpf.sh`: helper allow-list gains `0x27`; no other build change.
7. No ABI, map, event, wire, proto, OpenAPI, migration, config, Guard, Core, pin
   or harness change in the kernel delta itself.

### Emitted proof (insns 879–904)

```
879  r3 = r10 ; 880 r3 += -0x118        ; 128-byte preview buffer
881  r1 = r8                            ; ctx
882  r2 = *(u64 *)(r10 - 0x128)         ; NET-relative payload offset (spilled scalar)
883  r4 = r6                            ; min(payload_len,128), proven >= 1 at 436
884  r5 = 0x1                           ; BPF_HDR_START_NET
885  call 0x44                          ; helper 68, first (failing) read
887  if r0 == 0x0 goto L24              ; success -> normal path
888  w2 = *(u32 *)(r8 + 0x0)            ; skb->len
889  if r2 == 0x0 goto L34              ; no pull for zero-length
890  r1 = 0x140                         ; 320
891  if r1 > r2 goto L33                ; keep r2 = skb->len when smaller
892  r2 = 0x140                         ; r2 = min(skb->len, 320)
894  call 0x27                          ; helper 39 — the ONLY pull
895  if r0 != 0x0 goto L34              ; pull failed -> loss counter
896-901 reload r3/r1/r2/r4/r5           ; no stale packet pointer
902  call 0x44                          ; helper 68 — exactly one retry
904  if r0 == 0x0 goto L24              ; success
L34  905 r6 = 0x7 ; … call 0x1 / 0x2    ; COUNTER_PAYLOAD_READ_FAILED, exit
```

Verified properties (reviewer's independent disassembly):

- **exactly one** `call 0x27` in the object; `call 0x44` count 4 → 5;
- one pull, one retry, no second retry and no loop back into the block;
- ingress takes the direction arm to `L34` and can never pull; zero-length
  payload returns before both read and pull;
- both failure edges land on the **existing** counter slot 7
  (`kernel_payload_read_failed`); no new counter, no double count;
- success re-enters the normal path at `L24` — no re-classification, no second
  scope evaluation, no second event;
- stack max `r10-0x1b8` (440) unchanged; call chain 448 < 512; every access is a
  constant offset; the only new stack write is a scalar offset spill, so
  `bpf_helper_changes_pkt_data()` cannot leave a dangling pointer;
- the fixed 128-byte preview copy is preserved: 128 contiguous constant-offset
  `u8` stores to `r2+0x0..0x7f` with 128 matching loads;
- `classifier` and `maps` sections are **byte-identical** to `ff02c40c…`
  (`4b75ad45…`, `0982bc48…`); `guard_ingress`/`guard_egress` and the compiler
  builtins are instruction-for-instruction identical; only `observe` changed;
- `.rel.text` bytes differ **only** because code offsets shifted with growth: the
  relocation **target sequence is identical** (`COUNTERS`×15, `SCOPE_COUNT`,
  `SCOPES`, `memset`×7, `EVENTS`). No new map, global or external call.

### Helper 39 semantics, bound and coverage honesty

Helper id is **39 (0x27)**, not 44 (`/usr/include/linux/bpf.h:6042`, Aya 0.3.0
`x86_64/helpers.rs:366-370`); it is available to `sched_cls`/TCX
(`tc_cls_act_func_proto`), the length is `ARG_ANYTHING` (a dynamic bounded length
is legal), and the helper linearises/unclones the requested prefix and
**invalidates direct packet pointers**. `pskb_may_pull_reason` fails when
`len > skb->len`; the code clamps, so that case is unreachable.

`pull_data(len)` is `skb->data`-relative while the egress read is
`BPF_HDR_START_NET`-relative, so the exact guarantee is the inequality:

```
captured iff  L2 + payload_offset + min(payload_len,128) <= min(skb->len, 320)
```

Two consequences that replace the looser "18+60+60+128 = 266" narrative:

1. if `skb->len <= 320`, the whole packet is pulled, so the retry **cannot fail**
   for any packet the classifier already accepted;
2. if `skb->len > 320`, the full 128-byte preview is still guaranteed for any
   `L2 <= 72` at maximum headers (`120 + 128 + 72 = 320`), i.e. more headroom than
   the 266 sum implies.

Payload ends beyond the pulled prefix, `L2 > 72` layouts, failed pulls and
`ENOMEM` remain explicit, counted gaps (`payload_read_failed`); no universal
nonlinear-coverage claim is made. UDP payloads are linear, so the pull does not
fire for UDP; **no UDP behaviour change or claim** follows.

### Static predicates and host evidence

| Check | Result |
|---|---|
| `scripts/check-ebpf-b3.py` | 10 helper 26/68 callsites, every lower bound ≥ 1 (new sites 885/902 = 1) — pass; non-vacuous (doctored `r4 = 0` → sites report 0, exit 1) |
| `scripts/check-ebpf-copy.py` | 128 contiguous `u8` stores `r2+0x0..0x7f`, no dynamic store — pass; non-vacuous (one store deleted → fail) |
| Host RED | 37 passed / **6 failed**, exactly the nonlinear egress expectations |
| Host GREEN | **43 passed / 0** (`cargo test --locked`) |
| ABI (`hydra-ebpf-common`) | **19 passed / 0** |
| `clippy -D warnings` (host harness) | clean |
| `rustfmt --check` | clean; **current** logs recaptured during integration (`fmt-kernel-current.log`, `fmt-host-current.log`, both empty) |

The `FragReader` host model fails reads beyond the linear tail and raises the
linear end on `pull_data` without changing frame bytes; it is non-vacuous and
faithful to helper 68's contract. It is a **host model** and cannot express page
frags, `frag_list`, GSO, the real `skb->data`/`network_header` relationship, the
verifier's pointer-invalidation rules or `ENOMEM`.

### Build, publication and embedded identity (integration record)

- The candidate was built twice from the same absolute checkout path with a fresh
  `CARGO_TARGET_DIR`, `CARGO_NET_OFFLINE=true` and the isolated
  `nightly-2026-10-23` toolchain; both produced 182 368 B / `013e95e4…`.
  Same-path reproducibility only (known N1: the object hash is path-sensitive in
  debug/BTF); a copied-tree build must not be used to "verify" the pin.
- The integration pass promoted **the exact reviewed bytes** to
  `target/generated/hydra-ebpf/guard-ebpf.o` plus sidecar using the existing
  same-directory temp + `sync` + `rename` publication procedure (no rebuild, no
  flag or codegen change). Promoted SHA/size were re-verified, and the sidecar
  matches (`ca893c3d…`).
- `cargo build -p hydra-guard --features kernel --release` (fresh isolated target,
  offline, sequential) embedded those bytes: the build script exported
  `HYDRA_GUARD_EBPF_SHA256=013e95e4…`, `embed_object.py` found exactly one
  `EM_BPF` object at offset 495278, size 182368, and `cmp` against the candidate
  is byte-identical.

### Findings, graded by actual effect

No P1 (load-blocking) and no P2 (capture-correctness-blocking) findings.

- **P3-1 / N10 — no object-level predicate for the helper-39 length.** The
  length is `min(skb->len, 320)`, the helper takes `ARG_ANYTHING` and the constant
  is protected by a compile-time assert. A future edit that bypassed both would
  cause a bounded performance regression (linearise up to `skb->len`, `ENOMEM`
  counted), not a memory-safety, verifier or byte-integrity defect. **Deferred**:
  do not add a new static script in this integration; record it as a build-time
  predicate follow-up before the pattern is reused.
- **P3-2 — the earlier cited fmt logs were stale.** The review found
  `evidence/fmt-*.log` contained pre-format diffs. Current
  `rustfmt --check --edition 2024` on `classify.rs`, `kernel.rs`, `capture.rs`,
  `action.rs`, `programs.rs`, `main.rs`, `maps.rs` and
  `hydra-ebpf-common/src/lib.rs`, and on the host-test sources, is **empty (rc 0)**;
  the current logs are `logs/fmt-kernel-current.log` and
  `logs/fmt-host-current.log` under the integration evidence directory.
- **P3-3 — the bound narrative was looser than the code.** The exact inequality
  above is now the recorded wording; do not restate it as a fixed 266 sum or as
  "L2 must be ≤ 18".
- **Note (not a finding)** — `.rel.text` bytes differ while the relocation target
  sequence is identical (offsets moved with code growth). This is not a contract
  change.

### Runtime status (unchanged, explicitly NOT RUN)

Verifier load of `013e95e4…`, TCX attach/chain, capture, byte integrity,
`SIGKILL` cleanup, UDP, saturation, mirroring and production readiness are **NOT
RUN**. The run-6 predictions (non-zero ServerToClient messages, `0` residual
`kernel_payload_read_failed`, `preview_truncated` 6/run, `durable_seq` 40) are
**predictions from the emitted code, not measurements**. A non-zero residual
`kernel_payload_read_failed` or `preview_truncated` still at 3/run after the fix
must be investigated before any completeness claim.
