# Guard kernel capture — ABI v1 and TCX observation object

**Status:** implemented and statically verified locally on 2026-12-04. The first
object (`673fcf7b…`) was **BLOCKED** by independent review (B1/B2); the second
(`ffd0ba2a…`) for B3 (helper size lower bound 0); the third (`732a71ce…`) for B4
(egress payload size used an L2-inclusive length). A fourth object
(`56585906…`) was shipped in `hydra-guard 16ca775f…`; team1 run 3 (Aya load-only
helper `b4e56d97…`) then proved it is **rejected by the kernel verifier**: both
programs fail at `678: *(u8 *)(r5 +0) = r0`, `invalid write to stack R5 off=0
size=1` (B5 — a variable-length `memcpy` of `event.bytes` whose length the
verifier could not bound). It **cannot load** and must not be deployed. All four
objects are superseded by the current build, which makes the preview copy a fixed
128-byte constant-offset copy (no `memcpy`):

```
target/generated/hydra-ebpf/guard-ebpf.o
size   172408
sha256 ff02c40cd75917720ccc6d08aa2ccb334282710d837f7dc439357a8349fcc94d
```

> **Update 2026-12-05.** The block above is the historical B5 build record. The
> current object is `013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410`
> (182 368 B, source bundle `8c43b9fb…`), which adds the bounded egress
> pull/retry (delta review #5); its host suite is **43** tests and
> `check-ebpf-b3.py` reports **10** callsites. The 33-test/9-callsite values
> below are preserved as the B5 record and are not rewritten.

The **kernel verifier verdict for this new object is UNTESTED** (it needs a real
team1 `--phase load-only` run through the Aya helper); TCX attachment, packet
capture, byte-integrity, the TCX-chain regression and `SIGKILL` cleanup are also
**NOT RUN**. No Hydra/Guard process, capture fixture, e2e, network runtime or
privileged operation was run by this work. B1–B5 details and evidence are in
`docs/guard-kernel-review-response.md`; the loader diagnosis is in
`docs/guard-loader-compatibility.md`.

**Owner area:** `crates/hydra-ebpf-common/`, `ebpf/hydra-ebpf/`,
`scripts/build-ebpf.sh`, `scripts/check-ebpf-b3.py`, this record and
`docs/guard-kernel-review-response.md`. The root workspace, `hydra-wire`, Guard,
Core, Domain, mirroring, frontend and the shared `DECISIONS.md` were not edited.

## 1. Delivered files

| Path | Purpose |
|---|---|
| `crates/hydra-ebpf-common/Cargo.toml` | standalone manifest, zero dependencies |
| `crates/hydra-ebpf-common/src/lib.rs` | ABI constants, `CaptureHeader`, `CaptureEvent`, `DecodedCapture`, decode errors |
| `crates/hydra-ebpf-common/src/codec.rs` | explicit little-endian encode/decode and validation |
| `crates/hydra-ebpf-common/src/scope.rs` | `ScopeKey`, single scope encoder/matcher helpers |
| `crates/hydra-ebpf-common/src/tests.rs` | 19 layout/codec/coverage/scope tests |
| `ebpf/hydra-ebpf/Cargo.toml` | standalone kernel workspace and lockfile |
| `ebpf/hydra-ebpf/.cargo/config.toml` | `bpfel-unknown-none`, `-Z build-std=core`, `bpf-linker`, BTF |
| `ebpf/hydra-ebpf/rust-toolchain.toml` | documented nightly pin |
| `ebpf/hydra-ebpf/src/main.rs` | `no_std`, `no_main`, crate-level unsafe policy |
| `ebpf/hydra-ebpf/src/action.rs` | non-terminating `TCX_NEXT` observation action (host-tested) |
| `ebpf/hydra-ebpf/src/classify.rs` | safe bounded IPv4/TCP/UDP classifier, event builder, scope matcher and 18 host tests |
| `ebpf/hydra-ebpf/src/kernel.rs` | narrow unsafe boundary: BPF helpers, `__sk_buff.ifindex`, panic handler |
| `ebpf/hydra-ebpf/src/maps.rs` | `SCOPES`, `SCOPE_COUNT`, `EVENTS`, `COUNTERS` |
| `ebpf/hydra-ebpf/src/capture.rs` | per-packet pipeline and bounded counters |
| `ebpf/hydra-ebpf/src/programs.rs` | `guard_ingress`, `guard_egress` classifiers returning `TCX_NEXT` |
| `ebpf/hydra-ebpf/host-tests/` | host harness that compiles the exact `classify.rs`/`action.rs` with std |
| `scripts/build-ebpf.sh` | isolated build + per-function action check + helper allow-list + atomic publish |

## 2. Published ABI v1

`hydra-ebpf-common` is `no_std`, has zero dependencies, forbids unsafe code and
does not implement Aya `Pod`; userspace must call `decode`, never transmute.

| Export | Meaning |
|---|---|
| `ABI_VERSION = 1` | ABI version |
| `MAX_SCOPES = 32` | scope table entries |
| `SCOPE_WORDS = 4` | `u64` words per scope |
| `SCOPE_TABLE_WORDS = 128` | flat `SCOPES` value words |
| `MAX_CAPTURE_BYTES = 128` | payload preview |
| `HEADER_SIZE = 80`, `EVENT_SIZE = 208` | ring record sizes |
| `KIND_CAPTURE = 1` | record kind |
| `TRANSPORT_TCP = 6`, `TRANSPORT_UDP = 17` | transport values |
| `DIRECTION_INGRESS = 1`, `DIRECTION_EGRESS = 2` | direction values |
| `FAMILY_IPV4 = 4`, `FAMILY_IPV6 = 6` | decodable families (kernel emits IPv4 only) |
| `COUNTER_SLOTS = 8`, `COUNTER_*` | counter slots and meanings |
| `COUNTER_NAMES` | stable diagnostic names |
| `CaptureHeader`, `CaptureEvent` | `#[repr(C)]` wire structs |
| `DecodedCapture`, `RecordCoverage` | validated borrowed view and `Complete`/`Partial` |
| `DecodeError`, `decode(&[u8])` | validation and decoding |
| `ScopeKey`, `ScopeError` | scope tuple and validation |
| `scope_words`, `validate_scope`, `decode_scope_words`, `scope_matches`, `encode_scope_table` | single scope encoding/matching path |

Wire layout is fixed and asserted by `offset_of!` / `size_of!` tests:

```
 0  u16 abi_version      16 [u8;16] src_addr      56 u16 captured_len
 2  u8  kind             32 [u8;16] dst_addr      58 u16 original_len
 3  u8  transport        48 u32 seq               60 u16 payload_offset
 4  u8  direction        52 u32 ack               62 u16 payload_len
 5  u8  family           64 u64 timestamp_ns      72 u32 cpu
 6  u8  tcp_flags        76 u32 reserved2
 7  u8  reserved (0)      8 u32 ifindex
12  u16 src_port         14 u16 dst_port
```

All multi-byte fields are **little-endian**. `CaptureEvent` appends
`bytes: [u8; 128]` at offset 80 and is 208 bytes, align 8.

### Length semantics (approved fields, narrow reference ruling)

`payload_offset` and `original_len` are measured from the **start of the IPv4
header**, not the Ethernet frame:

* `payload_offset` = IPv4 header length + TCP/UDP header length.
* `payload_len` = original transport payload length.
* `original_len` = `payload_offset + payload_len` (IPv4 total length for TCP;
  IP header + UDP length for UDP).
* `captured_len` ≤ 128 and ≤ `payload_len`.

Therefore a record is truncated exactly when `captured_len < payload_len`,
which is the approved `payload_offset + captured_len < original_len` rule.
Ethernet padding cannot change completeness. A zero-length UDP datagram has
`payload_len == 0`, `captured_len == 0` and `original_len == payload_offset`; it
is **complete**, not a gap. Zero captured bytes with non-zero `payload_len` is
explicit truncation and must never yield a definitive negative for unseen
bytes.

`decode` rejects: wrong size, wrong `abi_version`, unknown `kind`, transport,
direction or family, `ifindex == 0`, either port `0`, `captured_len > 128`,
`captured_len > payload_len`, `original_len != payload_offset + payload_len`,
non-zero `reserved`/`reserved2`, and non-zero IPv4 address tail bytes. It
returns the payload prefix exactly `captured_len` long; tail bytes are ignored.

### Scope encoding

`SCOPES` value = 128 `u64` words = at most 32 scopes × 4 words.

```
word0 = ifindex | family<<32 | transport<<40 | port<<48
word1 = LE bytes addr[0..8]
word2 = LE bytes addr[8..16]
word3 = 0
```

`scope_words` is the only encoder. The kernel builds a `ScopeKey` from the
packet's local endpoint (ingress destination, egress source) and compares the
four words against the table; userspace uses `encode_scope_table` so it cannot
diverge. IPv4 addresses occupy `addr[0..4]` with a zero tail.

### Maps and programs (exact ELF names)

| Name | Definition | Meaning |
|---|---|---|
| `SCOPES` | `Array<[u64; 128]>`, 1 entry, 1024 B value | flat scope table |
| `SCOPE_COUNT` | `Array<u32>`, 1 entry | valid scopes, 0..=32 |
| `EVENTS` | `RingBuf`, 1 MiB | 208-byte records |
| `COUNTERS` | `PerCpuArray<u64>`, 8 entries | counters below |

| Program | Section | Return |
|---|---|---|
| `guard_ingress` | `classifier` | `TCX_NEXT` (`TC_ACT_UNSPEC`, -1) on every path |
| `guard_egress` | `classifier` | `TCX_NEXT` (`TC_ACT_UNSPEC`, -1) on every path |

`TC_ACT_OK` (0) is `TCX_PASS`, a **terminating** action: it ends the TCX chain
and skips later TCX programs and the classic tc filter/action path. OBSERVE must
not do that, so both programs return `TCX_NEXT` on every path (scope hit, scope
miss, decode error, ring full). This is a correction of the blocked first
object; see `docs/guard-kernel-review-response.md` (B1).

Counter slots: `0 packets_seen`, `1 scope_matched`, `2 scope_miss`,
`3 unsupported_shape`, `4 config_invalid`, `5 reserve_failed`,
`6 preview_truncated`, `7 payload_read_failed`. `preview_truncated` is
incremented only after a successful ring submit, so it counts truncated records
that actually reached userspace; a truncated record dropped by a failed reserve
appears only in `reserve_failed`.

## 3. Kernel behavior (observation only)

* Ingress: Ethernet (14 B), one optional VLAN/QinQ tag (4 B), IPv4. Egress:
  IPv4 at offset 0 because egress reads relative to the network header
  (`bpf_skb_load_bytes_relative`, `BPF_HDR_START_NET`); an L2 header being
  present or absent at that hook does not change classification.
* Bounded classification: IPv4 version/IHL, total length, fragment bits, TCP
  data offset or UDP length, packet bounds; IPv4 options and TCP options shift
  the payload offset correctly.
* Header reads use a **fixed-size** transport header per branch (20 for TCP, 8
  for UDP, 18 for the Ethernet+VLAN probe, 20 for IPv4) after an explicit
  `l4_capacity < header_want` check, so the size passed to the helper is a
  compile-time constant and a short/zero L4 region returns `Truncated` without a
  read. This fixes B2 (egress zero/short UDP under the strict relative helper) and
  is the B3 constant-size shape.
* The **payload** read is `classify::read_payload`, shared with the host tests. It
  sizes the read from the validated `want = min(payload_len, MAX_CAPTURE_BYTES)`,
  **not** a packet-length estimate: for egress `packet_len()` is `skb->len`
  (L2-inclusive) while reads are network-relative, so subtracting an L3-relative
  offset overstates the payload by the L2 length (B4). `captured_len = min(read,
  want)`; a zero-length payload emits a complete record with **no** helper call.
  If the egress read fails (nonlinear payload), one bounded
  `bpf_skb_pull_data` (helper 39) of `min(skb->len, 320)` is followed by exactly
  one retry; ingress never pulls. A pull/retry failure returns the error and
  `capture::observe` counts `payload_read_failed` with no record (explicit loss).
  The exact preview guarantee is
  `L2 + payload_offset + min(payload_len,128) <= min(skb->len,320)`; payload ends
  beyond that prefix remain an explicit, counted gap. See
  `docs/guard-kernel-review.md` delta #5 and
  `docs/guard-kernel-review-response.md` §2c (B4).
* The **preview copy** into the record is a fixed 128-byte constant-size copy
  (`bytes: *payload`), not a `while index < captured` loop (B5). The earlier loop
  was lowered by LLVM into a variable-length `memcpy` whose length the verifier
  could not bound to the 128-byte destination; the kernel rejected the stack write
  at team1 run 3. The fixed copy emits 128 contiguous constant-offset byte stores
  (`r2+0x0..0x7f`) and no `memcpy`; `read_payload` zero-fills beyond `captured`,
  so the "zero after captured" guarantee is preserved. See §2d (B5).
* Every helper 26/68 callsite passes a size with a proven lower bound `>= 1`
  (literal constant, or `min(payload_len>=1, 128)` behind an emitted
  `if want == 0` guard); `scripts/check-ebpf-b3.py` fails the build otherwise.
  `scripts/check-ebpf-copy.py` fails the build if any dynamic-offset store or a
  `memcpy`/`memmove` relocation reappears. These are static predicates; the
  verifier run is the team1 load-only gate.
* `original_len` is derived from the IPv4 total length and transport header
  length, not the frame length, so Ethernet padding never inflates it.
* IPv6, any fragment, non-TCP/UDP, non-IPv4 and malformed/short headers are
  counted (`unsupported_shape`) and passed unchanged. A packet whose source or
  destination port is 0 is also counted `unsupported_shape` and passed: the ABI
  decoder rejects port 0, so the kernel never emits a record userspace would
  drop. A legitimate portless UDP sender is therefore passed uncaptured, not
  guessed. No application parser, regex, Python, WASM, filesystem or decision
  runs in the kernel.
* A matching packet reserves one 208-byte ring record, copies at most 128
  payload bytes and submits. A failed reserve increments `reserve_failed`; the
  program still returns `TCX_NEXT`. Failed payload reads increment
  `payload_read_failed` and emit no record.
* `timestamp_ns` is `bpf_ktime_get_ns` (monotonic, not wall clock); `cpu` is
  the executing CPU. No locks, sleeps, unbounded maps or service waits.
* The object never calls store/adjust/redirect/verdict helpers. Counters are
  per-CPU and are not a global atomic snapshot.

## 4. Toolchain, pins and build

Pinned isolated tools (official sources only, under `$HOME/.guard-tools`; no
system package, global default toolchain or `/usr` change):

| Tool | Pin | LLVM |
|---|---|---|
| rustc/cargo nightly | `nightly-2026-10-23` → rustc `1.101.0-nightly (7189d39d9 2026-10-22)`, cargo `1.101.0-nightly (15be64aa0 2026-10-20)` | 23.1.4 |
| `bpf-linker` | 0.13.0, `x86_64-unknown-linux-musl` | 23.1.4 |
| crates | `aya-ebpf 0.3.0`, `aya-ebpf-bindings 0.3.0`, `aya-ebpf-cty 0.4.0`, `aya-ebpf-macros 0.4.0` | — |

Install shape actually used:

```sh
# static.rust-lang.org/dist/2026-10-23/{rustc,cargo,rust-std}-nightly-*.tar.xz
# static.rust-lang.org/dist/2026-10-23/rust-src-nightly.tar.xz
#   ./install.sh --prefix="$HOME/.guard-tools/toolchain" --disable-ldconfig
# github.com/aya-rs/bpf-linker/releases/download/v0.13.0/...musl.tar.zst
#   extracted to $HOME/.guard-tools/bin/bpf-linker
```

Build (repository-relative output, isolated target/cargo home):

```sh
scripts/build-ebpf.sh
# -> target/generated/hydra-ebpf/guard-ebpf.o
# -> target/generated/hydra-ebpf/guard-ebpf.o.sha256
```

The script uses `cargo build --release --locked --target bpfel-unknown-none
-Z build-std=core` from `ebpf/hydra-ebpf` with `RUSTC_WRAPPER=` (no cache
wrapper), plus the target rustflags `-C linker=bpf-linker`, `-C link-arg=--btf`
and debuginfo 2. The object crate is a plain bin with no `build.rs`;
`aya-build 0.2.1` (aya-ebpf's build dependency) is not invoked recursively by
this crate. Guard owns the userspace `aya 0.16` loader and TCX attachment. The
root workspace is untouched by this work; integration owns the member/exclude
registration.

After building, the script performs three fail-closed checks before publishing:

1. Per-function disassembly: for each of `guard_ingress` and `guard_egress` the
   value moved into `r0` immediately before the terminating `exit` must be
   `0xffffffff` (`-1` = `TCX_NEXT`); a `0xffffffff` anywhere else cannot satisfy
   it. A negative control with `r0 = 0x0` was rejected.
2. Helper allow-list: every helper call ID in the object must be one of
   `{1,2,5,8,26,68,131,132}` (map lookup/update, ktime, CPU id, skb load bytes,
   skb load bytes relative, ring reserve/submit). No store/adjust/redirect.
3. Atomic publish: the object and its SHA are written to same-directory temp
   files, fsynced and renamed per file; if the SHA cannot be published the object
   is removed. A loader that verifies the SHA before load never sees a torn pair.

## 5. Verification evidence (run locally)

All commands below were executed in this work; nothing else is claimed.

```text
cargo test (hydra-ebpf-common, standalone copy outside the workspace)
  19 passed; 0 failed
cargo test (ebpf/hydra-ebpf/host-tests, exact classify.rs + action.rs source)
  33 passed; 0 failed
cargo clippy --all-targets -- -D warnings (host harness)   clean
rustfmt --check (common + kernel + harness)                 clean
scripts/build-ebpf.sh                                       exit 0, no warnings
  check-ebpf-b3: 9 helper 26/68 callsites, every size lower bound >= 1
  check-ebpf-copy: fixed preview copy: 128 contiguous byte stores to r2+0x0..0x7f
  check-ebpf-copy: no dynamic-offset stores; memcpy/memmove relocation absent
  object target/generated/hydra-ebpf/guard-ebpf.o
  size   172408 bytes
  sha256 ff02c40cd75917720ccc6d08aa2ccb334282710d837f7dc439357a8349fcc94d
```

> **Update 2026-12-05.** This is the B5 build output, preserved. The current
> object `013e95e4…` was promoted from the delta-#5 candidate and the current
> host suite is 43 tests / 10 B3 callsites (see `docs/guard-kernel-review.md`
> delta #5). The counts below describe the B5 build only.

The host harness runs 33 tests: 11 original classifier tests, five B2/port
regressions, six B3 boundary tests, six B4 payload-read regressions, the
linear-region test, three B5 tests (event boundaries captured_len
0/1/127/128/129/u16::MAX, full-pipeline zero-fill beyond captured, header fields),
and one `action.rs` test that both programs' action is -1 (non-terminating). The
RED for B5 is the **actual team1 verifier log** (run 3) plus the static predicate
failing on the old `56585906…` object; the source unit tests pass on the old code
too because the defect is verifier precision, not Rust logic.

Static ELF observations (new object):

* `file`: ELF64 LSB relocatable, **eBPF**, with debug info, not stripped.
* `llvm-readelf -h`: `Machine: EM_BPF`, little endian.
* Sections present: `.text`, `classifier` (0x80), `maps` (0x70), `.BTF`,
  `.BTF.ext`.
* Symbols present: `guard_ingress`, `guard_egress`, `SCOPES`, `SCOPE_COUNT`,
  `EVENTS`, `COUNTERS`.
* `maps` definitions unchanged from the reviewed ABI: `COUNTERS` type 6, key 4,
  value 8, max 8; `EVENTS` type 27, max 1048576; `SCOPES` type 2, key 4,
  value 1024, max 1; `SCOPE_COUNT` type 2, key 4, value 4, max 1.
* Both classifier stubs set `r0 = 0xffffffff` (`-1` = `TCX_NEXT`) before `exit`.
* Helper call IDs in disassembly: 1 (map lookup), 2 (map update), 5 (ktime),
  8 (smp_processor_id), 26 (`skb_load_bytes`, ingress), 68
  (`skb_load_bytes_relative`, egress `BPF_HDR_START_NET`), 131 (ringbuf reserve),
  132 (ringbuf submit). No store/adjust/redirect helper.
* Preview copy is 128 contiguous constant-offset byte stores (`r2+0x0..0x7f`) and
  128 matching constant-offset byte loads (`r1+0x0..0x7f`); no `rA+rB` stores; no
  `memcpy`/`memmove` relocation (B5). Payload read size at both arms is
  `r4 = r6 = min(payload_len, 128)` behind an emitted `if r6 == 0` guard (B4).
* Maximum stack offset `r10 - 440`; call chain `8 + 440 = 448` (< 512).
* Relocations: map pointers (`R_BPF_64_64`) and local `memset` calls
  (`R_BPF_64_32`) to aya-ebpf's own `.text` implementations (all constant length);
  Aya's loader resolves map and call relocations. The `memcpy` builtin remains in
  `.text` but is **unreferenced** (no relocation), so it is not linked or verified.
  This is static inspection only.

## 6. NOT RUN and limitations (explicit)

* **NOT RUN:** BPF verifier acceptance (the authoritative `ARG_CONST_SIZE` and
  stack-write checks), program load, TCX ingress/egress attachment, packet
  observation, byte-integrity, original-port checks, the TCX-chain regression
  (§7 of the review response), saturation/loss behaviour, `SIGKILL`
  auto-detachment, team1 execution. `scripts/check-ebpf-b3.py` and
  `scripts/check-ebpf-copy.py` are static predicates, not the verifier.
* **Loader status (team1 runs 1 and 3):** run 1 used `bpftool`/libbpf 1.3.0 and
  failed at ELF open before the kernel verifier ("legacy map definitions in
  'maps' section … not supported by libbpf v1.0+") — a test-loader
  incompatibility, not an object defect (`docs/guard-loader-compatibility.md`).
  Run 3 used the approved **Aya** load-only helper, loaded the maps, and reached
  `BPF_PROG_LOAD`; the kernel verifier then rejected `56585906…` (B5, §2d). The
  **the review-#5 object `013e95e4…` has not been through the verifier** — that
  needs a real team1 `--phase load-only` run.
* **NOT claimed:** IPv6 capture, multiple VLAN tags, fragments, Docker/bridge/
  DNAT, multiple interfaces, GSO-specific reconstruction, strict/FAST modes,
  mirroring, throughput, latency, RSS or whole-machine resource use.
* Egress uses `BPF_HDR_START_NET`; its exact behaviour on the supported kernel is
  a team1 verifier/attachment check, not a local claim.
* Egress `bpf_skb_load_bytes_relative` is **linear-only**. On a failed egress
  payload read the program issues **one** bounded `bpf_skb_pull_data` (helper 39)
  of `min(skb->len, 320)` and retries **once**; ingress never pulls and
  zero-length payloads never read or pull. The exact guarantee is
  `L2 + payload_offset + min(payload_len,128) <= min(skb->len,320)`. Payload ends
  beyond the pulled prefix, `L2 > 72` layouts, failed pulls and `ENOMEM` remain
  explicit, counted `payload_read_failed` gaps. No full-payload-completeness
  claim is made for arbitrary nonlinear egress traffic, and no performance
  benefit is claimed.
* A packet with source or destination port 0 is passed uncaptured and counted
  `unsupported_shape` to match the ABI decoder; a legitimate portless UDP sender
  is an explicit, documented capture gap, not a silent guess.
* The ring is lossy by design under saturation; loss appears in
  `reserve_failed` (and explicit gaps in Guard), never as a silent success.
* Per-CPU counters require summing in userspace and are not a point-in-time
  global snapshot. `preview_truncated` counts delivered truncated records only.

## 7. Integration notes for the Guard loader peer

1. Load `guard-ebpf.o` as a standard `classifier`/SchedClassifier object;
   resolve programs **by these exact names**: `guard_ingress`, `guard_egress`.
   Verify `guard-ebpf.o.sha256` **before** load. Attach with TCX
   ingress/egress, keep both links fd-owned, do **not** pin. The programs return
   `TCX_NEXT`, so the loader must not add `TC_ACT_OK` or rely on `LinkOrder` to
   make observation transparent; existing tc policy keeps running.
2. Resolve maps by these exact names: `SCOPES`, `SCOPE_COUNT`, `EVENTS`,
   `COUNTERS`. Update order: set `SCOPE_COUNT = 0`, write `SCOPES` (1024-byte
   value from `encode_scope_table`), then set `SCOPE_COUNT = n` (≤ 32);
   teardown sets count 0 first.
3. Drain `EVENTS` in 208-byte records and call
   `hydra_ebpf_common::decode(&record)`; never transmute or read the struct
   directly. Use `direction` to derive local/remote; `coverage()` and
   `truncated_bytes()` are record-level, not flow completeness.
4. Sum `COUNTERS` across CPUs and publish `COUNTER_NAMES`; do not treat a
   zero counter as proof of no loss when the map could not be read.
5. The kernel object contains no attachment, pin, qdisc, netlink, verdict or
   packet-injection code. Guard owns lifecycle, TCX probe, cleanup and all
   error mapping.
6. Register the dependency edges in `scripts/check-architecture.py`:
   `hydra-ebpf-common` has no dependencies, `hydra-guard` may depend on it,
   and `ebpf/hydra-ebpf` stays outside the workspace and depends only on
   `aya-ebpf` plus the ABI crate.

## 8. DECISIONS input (for the integration owner to append)

* **D-K1 — ABI fields preserved; length base defined.** Keep the approved
  80-byte header / 208-byte event fields unchanged. `payload_offset` and
  `original_len` are relative to the IPv4 header and
  `original_len = payload_offset + payload_len`. This preserves the approved
  truncation formula and makes zero-length UDP complete; no renumbering or
  field change.
* **D-K2 — Directional read base.** Ingress reads at the data pointer (Ethernet +
  one optional VLAN); egress reads relative to the network header
  (`BPF_HDR_START_NET`) and parses IPv4 at offset 0. IPv6/fragments/non-TCP-UDP
  are counted unsupported and passed. This is a narrow topology ruling, not an
  IPv6 claim.
* **D-K3 — One map lookup for scopes.** `SCOPES` is one `Array<[u64;128]>`
  value (32 × 4 words) plus `SCOPE_COUNT`; `scope_words` is the single
  encoder/matcher. Word packing is `ifindex | family<<32 | transport<<40 |
  port<<48`, address bytes little-endian in words 1–2, word 3 zero.
* **D-K4 — Isolated object build.** `ebpf/hydra-ebpf` is a standalone workspace
  with its own lock and no `build.rs`; `aya-build` is not invoked recursively.
  Guard owns `aya 0.16`/TCX attachment. Root integration adds
  `crates/hydra-ebpf-common` as a member and excludes `ebpf/hydra-ebpf`.
* **D-K5 — Counter semantics fixed.** The eight counter slots and their names
  are the published diagnostic contract; reserve and payload-read failures are
  explicit loss/rejection counters, not silent successes. `preview_truncated`
  counts delivered truncated records (post-submit).
* **D-K6 — OBSERVE returns `TCX_NEXT`, not `TC_ACT_OK` (architectural
  correction).** `TC_ACT_OK` (0) is `TCX_PASS`, a terminating TCX action that
  ends the chain and skips later TCX programs and the classic tc path. OBSERVE
  must not alter the packet path, so both programs return `TCX_NEXT`
  (`TC_ACT_UNSPEC`, -1) on every path. This replaces the blocked first object's
  `TC_ACT_OK`; the old behavior is not preserved. Recorded here because
  `docs/multi-backend-guard-capture-design.md` still says "always `TC_ACT_OK`"
  and the shared `DECISIONS.md` is integration-owned; the integration owner
  should correct the design line and consolidate this ruling. (I did not edit
  either shared document.)
* **D-K7 — L4 header read is a fixed per-transport size.** The L4 header read is
  a compile-time constant `20` (TCP) or `8` (UDP) into a fixed array, after an
  explicit `l4_capacity < header_want` check. This both keeps B2 semantics
  (zero-length and short UDP classify) and satisfies the verifier's
  `ARG_CONST_SIZE` rule (B3). Ports are read only from the validated minimum
  header; port 0 is passed uncaptured.
* **D-K8 — Helper size lower bound is `>= 1` by construction (B3).** The
  kernel passes `dst.len()` directly to helpers 26/68 with an explicit
  `if size == 0` guard; header reads pass a literal constant and the payload read
  passes `min(payload_len, MAX_CAPTURE_BYTES)` behind an emitted `if want == 0`
  guard, which is `>= 1`. A zero-length payload skips the helper entirely.
  `scripts/check-ebpf-b3.py` fails the build if any callsite's size cannot be
  proven `>= 1`; this is a static prediction and the team1 verifier load is the
  authority.
* **D-K9 — Payload read size is `want`, not a packet-length estimate (B4).** The
  payload preview reads `min(payload_len, MAX_CAPTURE_BYTES)` bytes at
  `l3_offset + payload_offset`, and `captured_len = min(read, want)`. It must not
  subtract an L3-relative offset from `skb->len`, because for egress `skb->len`
  includes the link header while reads are network-relative (`BPF_HDR_START_NET`),
  which overstates the payload by the L2 length and fails short egress reads.
  `__sk_buff` does not expose the L2 length, so a direction-aware estimate is not
  available. On a failed egress read, one bounded `bpf_skb_pull_data` of
  `min(skb->len, 320)` plus exactly one retry covers a linear prefix bounded by
  `L2 + payload_offset + min(payload_len,128) <= min(skb->len,320)`; anything
  beyond it, and a failed pull/retry, yields no record and is counted
  `payload_read_failed` (fail-closed, no over-read, no false-complete). Truncation
  and `original_len` remain pure length properties, independent of padding.
* **D-K10 — Preview copy is a fixed 128-byte constant copy (B5).** `build_event`
  copies the whole `[u8; MAX_CAPTURE_BYTES]` preview (`bytes: *payload`) instead
  of a `while index < captured` loop. LLVM lowered the loop into a variable-length
  `memcpy` whose length the kernel verifier cannot bound to the 128-byte
  destination, so it rejected the stack write (team1 run 3, `invalid write to
  stack R5 off=0 size=1`). The fixed copy is verifier-visible: every store is at a
  compile-time constant offset `0..MAX_CAPTURE_BYTES`. This is a **verifier
  visibility** change, not an ABI change — `MAX_CAPTURE_BYTES`, the header, the
  maps, the program names and `TCX_NEXT` are unchanged, and `read_payload`
  zero-fills beyond `captured` so "zero after captured" is preserved.
  `scripts/check-ebpf-copy.py` fails the build if a dynamic-offset store or a
  `memcpy`/`memmove` relocation reappears.
