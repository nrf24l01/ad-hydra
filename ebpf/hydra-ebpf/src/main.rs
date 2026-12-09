//! Hydra Guard TCX observation programs.
//!
//! Two `SchedClassifier` programs are exported (`guard_ingress` and
//! `guard_egress`). Both always return the non-terminating `TCX_NEXT`
//! (`TC_ACT_UNSPEC`, -1) action: this object observes service-scoped traffic and
//! never changes packet bytes, ports, routing, the TCX chain or the classic tc
//! filter/action path, and carries no verdict. `TC_ACT_OK` (0) would be
//! `TCX_PASS`, a terminating action, so it is not used. Kernel decisions are
//! deferred to a later, separately reviewed mode.
//!
//! The crate is standalone (own workspace, own lockfile) and is built for
//! `bpfel-unknown-none` with an isolated nightly. It is not a member of the
//! root workspace, so ordinary workspace builds never need nightly or a BPF
//! toolchain.
//!
//! `unsafe` is denied crate-wide. Only three narrow modules opt back in with a
//! documented reason: `kernel` (BPF helper calls, the read-only `__sk_buff`
//! `ifindex` field and the panic handler), `maps` (Aya's map macros emit
//! `unsafe(...)` attributes) and `programs` (Aya's `#[classifier]` expansion
//! unwraps the kernel-provided context pointer). All classification, event
//! building, scope matching and the observation action are safe,
//! allocation-free code in `classify`/`action`.

#![no_std]
#![no_main]
#![deny(unsafe_code)]
#![deny(missing_docs)]

mod action;
mod capture;
mod classify;
mod kernel;
mod maps;
mod programs;

// The ABI is little-endian and the kernel writes the `#[repr(C)]` record
// directly; refuse to build this object for a big-endian target.
const _: () = assert!(cfg!(target_endian = "little"));
const _: () = assert!(core::mem::size_of::<hydra_ebpf_common::CaptureHeader>() == 80);
const _: () = assert!(core::mem::size_of::<hydra_ebpf_common::CaptureEvent>() == 208);
const _: () = assert!(core::mem::align_of::<hydra_ebpf_common::CaptureEvent>() <= 8);
