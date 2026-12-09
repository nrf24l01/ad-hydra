//! TCX classifier entry points.
//!
//! Both programs return the non-terminating [`action::observer_action`]
//! (`TCX_NEXT` == `TC_ACT_UNSPEC` == -1) on every path and never modify the
//! packet: this object is observation only. Returning `TC_ACT_OK` (0) here would
//! be `TCX_PASS`, which terminates the TCX chain and skips later TCX programs and
//! the classic tc filter/action path; OBSERVE must not do that. Aya's
//! `#[classifier]` expansion wraps the kernel context pointer in a `NonNull`;
//! that is the only unsafe code in this module.

#![allow(unsafe_code)]

use aya_ebpf::{macros::classifier, programs::TcContext};
use hydra_ebpf_common::{DIRECTION_EGRESS, DIRECTION_INGRESS};

use crate::{action, capture};

// Tie the published action to the kernel's own constant at build time, so a
// wrong value cannot silently ship.
const _: () = assert!(action::OBSERVER_ACTION == aya_ebpf::bindings::TC_ACT_UNSPEC);

/// Ingress observation program (`classifier` section, program name
/// `guard_ingress`). Returns `TCX_NEXT`; never terminates the TCX chain.
#[classifier]
pub fn guard_ingress(ctx: TcContext) -> i32 {
    capture::observe(&ctx, DIRECTION_INGRESS);
    action::observer_action()
}

/// Egress observation program (`classifier` section, program name
/// `guard_egress`). Returns `TCX_NEXT`; never terminates the TCX chain.
#[classifier]
pub fn guard_egress(ctx: TcContext) -> i32 {
    capture::observe(&ctx, DIRECTION_EGRESS);
    action::observer_action()
}
