//! The single return action of the observation programs.
//!
//! A TCX classifier's return value is an action code. `TCX_PASS` (`TC_ACT_OK`,
//! 0) is **terminating**: the kernel stops the TCX chain and skips the classic
//! tc filter/action path for that packet. `TCX_NEXT` (`TC_ACT_UNSPEC`, -1) is
//! **non-terminating**: later TCX programs and the classic path still run.
//!
//! OBSERVE must never modify the packet path, so both entry points return
//! [`OBSERVER_ACTION`] on every path (scope hit, scope miss, decode error, ring
//! full). This module has no Aya dependency so the exact value is host-tested;
//! `programs.rs` additionally asserts at compile time that it equals Aya's
//! `TC_ACT_UNSPEC`.

/// Non-terminating observation action: `TCX_NEXT` == `TC_ACT_UNSPEC` == -1.
pub const OBSERVER_ACTION: i32 = -1;

/// Return value of `guard_ingress`/`guard_egress`.
#[must_use]
pub const fn observer_action() -> i32 {
    OBSERVER_ACTION
}

#[cfg(test)]
mod tests {
    use super::{OBSERVER_ACTION, observer_action};

    #[test]
    fn observer_action_is_non_terminating_next() {
        // TC_ACT_UNSPEC == TCX_NEXT == -1 on the wire; TC_ACT_OK/TCX_PASS is 0
        // and would terminate the TCX chain.
        assert_eq!(OBSERVER_ACTION, -1);
        assert_eq!(observer_action(), -1);
        assert_ne!(observer_action(), 0);
    }
}
