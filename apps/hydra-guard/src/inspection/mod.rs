//! Kernel/userspace capability boundary and the supported-mode gate.
//!
//! This module owns the answer to two separate questions:
//!
//! * *What mode did the operator request?* [`Mode::parse`] refuses anything
//!   other than OBSERVE with a typed error. SHADOW/FAST/STRICT_RESPONSE are not
//!   implemented in this slice and are never silently downgraded.
//! * *What can this build do?* [`capabilities`] derives the supported mode list
//!   from the actual kernel backend, so `GuardStatus.supported_inspection_modes`
//!   never advertises a mode without an implementation.

use crate::enforcement::{KernelBackend, Mode, ModeError};

pub mod python;
pub mod rules;
use hydra_wire::v1;

/// Stable negotiation outcome for a requested mode.
pub enum ModeDecision {
    Accepted(Mode),
    Refused(ModeError),
}

/// Parse an operator/Core-supplied mode string. Accepts only the implemented
/// slice; returns a typed refusal for everything else.
pub fn parse_mode(requested: &str) -> ModeDecision {
    match requested {
        "observe" => ModeDecision::Accepted(Mode::Observe),
        other => ModeDecision::Refused(ModeError::unsupported(leak(other))),
    }
}

/// Parse a protobuf `InspectionMode`. An unspecified mode is refused because the
/// domain model already requires an explicit mode for Guard services.
/// INLINE is parsed whenever this build carries the decision path; snapshot
/// validation still refuses it when the operator disabled it.
pub fn parse_proto_mode(value: i32) -> ModeDecision {
    match v1::InspectionMode::try_from(value) {
        Ok(v1::InspectionMode::Observe) => ModeDecision::Accepted(Mode::Observe),
        Ok(v1::InspectionMode::Shadow) => ModeDecision::Refused(ModeError::unsupported("shadow")),
        Ok(v1::InspectionMode::Fast) => ModeDecision::Refused(ModeError::unsupported("fast")),
        Ok(v1::InspectionMode::StrictResponse) => {
            ModeDecision::Refused(ModeError::unsupported("strict_response"))
        }
        Ok(v1::InspectionMode::Inline) => {
            if cfg!(feature = "inline") {
                ModeDecision::Accepted(Mode::Inline)
            } else {
                ModeDecision::Refused(ModeError::unsupported("inline"))
            }
        }
        Ok(v1::InspectionMode::Unspecified) | Err(_) => {
            ModeDecision::Refused(ModeError::unsupported("unspecified"))
        }
    }
}

/// The modes this build actually implements. OBSERVE is always listed; INLINE
/// is added only in builds with the compiled decision path. A stricter mode
/// appears only after its decision path and gates exist.
pub fn supported_modes(_kernel: &dyn KernelBackend) -> Vec<v1::InspectionMode> {
    let mut modes = vec![v1::InspectionMode::Observe];
    if cfg!(feature = "inline") {
        modes.push(v1::InspectionMode::Inline);
    }
    modes
}

/// Conversion from the wire mode into the enforcement plan value.
pub fn wire_mode(mode: Mode) -> v1::InspectionMode {
    match mode {
        Mode::Observe => v1::InspectionMode::Observe,
        Mode::Inline => v1::InspectionMode::Inline,
    }
}

fn leak(value: &str) -> &'static str {
    // Mode strings come from a closed set of protobuf enum names, so a static
    // table avoids retaining client input.
    match value {
        "shadow" => "shadow",
        "fast" => "fast",
        "strict_response" => "strict_response",
        "inline" => "inline",
        _ => "unspecified",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_observe_is_accepted() {
        assert!(matches!(
            parse_mode("observe"),
            ModeDecision::Accepted(Mode::Observe)
        ));
        for mode in ["shadow", "fast", "strict_response", "banana"] {
            match parse_mode(mode) {
                ModeDecision::Refused(error) => assert_eq!(error.code, "unsupported_mode"),
                ModeDecision::Accepted(_) => panic!("{mode} must be refused"),
            }
        }
        for value in [
            v1::InspectionMode::Shadow as i32,
            v1::InspectionMode::Fast as i32,
            v1::InspectionMode::StrictResponse as i32,
            v1::InspectionMode::Unspecified as i32,
            99,
        ] {
            assert!(matches!(parse_proto_mode(value), ModeDecision::Refused(_)));
        }
        // INLINE is parsed exactly when this build carries the decision path.
        if cfg!(feature = "inline") {
            assert!(matches!(
                parse_proto_mode(v1::InspectionMode::Inline as i32),
                ModeDecision::Accepted(Mode::Inline)
            ));
        } else {
            match parse_proto_mode(v1::InspectionMode::Inline as i32) {
                ModeDecision::Refused(error) => assert_eq!(error.code, "unsupported_mode"),
                ModeDecision::Accepted(_) => panic!("inline must be refused without the feature"),
            }
        }
        assert!(matches!(
            parse_proto_mode(v1::InspectionMode::Observe as i32),
            ModeDecision::Accepted(_)
        ));
    }

    #[test]
    fn supported_modes_never_advertise_strict() {
        let backend = crate::capture::kernel::UnavailableKernel::new();
        let modes = supported_modes(&backend);
        assert_eq!(
            modes,
            if cfg!(feature = "inline") {
                vec![v1::InspectionMode::Observe, v1::InspectionMode::Inline]
            } else {
                vec![v1::InspectionMode::Observe]
            }
        );
        assert!(!modes.contains(&v1::InspectionMode::StrictResponse));
    }
}
