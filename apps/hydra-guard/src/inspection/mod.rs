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
pub fn parse_proto_mode(value: i32) -> ModeDecision {
    match v1::InspectionMode::try_from(value) {
        Ok(v1::InspectionMode::Observe) => ModeDecision::Accepted(Mode::Observe),
        Ok(v1::InspectionMode::Shadow) => ModeDecision::Refused(ModeError::unsupported("shadow")),
        Ok(v1::InspectionMode::Fast) => ModeDecision::Refused(ModeError::unsupported("fast")),
        Ok(v1::InspectionMode::StrictResponse) => {
            ModeDecision::Refused(ModeError::unsupported("strict_response"))
        }
        Ok(v1::InspectionMode::Inline) => ModeDecision::Refused(ModeError::unsupported("inline")),
        Ok(v1::InspectionMode::Unspecified) | Err(_) => {
            ModeDecision::Refused(ModeError::unsupported("unspecified"))
        }
    }
}

/// The modes this build actually implements. OBSERVE is always listed; a
/// stricter mode is added only after its kernel decision path and gates exist.
pub fn supported_modes(_kernel: &dyn KernelBackend) -> Vec<v1::InspectionMode> {
    vec![v1::InspectionMode::Observe]
}

/// Conversion from the wire mode into the enforcement plan value.
pub fn wire_mode(mode: Mode) -> v1::InspectionMode {
    match mode {
        Mode::Observe => v1::InspectionMode::Observe,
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
        for mode in ["shadow", "fast", "strict_response", "inline", "banana"] {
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
        assert!(matches!(
            parse_proto_mode(v1::InspectionMode::Observe as i32),
            ModeDecision::Accepted(_)
        ));
    }

    #[test]
    fn supported_modes_never_advertise_strict() {
        let backend = crate::capture::kernel::UnavailableKernel::new();
        let modes = supported_modes(&backend);
        assert_eq!(modes, vec![v1::InspectionMode::Observe]);
        assert!(!modes.contains(&v1::InspectionMode::StrictResponse));
    }
}
