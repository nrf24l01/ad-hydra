//! Capability validation for a `service/backend/action` tuple.
//!
//! A backend string is not proof that an action is enforceable. This module derives what a rule
//! actually needs from the backend and refuses the rule when the backend cannot provide it, instead
//! of silently reordering or weakening it.

use crate::{CompileError, invalid};
use hydra_domain::{
    Action, BackendKind, Capability, Expression, InspectionMode, InspectionScope, Mode, Rule,
    Service,
};

/// Fields whose value is available from packet metadata alone, without reconstructing a stream.
fn is_packet_local(field: &str) -> bool {
    matches!(
        field,
        "network.src_ip"
            | "network.src_port"
            | "network.dst_ip"
            | "network.dst_port"
            | "transport.kind"
            | "direction"
    )
}

/// True when the expression reads bytes that only exist after stream reconstruction/decoding.
fn needs_stream(expression: &Expression) -> bool {
    match expression {
        Expression::Scoped { scoped, .. } => needs_stream(scoped),
        Expression::All { all } => all.iter().any(needs_stream),
        Expression::Any { any } => any.iter().any(needs_stream),
        Expression::Not { not } => needs_stream(not),
        Expression::Predicate { field, .. } => !is_packet_local(field),
    }
}

fn is_enforcing(action: &Action) -> bool {
    matches!(
        action,
        Action::Block { .. }
            | Action::DropConnection
            | Action::DropDatagram
            // Packet INLINE drop: only a backend with synchronous enforcement
            // can honour it; asynchronous observation may never pretend to.
            | Action::DropPacket
    )
}

/// The effective action, unwrapping a rate limit to the action it performs when exceeded.
fn enforcement(action: &Action) -> &Action {
    match action {
        Action::RateLimit { on_exceed, .. } => on_exceed.as_ref(),
        other => other,
    }
}

/// Capabilities a rule needs in order to mean what its author asked for.
fn required(rule: &Rule, service: &Service) -> Vec<Capability> {
    let mut required = vec![Capability::PacketMetadata];
    if needs_stream(&rule.expression) {
        required.push(Capability::StreamRegex);
    }
    let enforcement = enforcement(&rule.action);
    if matches!(enforcement, Action::Block { .. }) {
        required.push(Capability::SyntheticHttpStatus);
    }
    // A shadow rule never enforces, so it never needs an enforcement capability. Which
    // enforcement capability is required depends on the *service's* backend, not on a rule string.
    if rule.mode == Mode::Enforce && is_enforcing(enforcement) {
        required.push(match service.backend_kind() {
            BackendKind::Proxy => Capability::BufferedEnforcement,
            BackendKind::Guard => Capability::SynchronousEnforcement,
        });
    }
    // DropPacket is only meaningful where a packet can be held and dropped in
    // the kernel path. Buffered proxy enforcement forwards whole messages and
    // can never promise a packet-level drop, whatever its other capabilities.
    if rule.mode == Mode::Enforce && matches!(enforcement, Action::DropPacket) {
        required.push(Capability::SynchronousEnforcement);
    }
    required
}

fn describe(service: &Service) -> String {
    let mode = service
        .inspection_mode()
        .map_or_else(|| "buffered".to_string(), |mode| mode.as_str().to_string());
    format!("{}/{}", service.backend_kind().as_str(), mode)
}

/// Reject a rule the backend cannot honour, naming the missing capability and the mode.
pub(crate) fn validate(rule: &Rule, service: &Service) -> Result<(), CompileError> {
    // STRICT_RESPONSE has not passed its acceptance gates; refuse it before it can reach any
    // backend rather than letting a data plane discover it later.
    if let Some(mode) = service.inspection_mode()
        && !mode.is_available()
    {
        return Err(invalid(&format!(
            "filter {} requires inspection_mode {}, which is unavailable",
            rule.id,
            mode.as_str()
        )));
    }
    // INLINE is packet-level by construction: one queued packet can be
    // dropped, but the connection cannot be terminated and stream-scope bytes
    // are never the bytes of this packet. Refusing these combinations keeps an
    // applied inline snapshot honest instead of silently downgrading actions.
    if service.inspection_mode() == Some(InspectionMode::Inline) {
        if matches!(enforcement(&rule.action), Action::DropConnection) {
            return Err(invalid(&format!(
                "filter {} requires drop_connection, which inline packet enforcement cannot \
                 honour: dropping one packet never terminates a TCP connection",
                rule.id
            )));
        }
        let stream_scoped = rule
            .inspection
            .as_ref()
            .is_some_and(|spec| matches!(spec.scope, InspectionScope::StreamWindow));
        if rule.mode == Mode::Enforce && is_enforcing(enforcement(&rule.action)) && stream_scoped {
            return Err(invalid(&format!(
                "filter {} enforces from a stream-window scope, which inline packet enforcement \
                 cannot honour synchronously: the window is not the bytes of the queued packet",
                rule.id
            )));
        }
    }
    let available = service.backend.capabilities();
    for capability in required(rule, service) {
        if !available.contains(&capability) {
            return Err(invalid(&format!(
                "filter {} requires capability {}, which {} does not provide",
                rule.id,
                capability_name(capability),
                describe(service)
            )));
        }
    }
    Ok(())
}

/// Stable wire-ish name for a capability, used in operator-facing errors.
pub fn capability_name(capability: Capability) -> &'static str {
    match capability {
        Capability::PacketMetadata => "packet_metadata",
        Capability::PacketLocalLiteral => "packet_local_literal",
        Capability::StreamRegex => "stream_regex",
        Capability::PythonChecker => "python_checker",
        Capability::SyntheticHttpStatus => "synthetic_http_status",
        Capability::DiagnosticTag => "diagnostic_tag",
        Capability::CaptureCompleteness => "capture_completeness",
        Capability::SynchronousEnforcement => "synchronous_enforcement",
        Capability::BufferedEnforcement => "buffered_enforcement",
        Capability::ResponseSuppression => "response_suppression",
    }
}

/// The capability set a service currently advertises, for the UI badge.
pub fn service_capabilities(service: &Service) -> &'static [Capability] {
    service.backend.capabilities()
}

/// Convenience for a backend/mode pair without a full service, e.g. a create-form preview.
pub fn capabilities_for(kind: BackendKind, mode: Option<InspectionMode>) -> &'static [Capability] {
    Capability::for_backend(kind, mode)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hydra_domain::FieldValue;

    #[test]
    fn packet_local_fields_do_not_need_the_stream() {
        for field in [
            "network.src_ip",
            "network.src_port",
            "network.dst_ip",
            "network.dst_port",
            "transport.kind",
            "direction",
        ] {
            let expression = Expression::Predicate {
                field: field.into(),
                op: hydra_domain::Comparison::Eq,
                value: FieldValue::String("x".into()),
            };
            assert!(!needs_stream(&expression), "{field}");
        }
    }

    #[test]
    fn decoded_fields_need_the_stream() {
        let expression = Expression::Predicate {
            field: "protocol.command".into(),
            op: hydra_domain::Comparison::Eq,
            value: FieldValue::String("GET".into()),
        };
        assert!(needs_stream(&expression));
    }

    #[test]
    fn a_rate_limit_is_judged_by_the_action_it_performs() {
        let action = Action::RateLimit {
            key: "network.src_ip".into(),
            requests: 10,
            window_ms: 1_000,
            on_exceed: Box::new(Action::DropConnection),
        };
        assert!(is_enforcing(enforcement(&action)));
    }
}
