use crate::Transport;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum FieldValue {
    String(String),
    Int(#[serde(with = "crate::decimal")] i64),
    Uint(#[serde(with = "crate::decimal")] u64),
    Double(f64),
    Bool(bool),
    Bytes(Vec<u8>),
    Object(BTreeMap<String, FieldValue>),
    List(Vec<FieldValue>),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Comparison {
    Eq,
    Ne,
    Contains,
    Prefix,
    Regex,
    Gt,
    Lt,
    In,
    NotIn,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleDirection {
    ClientToServer,
    ServerToClient,
}
impl RuleDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientToServer => "client_to_server",
            Self::ServerToClient => "server_to_client",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Expression {
    Scoped {
        direction: RuleDirection,
        scoped: Box<Expression>,
    },
    All {
        all: Vec<Expression>,
    },
    Any {
        any: Vec<Expression>,
    },
    Not {
        not: Box<Expression>,
    },
    Predicate {
        field: String,
        op: Comparison,
        value: FieldValue,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Shadow,
    Enforce,
}
/// Which evaluator executes a rule's content predicate. Absent means native REGEX.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterType {
    #[default]
    Regex,
    Python,
}
/// Where a content rule's bytes come from. Absent inspection on a rule means
/// legacy fields semantics — never packet content inferred from the backend.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectionScope {
    /// One complete queued transport payload (NFQUEUE packet INLINE).
    PacketPayload,
    /// Entire UDP datagram after validated reassembly.
    Datagram,
    /// Explicit bounded byte window of a reconstructed direction stream.
    StreamWindow,
    /// Existing metadata/field semantics; not converted to content scopes.
    LegacyFields,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectionDirection {
    #[default]
    Both,
    ClientToServer,
    ServerToClient,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectionFallback {
    Allow,
    Deny,
}
/// Versioned content-inspection parameters attached to a rule. Fixed byte
/// dialect `hydra_bytes_v1`: case-sensitive byte matching unless
/// `case_insensitive` with ASCII folding, dot excludes newline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectionSpec {
    pub version: u16,
    pub scope: InspectionScope,
    #[serde(default)]
    pub direction: InspectionDirection,
    pub on_incomplete: InspectionFallback,
    pub on_error: InspectionFallback,
    /// Only valid with `StreamWindow`; nonzero; locally capped by Guard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_bytes: Option<u32>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Allow,
    Alert,
    Tag {
        tag: String,
    },
    Log,
    Block {
        http_status: u16,
    },
    DropConnection,
    DropDatagram,
    /// Drop the current queued packet only (Guard INLINE). TCP may retransmit;
    /// no connection termination or message rollback is promised.
    DropPacket,
    RateLimit {
        key: String,
        requests: u32,
        window_ms: u64,
        on_exceed: Box<Action>,
    },
}

impl Action {
    /// Stable snake_case name for diagnostics and audit records; payload
    /// details stay out of the name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Alert => "alert",
            Self::Tag { .. } => "tag",
            Self::Log => "log",
            Self::Block { .. } => "block",
            Self::DropConnection => "drop_connection",
            Self::DropDatagram => "drop_datagram",
            Self::DropPacket => "drop_packet",
            Self::RateLimit { .. } => "rate_limit",
        }
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub service_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_service_ids: Vec<String>,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub mode: Mode,
    pub priority: u32,
    pub expression: Expression,
    pub action: Action,
    pub backend: String,
    pub expires_at_ms: Option<u64>,
    /// Evaluator kind; absent in legacy JSON means REGEX.
    #[serde(default, skip_serializing_if = "FilterType::is_default")]
    pub filter_type: FilterType,
    /// Content-inspection parameters; absent means legacy fields semantics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspection: Option<InspectionSpec>,
}
impl FilterType {
    /// Serde skip predicate: legacy rules serialize without the field.
    pub fn is_default(value: &FilterType) -> bool {
        *value == FilterType::default()
    }
}
impl Rule {
    pub fn service_ids(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.service_id.as_str())
            .chain(self.additional_service_ids.iter().map(String::as_str))
    }

    pub fn applies_to(&self, service_id: &str) -> bool {
        self.service_ids().any(|id| id == service_id)
    }
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSnapshot {
    pub revision: u64,
    pub rules: Vec<Rule>,
}
pub struct EvaluationContext<'a> {
    pub service_id: &'a str,
    pub transport: Transport,
    pub fields: &'a BTreeMap<String, FieldValue>,
    pub now_ms: u64,
    /// Caller guarantees complete parsed HTTP message buffered before forwarding.
    pub safe_http: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleHit {
    /// Actual enforced block/drop; false for shadow and unexceeded rate limits.
    pub blocked: bool,
    pub rule_id: String,
    pub mode: Mode,
    pub action: Action,
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evaluation {
    pub hits: Vec<RuleHit>,
    pub action: Option<Action>,
    pub state_exhausted: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn legacy_rule_json() -> String {
        r#"{
            "id": "r1", "service_id": "svc", "name": "n", "description": "",
            "enabled": true, "mode": "shadow", "priority": 5,
            "expression": {"field": "http.path", "op": "prefix", "value": {"type": "string", "value": "/a"}},
            "action": {"type": "log"}, "backend": "userspace", "expires_at_ms": null
        }"#
        .into()
    }

    #[test]
    fn legacy_rule_json_defaults_to_regex_filter_and_no_inspection() {
        let rule: Rule = serde_json::from_str(&legacy_rule_json()).expect("legacy rule parses");
        assert_eq!(rule.filter_type, FilterType::Regex);
        assert_eq!(rule.inspection, None);
        let round: Rule =
            serde_json::from_str(&serde_json::to_string(&rule).unwrap()).expect("round trips");
        assert_eq!(round, rule);
    }

    #[test]
    fn inspection_spec_round_trips_and_unknown_filter_type_is_rejected() {
        let json = r#"{
            "id": "r2", "service_id": "svc", "name": "n", "description": "",
            "enabled": true, "mode": "enforce", "priority": 1,
            "expression": {"field": "raw.bytes", "op": "regex", "value": {"type": "string", "value": "SECRET_[A-Z0-9]{8}"}},
            "action": {"type": "drop_packet"}, "backend": "userspace", "expires_at_ms": null,
            "filter_type": "regex",
            "inspection": {
                "version": 1, "scope": "packet_payload", "direction": "both",
                "on_incomplete": "deny", "on_error": "allow", "window_bytes": null
            }
        }"#;
        let rule: Rule = serde_json::from_str(json).expect("inspection rule parses");
        let inspection = rule.inspection.as_ref().expect("inspection present");
        assert_eq!(inspection.version, 1);
        assert_eq!(inspection.scope, InspectionScope::PacketPayload);
        assert_eq!(inspection.direction, InspectionDirection::Both);
        assert_eq!(inspection.on_incomplete, InspectionFallback::Deny);
        assert_eq!(inspection.on_error, InspectionFallback::Allow);
        assert_eq!(inspection.window_bytes, None);
        assert_eq!(rule.action, Action::DropPacket);
        let round: Rule =
            serde_json::from_str(&serde_json::to_string(&rule).unwrap()).expect("round trips");
        assert_eq!(round, rule);
        let bad = json.replace("\"filter_type\": \"regex\"", "\"filter_type\": \"fortran\"");
        assert!(serde_json::from_str::<Rule>(&bad).is_err());
    }
}
