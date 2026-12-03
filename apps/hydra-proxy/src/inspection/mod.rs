pub mod body_size;
pub mod capture;
pub mod flags;
pub mod protocols;
use hydra_domain::{FieldValue, Service, Transport};
use std::{collections::BTreeMap, net::SocketAddr};

pub fn network_fields(
    service: &Service,
    client: SocketAddr,
    direction: &str,
) -> BTreeMap<String, FieldValue> {
    let mut fields = BTreeMap::from([
        (
            "network.src_ip".into(),
            FieldValue::String(client.ip().to_string()),
        ),
        (
            "network.src_port".into(),
            FieldValue::Uint(client.port().into()),
        ),
        (
            "transport.kind".into(),
            FieldValue::String(
                match service.transport {
                    Transport::Tcp => "tcp",
                    Transport::Udp => "udp",
                }
                .into(),
            ),
        ),
        ("direction".into(), FieldValue::String(direction.into())),
    ]);
    // A guard-backed service has no proxy upstream, so the destination is genuinely unknown here
    // rather than guessed. An absent field evaluates as Unknown, which never matches a rule.
    if let Some(upstream) = service.effective_upstream() {
        fields.insert(
            "network.dst_ip".into(),
            FieldValue::String(upstream.ip().to_string()),
        );
        fields.insert(
            "network.dst_port".into(),
            FieldValue::Uint(upstream.port().into()),
        );
    }
    fields
}
pub fn domain_value(value: &hydra_protocol_sdk::Value) -> FieldValue {
    use hydra_protocol_sdk::Value as V;
    match value {
        V::String(v) => FieldValue::String(v.clone()),
        V::Signed(v) => FieldValue::Int(*v),
        V::Unsigned(v) => FieldValue::Uint(*v),
        V::Double(v) => FieldValue::Double(*v),
        V::Bool(v) => FieldValue::Bool(*v),
        V::Bytes(v) => FieldValue::Bytes(v.clone()),
        V::Object(v) => FieldValue::Object(
            v.iter()
                .map(|(k, v)| (k.clone(), domain_value(v)))
                .collect(),
        ),
        V::List(v) => FieldValue::List(v.iter().map(domain_value).collect()),
    }
}
