use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Forwarding {
    pub team_id: String,
    pub target_address: SocketAddr,
    pub flag_pattern: String,
    pub framing: ForwardFraming,
    /// What the data plane does when the forwarding target cannot be reached.
    /// Absent means [`ForwardUnavailable::Deny`], so every pre-existing document
    /// keeps its fail-closed meaning.
    #[serde(default)]
    pub on_unavailable: ForwardUnavailable,
}

/// Failure behaviour for an unreachable forwarding target.
///
/// This is deliberately separate from Guard's `UnavailablePolicy`: a Guard service
/// decides whether to *observe or enforce* when its scope is unavailable, while a
/// forwarding service decides whether a client is refused or relayed to the local
/// backend. Neither value ever silently weakens the other.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ForwardUnavailable {
    /// Refuse the connection. The client never reaches the local backend, so a
    /// real flag is never served from this VM.
    #[default]
    Deny,
    /// Relay to the service's configured local upstream, without flag
    /// substitution, because the local application must see real values.
    FallbackLocal,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ForwardFraming {
    Datagram,
    Http1,
    Delimited {
        delimiter: String,
    },
    LengthPrefixed {
        offset: u8,
        width: u8,
        little_endian: bool,
        length_includes_header: bool,
    },
}
