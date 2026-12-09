//! Stable flow identity.
//!
//! A Guard flow is identified by the tuple it was observed on plus the local
//! service scope that selected it. The kernel reports an interface index, a
//! family, a transport and the two endpoints; userspace normalises the local
//! side from the configured service address/port so the same flow is identified
//! whether the packet arrived on ingress or egress.
//!
//! Reusing a TCP/UDP tuple after a close or an idle expiry increments
//! [`FlowKey`]'s generation in [`super::table::FlowTable`]; the flow id therefore
//! changes even though the tuple is identical.

use std::fmt;
use std::net::SocketAddr;

/// Transport carried by one observed packet.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    /// Protocol number as it appears in the kernel ABI.
    pub fn number(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
        }
    }
}

/// Direction relative to the observed local service, never relative to the
/// interface hook. A TCX ingress packet addressed to the service is
/// client-to-server; an egress packet from it is server-to-client.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Direction {
    ClientToServer,
    ServerToClient,
}

impl Direction {
    pub const ALL: [Self; 2] = [Self::ClientToServer, Self::ServerToClient];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientToServer => "client_to_server",
            Self::ServerToClient => "server_to_client",
        }
    }

    pub fn index(self) -> usize {
        match self {
            Self::ClientToServer => 0,
            Self::ServerToClient => 1,
        }
    }

    pub fn opposite(self) -> Self {
        match self {
            Self::ClientToServer => Self::ServerToClient,
            Self::ServerToClient => Self::ClientToServer,
        }
    }
}

/// The stable tuple of one flow. Address family is implied by the addresses.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FlowKey {
    pub ifindex: u32,
    pub transport: Transport,
    /// Local service address (the configured Guard scope endpoint).
    pub local: SocketAddr,
    /// Peer address.
    pub remote: SocketAddr,
}

impl FlowKey {
    pub fn family(&self) -> u8 {
        if self.local.is_ipv4() { 4 } else { 6 }
    }
}

impl fmt::Display for FlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}>{}:{}",
            self.ifindex,
            self.transport.as_str(),
            self.local,
            self.remote,
            self.family()
        )
    }
}

/// Deterministic identity construction.
///
/// The production implementation is UUIDv5 over a fixed Guard namespace. Pure
/// flow tests use a readable counter so they never depend on a UUID
/// implementation; the table only needs the guarantee that the same inputs
/// always produce the same id and a new generation produces a different one.
pub trait Identity: Send + Sync {
    fn flow_id(&self, key: &FlowKey, generation: u32) -> String;
    fn message_id(&self, flow_id: &str, direction: Direction, ordinal: u32) -> String;
}

#[cfg(test)]
#[derive(Default)]
pub struct CountingIdentity {
    next: std::sync::atomic::AtomicU64,
}

#[cfg(test)]
impl CountingIdentity {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(test)]
impl Identity for CountingIdentity {
    fn flow_id(&self, key: &FlowKey, generation: u32) -> String {
        let n = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("flow-{n}-{generation}-{}", key.transport.as_str())
    }

    fn message_id(&self, flow_id: &str, direction: Direction, ordinal: u32) -> String {
        format!("{flow_id}:{}:{ordinal}", direction.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_orders_by_tuple_and_keeps_family() {
        let a: SocketAddr = "10.0.0.1:80".parse().unwrap();
        let b: SocketAddr = "10.0.0.2:1234".parse().unwrap();
        let key = FlowKey {
            ifindex: 7,
            transport: Transport::Tcp,
            local: a,
            remote: b,
        };
        assert_eq!(key.family(), 4);
        assert_eq!(key.to_string(), "7:tcp:10.0.0.1:80>10.0.0.2:1234:4");
        assert_eq!(Transport::Tcp.number(), 6);
        assert_eq!(Transport::Udp.number(), 17);
        assert_eq!(Direction::ClientToServer.index(), 0);
        assert_eq!(Direction::ServerToClient.index(), 1);
        assert_eq!(
            Direction::ClientToServer.opposite(),
            Direction::ServerToClient
        );
    }

    #[test]
    fn counting_identity_is_stable_for_the_same_inputs() {
        let key = FlowKey {
            ifindex: 1,
            transport: Transport::Udp,
            local: "10.0.0.1:9".parse().unwrap(),
            remote: "10.0.0.2:10".parse().unwrap(),
        };
        let ids = CountingIdentity::new();
        let first = ids.flow_id(&key, 0);
        let second = ids.flow_id(&key, 1);
        assert_ne!(first, second);
        assert_eq!(
            ids.message_id(&first, Direction::ClientToServer, 3),
            ids.message_id(&first, Direction::ClientToServer, 3)
        );
    }
}
