//! Guard identities.
//!
//! Flow and event ids are UUIDv5 values over fixed Guard namespaces. They depend
//! on the source identity (`instance_id`), the durable spool epoch, a per-process
//! `run_id` and a producer ordinal / flow generation. `run_id` is a fresh random
//! UUID generated for each process run and is **never persisted**, so new ids in
//! a later run cannot collide with events still retained in the same epoch. Replay
//! is unaffected: the durable spool stores the ids assigned at admission and
//! returns them verbatim, so a retained event keeps its `event_id` and Core can
//! deduplicate it.

use crate::flows::{Direction, FlowKey};
use std::sync::Arc;
use uuid::Uuid;

/// Fixed namespace for Guard flow ids. Changing it changes every flow id, so it
/// is a compatibility constant, not a tuning knob.
pub const FLOW_NAMESPACE: Uuid = Uuid::from_bytes([
    0x0a, 0x17, 0x4d, 0x3c, 0x9b, 0x11, 0x5e, 0x7a, 0x8c, 0x21, 0x4a, 0x36, 0x1f, 0x62, 0x0d, 0x55,
]);
/// Fixed namespace for Guard durable event ids.
pub const EVENT_NAMESPACE: Uuid = Uuid::from_bytes([
    0x0a, 0x17, 0x4d, 0x3c, 0x9b, 0x11, 0x5e, 0x7a, 0x8c, 0x21, 0x4a, 0x36, 0x1f, 0x62, 0x0d, 0x56,
]);

/// Identity source for new observations.
///
/// `instance_id` is the Guard process identity persisted in `state/instance.json`;
/// `epoch` is the durable spool epoch (stable across a reopen). `run_id` is a
/// fresh UUID generated for this process run and **never persisted**: it is the
/// capture-run generation that keeps new event/flow ids from colliding with
/// events still retained from a previous run in the same epoch.
///
/// Replay is unaffected: the durable spool stores the ids produced at admission
/// and returns them verbatim, so a stored event never gets a new id.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdSource {
    pub instance_id: String,
    pub epoch: String,
    pub run_id: String,
}

impl IdSource {
    /// Build a source for a new process run with a fresh, non-persisted run id.
    pub fn new_run(instance_id: impl Into<String>, epoch: impl Into<String>) -> Self {
        Self {
            instance_id: instance_id.into(),
            epoch: epoch.into(),
            run_id: Uuid::new_v4().to_string(),
        }
    }
}

impl IdSource {
    pub fn flow_id(&self, key: &FlowKey, generation: u32) -> String {
        // Length-prefixed fields keep the name unambiguous even when an
        // interface or address contains a separator-looking character.
        let mut name = Vec::with_capacity(128);
        push_field(&mut name, self.instance_id.as_bytes());
        push_field(&mut name, self.epoch.as_bytes());
        push_field(&mut name, self.run_id.as_bytes());
        push_field(&mut name, key.ifindex.to_be_bytes().as_slice());
        push_field(&mut name, key.transport.as_str().as_bytes());
        push_field(&mut name, key.local.to_string().as_bytes());
        push_field(&mut name, key.remote.to_string().as_bytes());
        push_field(&mut name, generation.to_be_bytes().as_slice());
        Uuid::new_v5(&FLOW_NAMESPACE, &name).to_string()
    }

    /// Durable event id: independent of arrival order, stable on replay.
    pub fn event_id(&self, stream: &str, source_ordinal: u64) -> String {
        let mut name = Vec::with_capacity(96);
        push_field(&mut name, self.instance_id.as_bytes());
        push_field(&mut name, self.epoch.as_bytes());
        push_field(&mut name, self.run_id.as_bytes());
        push_field(&mut name, stream.as_bytes());
        push_field(&mut name, source_ordinal.to_be_bytes().as_slice());
        Uuid::new_v5(&EVENT_NAMESPACE, &name).to_string()
    }

    pub fn message_id(&self, flow_id: &str, direction: Direction, ordinal: u32) -> String {
        format!("{flow_id}:{}:{ordinal}", direction.index() + 1)
    }
}

fn push_field(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

/// Production identity provider used by the flow table and the event encoder.
pub struct DeterministicIdentity {
    source: IdSource,
}

impl DeterministicIdentity {
    pub fn new(source: IdSource) -> Arc<Self> {
        Arc::new(Self { source })
    }

    pub fn source(&self) -> &IdSource {
        &self.source
    }
}

impl crate::flows::Identity for DeterministicIdentity {
    fn flow_id(&self, key: &FlowKey, generation: u32) -> String {
        self.source.flow_id(key, generation)
    }

    fn message_id(&self, flow_id: &str, direction: Direction, ordinal: u32) -> String {
        self.source.message_id(flow_id, direction, ordinal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flows::Transport;

    fn make(instance: &str, epoch: &str) -> IdSource {
        IdSource {
            instance_id: instance.into(),
            epoch: epoch.into(),
            run_id: "run-1".into(),
        }
    }

    fn with_run(instance: &str, epoch: &str, run: &str) -> IdSource {
        IdSource {
            instance_id: instance.into(),
            epoch: epoch.into(),
            run_id: run.into(),
        }
    }

    fn key() -> FlowKey {
        FlowKey {
            ifindex: 3,
            transport: Transport::Tcp,
            local: "10.213.77.1:21080".parse().unwrap(),
            remote: "10.213.77.2:40000".parse().unwrap(),
        }
    }

    #[test]
    fn flow_ids_are_stable_and_input_sensitive() {
        let source = make("f0d1", "epoch-1");
        let a = source.flow_id(&key(), 0);
        let b = source.flow_id(&key(), 0);
        assert_eq!(a, b);
        assert_ne!(a, source.flow_id(&key(), 1));
        assert_ne!(a, make("f0d2", "epoch-1").flow_id(&key(), 0));
        assert_ne!(a, make("f0d1", "epoch-2").flow_id(&key(), 0));
        assert_eq!(Uuid::parse_str(&a).unwrap().get_version_num(), 5);
    }

    #[test]
    fn event_ids_are_stable_on_replay() {
        let source = make("f0d1", "epoch-1");
        assert_eq!(
            source.event_id("flow", 17),
            make("f0d1", "epoch-1").event_id("flow", 17)
        );
        assert_ne!(source.event_id("flow", 17), source.event_id("flow", 18));
        assert_ne!(source.event_id("flow", 17), source.event_id("loss", 17));
    }

    #[test]
    fn message_ids_encode_the_direction_and_ordinal() {
        let source = make("f0d1", "epoch-1");
        assert_eq!(
            source.message_id("f", Direction::ClientToServer, 2),
            "f:1:2"
        );
        assert_eq!(
            source.message_id("f", Direction::ServerToClient, 2),
            "f:2:2"
        );
    }

    #[test]
    fn a_new_run_id_prevents_collision_with_retained_ids() {
        // Same instance + epoch, different run: new ids must differ so a restart
        // cannot reuse an event/flow id still retained in the spool.
        let first = with_run("inst", "epoch", "run-a");
        let second = with_run("inst", "epoch", "run-b");
        assert_ne!(first.event_id("flow", 0), second.event_id("flow", 0));
        assert_ne!(first.flow_id(&key(), 0), second.flow_id(&key(), 0));
        // Within one run, the same inputs are still stable.
        assert_eq!(
            first.event_id("flow", 0),
            with_run("inst", "epoch", "run-a").event_id("flow", 0)
        );
    }

    #[test]
    fn field_framing_prevents_name_collisions() {
        // "ab"+"c" and "a"+"bc" must not hash the same field sequence.
        let a = make("ab", "c").event_id("s", 1);
        let b = make("a", "bc").event_id("s", 1);
        assert_ne!(a, b);
    }
}
