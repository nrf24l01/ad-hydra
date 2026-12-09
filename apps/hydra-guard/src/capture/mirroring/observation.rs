//! Normalized observation accepted by the mirror engine.
//!
//! The Guard capture path normalizes a kernel record exactly once and hands the engine this
//! bounded copy. The engine never parses an application packet and never receives the original
//! service packet.

use hydra_domain::Transport;
use hydra_domain::capture::CaptureDirection;
use hydra_domain::mirroring::{MAX_MIRROR_ID_BYTES, MAX_MIRROR_RECORD_BYTES, MirrorCompleteness};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

/// Whether the observation came from the capture source or from the mirror's own collector
/// connection. Mirrored-origin observations are never mirrored again (recursion guard).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MirrorOrigin {
    Captured,
    Mirrored,
}

/// Stable identity of one observation within a backend instance and source epoch.
///
/// Direction is part of the identity: the two directions of one flow are distinct observations,
/// not duplicates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ObservationKey {
    pub source_epoch: u64,
    pub observation_id: u64,
    pub direction: CaptureDirection,
}

/// One bounded normalized observation.
#[derive(Clone, Debug)]
pub struct MirrorObservation {
    pub service_id: String,
    /// Backend instance identity (for example the Guard instance id).
    pub instance_id: String,
    pub source_epoch: u64,
    pub observation_id: u64,
    pub direction: CaptureDirection,
    pub transport: Transport,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// Completeness is tracked separately from any verdict or enforcement state.
    pub completeness: MirrorCompleteness,
    /// Bytes observed for this observation before any mirror-side truncation.
    pub original_len: u64,
    /// Bounded captured bytes. Not the original service packet.
    pub payload: Arc<[u8]>,
    pub origin: MirrorOrigin,
}

impl MirrorObservation {
    pub fn key(&self) -> ObservationKey {
        ObservationKey {
            source_epoch: self.source_epoch,
            observation_id: self.observation_id,
            direction: self.direction,
        }
    }

    /// Structural validation only; policy redaction/truncation is applied later.
    pub fn validate(&self) -> Result<(), ObservationError> {
        validate_id(&self.service_id, "service_id")?;
        validate_id(&self.instance_id, "instance_id")?;
        if self.payload.len() > MAX_MIRROR_RECORD_BYTES as usize {
            return Err(ObservationError::PayloadTooLarge {
                len: self.payload.len(),
                max: MAX_MIRROR_RECORD_BYTES as usize,
            });
        }
        if self.original_len < self.payload.len() as u64 {
            return Err(ObservationError::OriginalLength {
                original: self.original_len,
                captured: self.payload.len(),
            });
        }
        Ok(())
    }
}

fn validate_id(value: &str, what: &'static str) -> Result<(), ObservationError> {
    if value.is_empty() || value.len() > MAX_MIRROR_ID_BYTES || value.chars().any(char::is_control)
    {
        return Err(ObservationError::InvalidId(what));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObservationError {
    InvalidId(&'static str),
    PayloadTooLarge { len: usize, max: usize },
    OriginalLength { original: u64, captured: usize },
}

impl fmt::Display for ObservationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId(what) => write!(f, "{what} must be 1..=128 non-control bytes"),
            Self::PayloadTooLarge { len, max } => {
                write!(
                    f,
                    "captured payload {len} exceeds the {max}-byte hard bound"
                )
            }
            Self::OriginalLength { original, captured } => write!(
                f,
                "original_len {original} is smaller than the {captured}-byte captured payload"
            ),
        }
    }
}

impl std::error::Error for ObservationError {}
