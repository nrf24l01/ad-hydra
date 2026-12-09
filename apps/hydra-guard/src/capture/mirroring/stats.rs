//! Bounded mirror counters and status.
//!
//! Counters are monotonic except the queue gauges, which are current depth. `last_error` is
//! sanitized and truncated; it never contains credentials, tokens or unbounded peer data.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// Health of one destination sink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SinkState {
    Ready,
    Degraded,
    Failing,
    Closed,
}

impl SinkState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Degraded => "degraded",
            Self::Failing => "failing",
            Self::Closed => "closed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SinkHealth {
    pub state: SinkState,
    pub last_error: Option<String>,
    pub records: u64,
    pub bytes: u64,
}

impl Default for SinkHealth {
    fn default() -> Self {
        Self {
            state: SinkState::Closed,
            last_error: None,
            records: 0,
            bytes: 0,
        }
    }
}

impl SinkHealth {
    pub fn ready() -> Self {
        Self {
            state: SinkState::Ready,
            ..Self::default()
        }
    }

    pub fn failing(message: impl Into<String>) -> Self {
        Self {
            state: SinkState::Failing,
            last_error: Some(sanitize_error(&message.into())),
            records: 0,
            bytes: 0,
        }
    }
}

/// Aggregate mirror health. `Healthy` is only reported when the applied revision matches the
/// desired revision, every enabled policy has a live sink, and no sink error is recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MirrorHealth {
    /// Mirroring is off (no enabled policy) or no snapshot has been applied.
    Disabled,
    Healthy,
    Degraded,
    Failing,
    ShutDown,
}

impl MirrorHealth {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Failing => "failing",
            Self::ShutDown => "shut_down",
        }
    }
}

/// Bound and de-control an error string before it is exposed in status.
///
/// Sinks are responsible for not putting credentials in the message; this is defence in depth and
/// keeps the status response bounded.
pub fn sanitize_error(message: &str) -> String {
    let mut out = String::with_capacity(message.len().min(256));
    for character in message.chars() {
        let width = character.len_utf8();
        // Reserve room for the whole character so the result is a true byte bound and never splits
        // a multi-byte character.
        if out.len() + width > 256 {
            break;
        }
        if character.is_control() {
            if out.ends_with(' ') {
                continue;
            }
            out.push(' ');
        } else {
            out.push(character);
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        "unspecified mirror error".into()
    } else {
        trimmed.to_owned()
    }
}

/// Engine-wide cumulative counters.
#[derive(Debug, Default)]
pub struct EngineCounters {
    pub forwarded_records: AtomicU64,
    pub forwarded_bytes: AtomicU64,
    pub filtered_records: AtomicU64,
    pub dropped_records: AtomicU64,
    pub dropped_bytes: AtomicU64,
    pub errors: AtomicU64,
    pub last_error: Mutex<Option<String>>,
}

impl EngineCounters {
    pub fn record_forwarded(&self, records: u64, bytes: u64) {
        self.forwarded_records.fetch_add(records, Ordering::Relaxed);
        self.forwarded_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_filtered(&self, records: u64) {
        self.filtered_records.fetch_add(records, Ordering::Relaxed);
    }

    pub fn record_dropped(&self, records: u64, bytes: u64) {
        self.dropped_records.fetch_add(records, Ordering::Relaxed);
        self.dropped_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_error(&self, message: &str) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        let mut slot = self
            .last_error
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *slot = Some(sanitize_error(message));
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn snapshot(&self) -> EngineCounterSnapshot {
        EngineCounterSnapshot {
            forwarded_records: self.forwarded_records.load(Ordering::Relaxed),
            forwarded_bytes: self.forwarded_bytes.load(Ordering::Relaxed),
            filtered_records: self.filtered_records.load(Ordering::Relaxed),
            dropped_records: self.dropped_records.load(Ordering::Relaxed),
            dropped_bytes: self.dropped_bytes.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            last_error: self.last_error(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineCounterSnapshot {
    pub forwarded_records: u64,
    pub forwarded_bytes: u64,
    pub filtered_records: u64,
    pub dropped_records: u64,
    pub dropped_bytes: u64,
    pub errors: u64,
    pub last_error: Option<String>,
}

/// Per-policy cumulative counters.
#[derive(Debug, Default)]
pub struct PolicyCounters {
    pub forwarded_records: AtomicU64,
    pub forwarded_bytes: AtomicU64,
    pub filtered_records: AtomicU64,
    pub dropped_records: AtomicU64,
    pub dropped_bytes: AtomicU64,
    pub errors: AtomicU64,
    pub last_error: Mutex<Option<String>>,
}

impl PolicyCounters {
    pub fn record_forwarded(&self, bytes: u64) {
        self.forwarded_records.fetch_add(1, Ordering::Relaxed);
        self.forwarded_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_filtered(&self) {
        self.filtered_records.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_dropped(&self, records: u64, bytes: u64) {
        self.dropped_records.fetch_add(records, Ordering::Relaxed);
        self.dropped_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn record_error(&self, message: &str) {
        self.errors.fetch_add(1, Ordering::Relaxed);
        let mut slot = self
            .last_error
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *slot = Some(sanitize_error(message));
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

/// One policy's applied status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyStatus {
    pub policy_id: String,
    pub enabled: bool,
    pub desired_revision: u64,
    pub applied_revision: Option<u64>,
    pub queued_records: u64,
    pub queued_bytes: u64,
    pub forwarded_records: u64,
    pub forwarded_bytes: u64,
    pub filtered_records: u64,
    pub dropped_records: u64,
    pub dropped_bytes: u64,
    pub errors: u64,
    pub last_error: Option<String>,
    pub sink: SinkHealth,
}

/// Aggregate status returned by `MirrorEngine::status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorStatus {
    pub desired_revision: u64,
    pub applied_revision: u64,
    pub health: MirrorHealth,
    pub health_detail: Option<String>,
    pub queued_records: u64,
    pub queued_bytes: u64,
    pub forwarded_records: u64,
    pub forwarded_bytes: u64,
    pub filtered_records: u64,
    pub dropped_records: u64,
    pub dropped_bytes: u64,
    pub errors: u64,
    pub last_error: Option<String>,
    pub workers_running: usize,
    pub workers_total: usize,
    pub policies: Vec<PolicyStatus>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_sanitization_is_bounded_and_control_free() {
        let message = format!("first line\nsecond\tline\u{0}{}", "x".repeat(600));
        let sanitized = sanitize_error(&message);
        assert!(sanitized.len() <= 256);
        assert!(!sanitized.chars().any(char::is_control));
        assert!(sanitized.starts_with("first line second line"));
    }

    #[test]
    fn empty_error_gets_a_placeholder() {
        assert_eq!(sanitize_error("\n\t"), "unspecified mirror error");
    }

    #[test]
    fn health_strings_are_stable() {
        assert_eq!(MirrorHealth::Disabled.as_str(), "disabled");
        assert_eq!(MirrorHealth::Healthy.as_str(), "healthy");
        assert_eq!(MirrorHealth::Degraded.as_str(), "degraded");
        assert_eq!(MirrorHealth::Failing.as_str(), "failing");
        assert_eq!(MirrorHealth::ShutDown.as_str(), "shut_down");
        assert_eq!(SinkState::Ready.as_str(), "ready");
    }
}
