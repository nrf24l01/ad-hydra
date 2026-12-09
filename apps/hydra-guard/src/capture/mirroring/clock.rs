//! Clock abstraction so retention and dedupe tests are deterministic.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub trait MirrorClock: Send + Sync {
    /// Wall-clock milliseconds since the Unix epoch, used for retention and record timestamps.
    fn now_ms(&self) -> u64;

    /// Monotonic milliseconds used for absolute I/O deadlines.
    ///
    /// Production overrides this with a monotonic source so a wall-clock adjustment cannot extend
    /// or shorten a write/connect deadline. A manual test clock uses its own counter.
    fn monotonic_ms(&self) -> u64 {
        self.now_ms()
    }
}

/// Wall-clock milliseconds since the Unix epoch and a process-monotonic deadline counter.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

fn monotonic_base() -> std::time::Instant {
    static BASE: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    *BASE.get_or_init(std::time::Instant::now)
}

impl MirrorClock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0)
    }

    fn monotonic_ms(&self) -> u64 {
        monotonic_base().elapsed().as_millis() as u64
    }
}

/// Test clock advanced explicitly by a test; never sleeps.
#[derive(Debug, Default)]
pub struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    pub fn new(now_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(now_ms),
        }
    }

    pub fn set(&self, now_ms: u64) {
        self.now_ms.store(now_ms, Ordering::SeqCst);
    }

    pub fn advance(&self, delta_ms: u64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl MirrorClock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}
