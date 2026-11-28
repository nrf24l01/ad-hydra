//! Byte-permit accounting for the RAM tier.
//!
//! Permits are acquired before bytes are copied into the arena and released
//! exactly once by the permit owner. A message that spills, aborts or is
//! evicted drops its permit; the arena therefore bounds RAM independently of
//! message size.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

#[derive(Debug)]
pub(crate) struct RamArena {
    capacity: u64,
    used: AtomicU64,
}

impl RamArena {
    pub(crate) fn new(capacity: u64) -> Arc<Self> {
        Arc::new(Self {
            capacity,
            used: AtomicU64::new(0),
        })
    }

    pub(crate) fn capacity(&self) -> u64 {
        self.capacity
    }

    pub(crate) fn used(&self) -> u64 {
        self.used.load(Ordering::Relaxed)
    }

    /// Try to reserve `bytes` without waiting. Returns `None` when the arena is
    /// full or the request is larger than the arena.
    pub(crate) fn try_acquire(self: &Arc<Self>, bytes: u64) -> Option<RamPermit> {
        if bytes == 0 {
            return Some(RamPermit {
                arena: self.clone(),
                bytes: 0,
            });
        }
        let mut current = self.used.load(Ordering::Relaxed);
        loop {
            let next = current.checked_add(bytes)?;
            if next > self.capacity {
                return None;
            }
            match self.used.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(RamPermit {
                        arena: self.clone(),
                        bytes,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct RamPermit {
    arena: Arc<RamArena>,
    bytes: u64,
}

impl RamPermit {
    pub(crate) fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl Drop for RamPermit {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.arena.used.fetch_sub(self.bytes, Ordering::AcqRel);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::RamArena;

    #[test]
    fn permits_are_byte_accounted_and_released_once() {
        let arena = RamArena::new(10);
        let first = arena.try_acquire(6).unwrap();
        assert_eq!(arena.used(), 6);
        assert!(arena.try_acquire(5).is_none());
        let second = arena.try_acquire(4).unwrap();
        assert_eq!(arena.used(), 10);
        drop(first);
        assert_eq!(arena.used(), 4);
        drop(second);
        assert_eq!(arena.used(), 0);
        assert_eq!(arena.try_acquire(10).unwrap().bytes(), 10);
    }

    #[test]
    fn zero_byte_permit_is_harmless() {
        let arena = RamArena::new(1);
        let permit = arena.try_acquire(0).unwrap();
        assert_eq!(permit.bytes(), 0);
        assert_eq!(arena.used(), 0);
    }
}
