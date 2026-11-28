//! Bounded request-method correlation queue.
//!
//! Request headers are correlated with responses at request header completion,
//! not at request body completion, so a slow upload never delays response
//! interpretation. The queue is bounded; overflow is reported to the caller so
//! the response direction can become `opaque` instead of guessing HEAD.

use std::collections::VecDeque;

/// Maximum outstanding request methods per direction (design §13).
pub const METHOD_QUEUE_MAX: usize = 128;

/// One request header-block completion relevant to response framing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RequestMethod {
    pub method: String,
    /// The request advertised `Upgrade`; response 101 starts a tunnel.
    pub upgrade: bool,
}

/// Result of recording one completed request method.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MethodNote {
    Recorded,
    Full,
}

/// FIFO of completed request methods awaiting their final response.
#[derive(Clone, Debug, Default)]
pub struct MethodQueue {
    entries: VecDeque<RequestMethod>,
}

impl MethodQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Record a method at request header completion.
    pub fn push(&mut self, method: &str, upgrade: bool) -> MethodNote {
        if self.entries.len() >= METHOD_QUEUE_MAX {
            return MethodNote::Full;
        }
        self.entries.push_back(RequestMethod {
            method: method.to_owned(),
            upgrade,
        });
        MethodNote::Recorded
    }

    /// The method whose final response is next, without consuming it.
    pub fn front(&self) -> Option<&RequestMethod> {
        self.entries.front()
    }

    /// Consume the method after a final (status >= 200) response completes.
    pub fn pop(&mut self) -> Option<RequestMethod> {
        self.entries.pop_front()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_is_bounded_and_fifo() {
        let mut queue = MethodQueue::new();
        assert_eq!(queue.push("GET", false), MethodNote::Recorded);
        assert_eq!(queue.push("HEAD", false), MethodNote::Recorded);
        assert_eq!(queue.front().map(|m| m.method.as_str()), Some("GET"));
        assert_eq!(queue.pop().map(|m| m.method), Some("GET".into()));
        assert_eq!(queue.pop().map(|m| m.method), Some("HEAD".into()));
        assert!(queue.pop().is_none());
    }

    #[test]
    fn overflow_is_reported_and_does_not_grow() {
        let mut queue = MethodQueue::new();
        for _ in 0..METHOD_QUEUE_MAX {
            assert_eq!(queue.push("GET", false), MethodNote::Recorded);
        }
        assert_eq!(queue.push("GET", false), MethodNote::Full);
        assert_eq!(queue.len(), METHOD_QUEUE_MAX);
    }
}
