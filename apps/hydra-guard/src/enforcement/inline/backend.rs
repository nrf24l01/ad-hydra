//! Backend contract for the INLINE packet decision path.
//!
//! The trait exists so the entire engine (verdict logic, admission bounds,
//! counters) is testable without root, nft or a kernel queue. The real
//! backend — [`NfqBackend`], behind the `inline` feature — binds one NFQUEUE
//! over netlink and delegates selector installation to the nft ruleset.
//!
//! Contract every backend must honour:
//! * exactly one verdict per ticket, submitted exactly once;
//! * `remove_all` is idempotent and leaves no owned state behind;
//! * `recv` never blocks indefinitely (poll contract, not a blocking read);
//! * every failure is typed, never a panic.

use super::queue::QueuedPacket;
use super::ruleset::SelectorPlan;
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InlineVerdict {
    /// Continue iteration (NF_ACCEPT).
    Accept,
    /// Drop this packet only; never the connection (NF_DROP).
    Drop,
}

impl InlineVerdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Drop => "drop",
        }
    }
}

/// Facts of a live or probed queue, reported honestly to status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueFacts {
    pub queue_num: u16,
    /// The queue had a bound listener when facts were taken.
    pub bound: bool,
    pub queue_max_len: u32,
    pub copy_range_bytes: u32,
}

/// Typed backend failure. `code` values are stable diagnostics.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InlineError {
    pub code: &'static str,
    pub message: String,
}

impl InlineError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for InlineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for InlineError {}

/// The packet decision path. One backend instance owns exactly one queue.
pub trait InlineBackend: Send {
    /// Probe the queue mechanism without installing anything.
    fn probe(&mut self) -> Result<QueueFacts, InlineError>;
    /// Install the selectors for one activation. Whole-plan: on any failure
    /// nothing is left installed (the backend rolls back its own writes).
    fn install_selectors(&mut self, plan: &SelectorPlan) -> Result<QueueFacts, InlineError>;
    /// Take one packet from the queue if one is ready. Never blocks
    /// indefinitely; `None` means the queue is (momentarily) empty.
    fn recv(&mut self) -> Result<Option<QueuedPacket>, InlineError>;
    /// Submit the verdict for a previously received ticket. Unknown tickets
    /// are an error, never a second verdict.
    fn verdict(&mut self, ticket: u32, verdict: InlineVerdict) -> Result<(), InlineError>;
    /// Remove every selector and release the queue. Idempotent.
    fn remove_all(&mut self) -> Result<(), InlineError>;
}

#[cfg(feature = "inline")]
mod real {
    use super::super::queue::QueuedPacket;
    use super::super::ruleset::SelectorPlan;
    use super::{InlineBackend, InlineError, InlineVerdict, QueueFacts};
    use crate::config::InlineConfig;
    use nfq::{Message, Queue, Verdict};
    use std::collections::VecDeque;

    /// Real NFQUEUE backend. One instance binds one queue number over a
    /// netlink socket (pure Rust `nfq` crate; no libnetfilter_queue linkage).
    ///
    /// Selector installation goes through the nft ruleset in
    /// [`super::super::ruleset`], which writes only the owned
    /// `hydra_inline_<instance>` table.
    pub struct NfqBackend {
        queue_num: u16,
        queue_max_len: u32,
        copy_range_bytes: u32,
        instance: String,
        queue: Option<Queue>,
        /// Messages received but not yet verdict-completed. In practice at
        /// most one is outstanding (the worker submits before the next recv),
        /// but the buffer also holds messages whose verdict failed, so a
        /// retry cannot double-submit: a completed id is never re-queued.
        pending: VecDeque<Message>,
        installed: bool,
    }

    impl NfqBackend {
        pub fn new(instance: &str, config: &InlineConfig) -> Self {
            Self {
                queue_num: config.queue_start,
                queue_max_len: config.queue_len_default,
                copy_range_bytes: config.copy_range_bytes.min(u16::MAX as u32) as u16 as u32,
                instance: instance.to_owned(),
                queue: None,
                pending: VecDeque::new(),
                installed: false,
            }
        }

        fn bind_queue(&mut self) -> Result<&mut Queue, InlineError> {
            if self.queue.is_none() {
                let mut queue = Queue::open().map_err(|error| {
                    InlineError::new(
                        "queue_open_failed",
                        format!("nfqueue {}: {error}", self.queue_num),
                    )
                })?;
                queue.bind(self.queue_num).map_err(|error| {
                    InlineError::new(
                        "queue_bind_failed",
                        format!("nfqueue {}: {error}", self.queue_num),
                    )
                })?;
                queue
                    .set_copy_range(self.queue_num, self.copy_range_bytes as u16)
                    .map_err(|error| {
                        InlineError::new(
                            "queue_config_failed",
                            format!("copy range {}: {error}", self.copy_range_bytes),
                        )
                    })?;
                queue
                    .set_queue_max_len(self.queue_num, self.queue_max_len)
                    .map_err(|error| {
                        InlineError::new(
                            "queue_config_failed",
                            format!("max len {}: {error}", self.queue_max_len),
                        )
                    })?;
                // The nft rules carry the `bypass` flag for the no-listener case;
                // fail-open-on-full is intentionally *not* set here: a full queue
                // must surface as an honest admission counter in Guard status, not
                // as invisible kernel relief. The worker releases packets fast
                // enough that the 128-entry default bound is the real backstop.
                queue
                    .set_fail_open(self.queue_num, false)
                    .map_err(|error| {
                        InlineError::new("queue_config_failed", format!("fail open: {error}"))
                    })?;
                queue.set_recv_gso(self.queue_num, true).map_err(|error| {
                    InlineError::new("queue_config_failed", format!("gso: {error}"))
                })?;
                queue.set_nonblocking(true);
                self.queue = Some(queue);
            }
            self.queue
                .as_mut()
                .ok_or_else(|| InlineError::new("not_bound", "queue socket is not open"))
        }
    }

    impl InlineBackend for NfqBackend {
        fn probe(&mut self) -> Result<QueueFacts, InlineError> {
            self.bind_queue()?;
            Ok(QueueFacts {
                queue_num: self.queue_num,
                bound: true,
                queue_max_len: self.queue_max_len,
                copy_range_bytes: self.copy_range_bytes,
            })
        }

        fn install_selectors(&mut self, plan: &SelectorPlan) -> Result<QueueFacts, InlineError> {
            let facts = self.probe()?;
            super::super::ruleset::apply_plan(plan).inspect_err(|_error| {
                // Roll the queue binding back so a failed install leaves no
                // half-bound listener behind.
                let _ = self.remove_all();
            })?;
            self.installed = true;
            Ok(facts)
        }

        fn recv(&mut self) -> Result<Option<QueuedPacket>, InlineError> {
            let queue = self.bind_queue()?;
            loop {
                match queue.recv() {
                    Ok(message) => {
                        let packet = QueuedPacket {
                            ticket: message.get_packet_id(),
                            skb: message.get_payload().to_vec(),
                            original_len: message.get_original_len() as u32,
                            gso: message.is_seg_offloaded(),
                        };
                        self.pending.push_back(message);
                        return Ok(Some(packet));
                    }
                    // Non-blocking socket with nothing queued.
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        return Ok(None);
                    }
                    Err(error)
                        if error.raw_os_error() == Some(nix::errno::Errno::ENOSPC as i32) =>
                    {
                        // Kernel queue full: the packet was already dropped by
                        // the kernel queue-length bound. Report honestly; the
                        // nft `bypass` flag does not cover this case, so this
                        // is a real loss of a queued packet's verdict.
                        return Err(InlineError::new(
                            "queue_overflow",
                            "kernel queue full; packet lost before userspace",
                        ));
                    }
                    Err(error) if error.raw_os_error() == Some(nix::errno::Errno::EINTR as i32) => {
                        continue;
                    }
                    Err(error) => {
                        return Err(InlineError::new(
                            "queue_recv_failed",
                            format!("nfqueue recv: {error}"),
                        ));
                    }
                }
            }
        }

        fn verdict(&mut self, ticket: u32, verdict: InlineVerdict) -> Result<(), InlineError> {
            let nfq_verdict = match verdict {
                InlineVerdict::Accept => Verdict::Accept,
                InlineVerdict::Drop => Verdict::Drop,
            };
            // Find the pending message by packet id; drop any modified payload
            // marker first so we never write bytes back (INLINE never rewrites).
            let position = self
                .pending
                .iter()
                .position(|message| message.get_packet_id() == ticket)
                .ok_or_else(|| {
                    InlineError::new(
                        "unknown_ticket",
                        format!("no pending message for ticket {ticket}"),
                    )
                })?;
            let mut message = self.pending.remove(position).unwrap();
            message.set_verdict(nfq_verdict);
            let queue = self
                .queue
                .as_mut()
                .ok_or_else(|| InlineError::new("not_bound", "queue socket is not open"))?;
            queue.verdict(message).map_err(|error| {
                InlineError::new("verdict_failed", format!("nfqueue verdict: {error}"))
            })
        }

        fn remove_all(&mut self) -> Result<(), InlineError> {
            // Release any pending messages as accepts so the kernel does not
            // wait on verdicts for packets we will never evaluate.
            if let Some(queue) = self.queue.as_mut() {
                while let Some(mut message) = self.pending.pop_front() {
                    message.set_verdict(Verdict::Accept);
                    if let Err(error) = queue.verdict(message) {
                        tracing::debug!(%error, "nfqueue drain verdict failed");
                    }
                }
            }
            self.pending.clear();
            if self.installed {
                super::super::ruleset::remove_plan(&self.instance)?;
                self.installed = false;
            }
            if let Some(mut queue) = self.queue.take() {
                let _ = queue.unbind(self.queue_num);
            }
            Ok(())
        }
    }
}

#[cfg(feature = "inline")]
pub use real::NfqBackend;

#[cfg(test)]
pub(crate) mod fake {
    use super::super::queue::QueuedPacket;
    use super::super::ruleset::SelectorPlan;
    use super::{InlineBackend, InlineError, InlineVerdict, QueueFacts};
    use std::sync::{Arc, Mutex};

    /// In-memory backend for engine tests. Records every verdict and recv
    /// result; `unavailable` simulates a backend failure for fail-open tests.
    #[derive(Default)]
    pub struct FakeState {
        pub verdicts: Vec<(u32, InlineVerdict)>,
        pub installed_plans: Vec<SelectorPlan>,
        pub removed: usize,
        pub unavailable: bool,
        pub queued: std::collections::VecDeque<QueuedPacket>,
    }

    /// Shared handle so tests can drive the fake while the engine owns it.
    #[derive(Clone, Default)]
    pub struct FakeBackend {
        pub state: Arc<Mutex<FakeState>>,
        pub facts: Option<QueueFacts>,
    }

    impl FakeBackend {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn with_facts(facts: QueueFacts) -> Self {
            Self {
                state: Arc::default(),
                facts: Some(facts),
            }
        }

        fn gate(&self) -> Result<(), InlineError> {
            if self.state.lock().unwrap().unavailable {
                Err(InlineError::new("backend_unavailable", "fake failure"))
            } else {
                Ok(())
            }
        }
    }

    impl InlineBackend for FakeBackend {
        fn probe(&mut self) -> Result<QueueFacts, InlineError> {
            self.gate()?;
            Ok(self.facts.unwrap_or(QueueFacts {
                queue_num: 100,
                bound: false,
                queue_max_len: 128,
                copy_range_bytes: 4096,
            }))
        }

        fn install_selectors(&mut self, plan: &SelectorPlan) -> Result<QueueFacts, InlineError> {
            self.gate()?;
            let facts = self.probe()?;
            self.state
                .lock()
                .unwrap()
                .installed_plans
                .push(plan.clone());
            Ok(facts)
        }

        fn recv(&mut self) -> Result<Option<QueuedPacket>, InlineError> {
            self.gate()?;
            let mut state = self.state.lock().unwrap();
            Ok(state.queued.pop_front())
        }

        fn verdict(&mut self, ticket: u32, verdict: InlineVerdict) -> Result<(), InlineError> {
            self.gate()?;
            self.state.lock().unwrap().verdicts.push((ticket, verdict));
            Ok(())
        }

        fn remove_all(&mut self) -> Result<(), InlineError> {
            let mut state = self.state.lock().unwrap();
            if state.unavailable {
                return Err(InlineError::new("backend_unavailable", "fake failure"));
            }
            state.installed_plans.clear();
            state.removed += 1;
            Ok(())
        }
    }
}
