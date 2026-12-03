//! Opt-in, bounded, secret-free stage tracing for *named* probe messages.
//!
//! ## Identity
//!
//! A `CaptureMessageId` is `flow_id:direction:ordinal`, and `flow_id` is a random
//! `Uuid::new_v4()`. Matching an operator prefix against that id can never work: the
//! harness learns the flow id only *after* its 8 s metadata lookup, which is one of the
//! things being measured.
//!
//! The HTTP framer already hands the parsed start line to `BoundarySink::message_started`
//! at **request header completion** — before the message completes and long before the
//! final job is enqueued. The relay matches the request path there and **pins** the flow.
//! Every later stage is then recorded against that pinned flow.
//!
//! ## Why the key is the whole message, not the flow
//!
//! One flow carries several messages: a request (direction 1, ordinal 1) and a response
//! (direction 2, ordinal 1), plus any further ordinals. Keying a slot by `flow_id` alone
//! would make the request's `enqueue_attempt` and the response's `seal_end` share one
//! timeline, and a later generation would silently overwrite an earlier one. Each stage
//! is therefore stored per **`MessageKey` (flow, direction, ordinal)** *and* per pass kind
//! (milestone vs final), so a terminal pass can never stitch a non-final pass's stages.
//!
//! ## Bounds
//!
//! * Off unless `HYDRA_CAPTURE_PROBE_PATH` is set. The environment is read once
//!   (`OnceLock`); the hot path is one atomic load and a branch.
//! * At most [`MAX_FLOWS`] pinned flows and [`MAX_MESSAGES`] messages per flow. Exceeding
//!   either is counted in `overflowed` and **never evicts an existing probe**.
//! * A fixed array; no per-event growth, no per-packet logging, no read endpoint.

use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::Instant;

/// Pinned flows retained at once. Two gate attempts need two; eight is generous.
pub(crate) const MAX_FLOWS: usize = 8;
/// Messages retained per pinned flow: request + response + two spare ordinals.
pub(crate) const MAX_MESSAGES: usize = 4;
/// Environment variable holding the probe request-path prefix, e.g. `/p/zzprobe`.
pub(crate) const PATH_ENV: &str = "HYDRA_CAPTURE_PROBE_PATH";

/// One observable stage of a message's path through the capture pipeline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stage {
    EnqueueAttempt,
    Enqueued,
    DequeueStart,
    SealBegin,
    SealEnd,
    CheckpointBegin,
    CheckpointEnd,
    ParseEnd,
    Publish,
    /// `try_admit` entered admission for the event, before the encoded-size,
    /// poison/halt, quota and channel checks. An attempt is not a success.
    SpoolAdmitAttempt,
    /// `try_admit`'s channel `try_send` returned `Ok`. This is admission into
    /// the bounded spool queue, not publication: `Publish` above is only
    /// publish-entry.
    SpoolAdmitOk,
    /// `try_admit` refused the event (oversize, queue, quota, halt).
    SpoolAdmitDrop,
    /// The single writer assigned a durable sequence.
    SpoolAssigned,
    /// Segment bytes and `state.json` are fsynced; the sequence is durable.
    SpoolDurable,
}

impl Stage {
    pub(crate) const COUNT: usize = 14;

    pub(crate) fn index(self) -> usize {
        match self {
            Self::EnqueueAttempt => 0,
            Self::Enqueued => 1,
            Self::DequeueStart => 2,
            Self::SealBegin => 3,
            Self::SealEnd => 4,
            Self::CheckpointBegin => 5,
            Self::CheckpointEnd => 6,
            Self::ParseEnd => 7,
            Self::Publish => 8,
            Self::SpoolAdmitAttempt => 9,
            Self::SpoolAdmitOk => 10,
            Self::SpoolAdmitDrop => 11,
            Self::SpoolAssigned => 12,
            Self::SpoolDurable => 13,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::EnqueueAttempt => "enqueue_attempt",
            Self::Enqueued => "enqueued",
            Self::DequeueStart => "dequeue_start",
            Self::SealBegin => "seal_begin",
            Self::SealEnd => "seal_end",
            Self::CheckpointBegin => "checkpoint_begin",
            Self::CheckpointEnd => "checkpoint_end",
            Self::ParseEnd => "parse_end",
            Self::Publish => "publish",
            Self::SpoolAdmitAttempt => "spool_admit_attempt",
            Self::SpoolAdmitOk => "spool_admit_ok",
            Self::SpoolAdmitDrop => "spool_admit_drop",
            Self::SpoolAssigned => "spool_assigned",
            Self::SpoolDurable => "spool_durable",
        }
    }

    /// Every stage, in pipeline order. Used by `flush` for a stable timeline.
    pub(crate) const ALL: [Self; Self::COUNT] = [
        Self::EnqueueAttempt,
        Self::Enqueued,
        Self::DequeueStart,
        Self::SealBegin,
        Self::SealEnd,
        Self::CheckpointBegin,
        Self::CheckpointEnd,
        Self::ParseEnd,
        Self::Publish,
        Self::SpoolAdmitAttempt,
        Self::SpoolAdmitOk,
        Self::SpoolAdmitDrop,
        Self::SpoolAssigned,
        Self::SpoolDurable,
    ];
}

/// Which pass a stage belongs to. A terminal pass and a milestone pass are different
/// observations of the same message and must never be merged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Pass {
    Milestone,
    Final,
}

impl Pass {
    pub(crate) const COUNT: usize = 2;

    pub(crate) fn index(self) -> usize {
        match self {
            Self::Milestone => 0,
            Self::Final => 1,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Milestone => "milestone",
            Self::Final => "final",
        }
    }
}

/// One fixed-size observation. No owned data, so a slot cannot grow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Entry {
    pub(crate) stage: Stage,
    /// Microseconds since the tracer's single run epoch.
    pub(crate) offset_us: u64,
    /// Parsed prefix length for this pass.
    pub(crate) generation: u64,
    /// Stage-specific integer: finals still queued, or worker ordinal.
    pub(crate) aux: u64,
}

/// Identity of one traced message, held in the slot table (never in `Entry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MessageKey {
    pub(crate) flow_id: String,
    pub(crate) direction: i32,
    pub(crate) ordinal: u64,
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    entries: [[Option<Entry>; Stage::COUNT]; Pass::COUNT],
    /// Producer `(generation, revision)` stamp of the spool stages in each pass.
    /// A later revision of the same message must not stitch its durable path
    /// onto the previous one. Generation is part of the stamp because a reparse
    /// that advances the parsed prefix may legitimately restart the revision;
    /// the pair is monotonic per message, so an out-of-order older observation
    /// is ignored rather than allowed to erase a newer timeline.
    spool_stamp: [Option<(u64, u64)>; Pass::COUNT],
}

impl Default for Slot {
    fn default() -> Self {
        Self {
            entries: [[None; Stage::COUNT]; Pass::COUNT],
            spool_stamp: [None; Pass::COUNT],
        }
    }
}

struct Inner {
    started: Instant,
    prefix: String,
    flows: [Option<String>; MAX_FLOWS],
    keys: [Option<MessageKey>; MAX_FLOWS * MAX_MESSAGES],
    slots: [Slot; MAX_FLOWS * MAX_MESSAGES],
    /// Pins refused because every flow or message slot was taken. Reported, never silent.
    overflowed: u64,
}

/// Process-wide tracer.
pub(crate) struct ProbeTrace {
    inner: Option<Mutex<Inner>>,
    flushed: AtomicBool,
}

static GLOBAL: OnceLock<ProbeTrace> = OnceLock::new();

fn empty_inner(prefix: String) -> Inner {
    Inner {
        started: Instant::now(),
        prefix,
        flows: std::array::from_fn(|_| None),
        keys: std::array::from_fn(|_| None),
        slots: [Slot::default(); MAX_FLOWS * MAX_MESSAGES],
        overflowed: 0,
    }
}

impl ProbeTrace {
    /// The process-wide tracer; the environment is read on first use only.
    pub(crate) fn global() -> &'static Self {
        GLOBAL.get_or_init(|| match std::env::var(PATH_ENV) {
            Ok(prefix) if !prefix.is_empty() && prefix.len() <= 64 => Self {
                inner: Some(Mutex::new(empty_inner(prefix))),
                flushed: AtomicBool::new(false),
            },
            _ => Self {
                inner: None,
                flushed: AtomicBool::new(false),
            },
        })
    }

    #[cfg(test)]
    pub(crate) fn with_path(prefix: &str) -> Self {
        Self {
            inner: Some(Mutex::new(empty_inner(prefix.to_owned()))),
            flushed: AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    pub(crate) fn disabled() -> Self {
        Self {
            inner: None,
            flushed: AtomicBool::new(false),
        }
    }

    pub(crate) fn enabled(&self) -> bool {
        self.inner.is_some()
    }

    /// Whether this flow is already pinned. The spool observer uses this before
    /// allocating a `MessageKey` for an unrelated flow.
    pub(crate) fn pinned(&self, flow_id: &str) -> bool {
        let Some(inner) = &self.inner else {
            return false;
        };
        let inner = inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.flows.iter().flatten().any(|flow| flow == flow_id)
    }

    /// Pin `flow_id` when this request target belongs to the probe path.
    ///
    /// Called at request header completion, so every later stage can be captured.
    pub(crate) fn pin(&self, flow_id: &str, target: Option<&str>) -> bool {
        let Some(inner) = &self.inner else {
            return false;
        };
        let Some(target) = target else {
            return false;
        };
        let mut inner = inner.lock().unwrap_or_else(|e| e.into_inner());
        if !target.starts_with(&inner.prefix) {
            return false;
        }
        if inner.flows.iter().flatten().any(|flow| flow == flow_id) {
            return true;
        }
        let Some(slot) = inner.flows.iter().position(|flow| flow.is_none()) else {
            // Never evict a probe that is already pinned: report the refusal instead.
            inner.overflowed = inner.overflowed.saturating_add(1);
            return false;
        };
        inner.flows[slot] = Some(flow_id.to_owned());
        true
    }

    /// Record one stage for one message pass of a pinned flow.
    ///
    /// Returns false for an unpinned flow, or when the message bound is exhausted.
    pub(crate) fn mark(
        &self,
        stage: Stage,
        key: &MessageKey,
        pass: Pass,
        generation: u64,
        aux: u64,
    ) -> bool {
        self.mark_revision(stage, key, pass, generation, aux, None)
    }

    /// Record one stage together with the producer revision when the caller has
    /// it. A different revision of the same message and pass clears the previous
    /// spool stages first, so the durable path of revision 2 cannot be stitched
    /// onto revision 1. Non-spool stages pass `None` and are never cleared here.
    pub(crate) fn mark_revision(
        &self,
        stage: Stage,
        key: &MessageKey,
        pass: Pass,
        generation: u64,
        aux: u64,
        revision: Option<u64>,
    ) -> bool {
        let Some(inner) = &self.inner else {
            return false;
        };
        let mut inner = inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(flow_slot) = inner
            .flows
            .iter()
            .position(|flow| flow.as_deref() == Some(key.flow_id.as_str()))
        else {
            return false;
        };
        let base = flow_slot * MAX_MESSAGES;
        let window = &mut inner.keys[base..base + MAX_MESSAGES];
        let index = match window.iter().position(|slot| slot.as_ref() == Some(key)) {
            Some(index) => index,
            None => match window.iter().position(|slot| slot.is_none()) {
                Some(index) => {
                    window[index] = Some(key.clone());
                    inner.slots[base + index] = Slot::default();
                    index
                }
                None => {
                    // Bounded: report rather than overwrite a tracked message.
                    inner.overflowed = inner.overflowed.saturating_add(1);
                    return false;
                }
            },
        };
        let offset_us = inner.started.elapsed().as_micros().min(u64::MAX as u128) as u64;
        let slot = &mut inner.slots[base + index];
        if let Some(revision) = revision {
            let stamp = (generation, revision);
            let spool = Stage::SpoolAdmitAttempt.index()..=Stage::SpoolDurable.index();
            let has_spool = spool
                .clone()
                .any(|stage| slot.entries[pass.index()][stage].is_some());
            match slot.spool_stamp[pass.index()] {
                // An older observation arrived late. Ignore it: it must not
                // erase or relabel a newer revision/generation timeline.
                Some(previous) if previous > stamp => return false,
                // A genuinely newer publication of the same message and pass.
                // Clear only the spool stages; the publish milestones belong to
                // the message, not to the publication revision.
                Some(previous) if previous != stamp && has_spool => {
                    for stage in spool {
                        slot.entries[pass.index()][stage] = None;
                    }
                }
                _ => {}
            }
            slot.spool_stamp[pass.index()] = Some(stamp);
        }
        slot.entries[pass.index()][stage.index()] = Some(Entry {
            stage,
            offset_us,
            generation,
            aux,
        });
        true
    }

    /// One bounded summary line, or `None` when disabled or nothing was traced.
    pub(crate) fn flush(&self) -> Option<String> {
        let inner = self
            .inner
            .as_ref()?
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut parts = Vec::new();
        for (flow_slot, flow) in inner.flows.iter().enumerate() {
            let Some(flow) = flow else { continue };
            let base = flow_slot * MAX_MESSAGES;
            for offset in 0..MAX_MESSAGES {
                let Some(key) = &inner.keys[base + offset] else {
                    continue;
                };
                for pass in [Pass::Milestone, Pass::Final] {
                    let timeline = Stage::ALL
                        .iter()
                        .filter_map(|stage| {
                            inner.slots[base + offset].entries[pass.index()][stage.index()].map(
                                |entry| {
                                    format!(
                                        "{}@{}+{}[{}]",
                                        entry.stage.as_str(),
                                        entry.offset_us,
                                        entry.generation,
                                        entry.aux
                                    )
                                },
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(",");
                    if !timeline.is_empty() {
                        parts.push(format!(
                            "flow={flow} dir={} ord={} pass={}: {timeline}",
                            key.direction,
                            key.ordinal,
                            pass.as_str()
                        ));
                    }
                }
            }
        }
        let overflowed = inner.overflowed;
        if parts.is_empty() && overflowed == 0 {
            return None;
        }
        self.flushed.store(true, Ordering::Release);
        Some(format!(
            "capture probe trace (overflowed={overflowed}): {}",
            parts.join(" | ")
        ))
    }

    /// Pins refused because a bound was reached. Reported in the flush line.
    #[cfg(test)]
    pub(crate) fn overflowed(&self) -> u64 {
        self.inner
            .as_ref()
            .map(|inner| inner.lock().unwrap_or_else(|e| e.into_inner()).overflowed)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(flow: &str, direction: i32, ordinal: u64) -> MessageKey {
        MessageKey {
            flow_id: flow.to_owned(),
            direction,
            ordinal,
        }
    }

    #[test]
    fn a_matrix_path_is_not_the_probe_path() {
        // `/p/` is used by the matrix and load generators too; the probe uses a narrower
        // prefix so those flows are never pinned.
        let trace = ProbeTrace::with_path("/p/zzprobe");
        assert!(!trace.pin("matrix-flow", Some("/p/1a2b3c4d5e6f7a8b/fixed")));
        assert!(trace.pin("probe-flow", Some("/p/zzprobe1a2b/fixed")));
    }

    #[test]
    fn request_and_response_keep_separate_timelines() {
        let trace = ProbeTrace::with_path("/p/zzprobe");
        trace.pin("flow-1", Some("/p/zzprobe1/fixed"));
        let request = key("flow-1", 1, 1);
        let response = key("flow-1", 2, 1);
        assert!(trace.mark(Stage::EnqueueAttempt, &request, Pass::Final, 10, 0));
        assert!(trace.mark(Stage::SealEnd, &response, Pass::Final, 20, 0));
        let summary = trace.flush().expect("summary");
        let req = summary
            .find("dir=1 ord=1 pass=final")
            .expect("request timeline");
        let resp = summary
            .find("dir=2 ord=1 pass=final")
            .expect("response timeline");
        assert_ne!(req, resp, "request and response must not share a timeline");
        // The request line must not contain the response's seal stage.
        let request_line = summary[req..].split('|').next().unwrap();
        assert!(!request_line.contains("seal_end"), "{summary}");
    }

    #[test]
    fn a_final_pass_never_stitches_a_milestone_pass() {
        let trace = ProbeTrace::with_path("/p/zzprobe");
        trace.pin("flow-1", Some("/p/zzprobe1/fixed"));
        let message = key("flow-1", 1, 1);
        // A milestone publishes early...
        assert!(trace.mark(Stage::Publish, &message, Pass::Milestone, 5, 0));
        // ...and the terminal pass records its own stages under its own generation.
        assert!(trace.mark(Stage::EnqueueAttempt, &message, Pass::Final, 900, 0));
        let summary = trace.flush().expect("summary");
        let milestone = summary
            .split('|')
            .find(|part| part.contains("pass=milestone"))
            .expect("milestone timeline");
        let terminal = summary
            .split('|')
            .find(|part| part.contains("pass=final"))
            .expect("final timeline");
        assert!(milestone.contains("publish@"), "{summary}");
        assert!(!milestone.contains("enqueue_attempt"), "{summary}");
        assert!(terminal.contains("enqueue_attempt@"), "{summary}");
        assert!(!terminal.contains("publish@"), "{summary}");
    }

    #[test]
    fn two_ordinals_on_one_flow_are_distinct() {
        let trace = ProbeTrace::with_path("/p/zzprobe");
        trace.pin("flow-1", Some("/p/zzprobe1/fixed"));
        trace.mark(
            Stage::EnqueueAttempt,
            &key("flow-1", 1, 1),
            Pass::Final,
            10,
            0,
        );
        trace.mark(
            Stage::EnqueueAttempt,
            &key("flow-1", 1, 2),
            Pass::Final,
            20,
            0,
        );
        let summary = trace.flush().expect("summary");
        assert!(summary.contains("ord=1"), "{summary}");
        assert!(summary.contains("ord=2"), "{summary}");
    }

    #[test]
    fn a_probe_keeps_every_stage_under_four_thousand_unrelated_finals() {
        let trace = ProbeTrace::with_path("/p/zzprobe");
        trace.pin("probe", Some("/p/zzprobe1/fixed"));
        let message = key("probe", 1, 1);
        for stage in Stage::ALL {
            assert!(trace.mark(stage, &message, Pass::Final, 7, 0));
        }
        for index in 0..4_000u32 {
            let other = key(&format!("other-{index}"), 1, 1);
            for stage in Stage::ALL {
                assert!(!trace.mark(stage, &other, Pass::Final, 1, 0));
            }
        }
        let summary = trace.flush().expect("summary");
        for stage in Stage::ALL {
            assert!(
                summary.contains(stage.as_str()),
                "{} evicted: {summary}",
                stage.as_str()
            );
        }
    }

    #[test]
    fn slot_exhaustion_is_counted_and_never_evicts_a_pinned_probe() {
        let trace = ProbeTrace::with_path("/p/zzprobe");
        assert!(trace.pin("probe-0", Some("/p/zzprobe0/fixed")));
        trace.mark(Stage::Publish, &key("probe-0", 1, 1), Pass::Final, 1, 0);
        for index in 1..(MAX_FLOWS + 3) {
            trace.pin(&format!("probe-{index}"), Some("/p/zzprobe/fixed"));
        }
        assert!(trace.overflowed() >= 3, "refused pins must be counted");
        let summary = trace.flush().expect("summary");
        assert!(
            summary.contains("probe-0"),
            "the first pinned probe must survive: {summary}"
        );
    }

    #[test]
    fn message_exhaustion_is_bounded_without_losing_the_first_messages() {
        let trace = ProbeTrace::with_path("/p/zzprobe");
        trace.pin("probe", Some("/p/zzprobe/fixed"));
        for ordinal in 1..=(MAX_MESSAGES as u64 + 2) {
            trace.mark(Stage::Publish, &key("probe", 1, ordinal), Pass::Final, 1, 0);
        }
        assert!(trace.overflowed() >= 2, "excess messages must be counted");
        let summary = trace.flush().expect("summary");
        assert!(summary.contains("ord=1"), "{summary}");
    }

    #[test]
    fn a_disabled_tracer_records_nothing() {
        let trace = ProbeTrace::disabled();
        assert!(!trace.enabled());
        assert!(!trace.pinned("flow"));
        assert!(!trace.pin("flow", Some("/p/zzprobe/fixed")));
        assert!(!trace.mark(Stage::Publish, &key("flow", 1, 1), Pass::Final, 1, 0));
        for stage in [
            Stage::SpoolAdmitAttempt,
            Stage::SpoolAdmitOk,
            Stage::SpoolAssigned,
            Stage::SpoolDurable,
        ] {
            assert!(!trace.mark(stage, &key("flow", 1, 1), Pass::Final, 1, 1));
        }
        assert!(trace.flush().is_none());
    }

    #[test]
    fn spool_stages_are_selected_by_the_pin_and_carry_the_durable_sequence() {
        let trace = ProbeTrace::with_path("/p/zzprobe");
        assert!(!trace.pinned("probe"));
        assert!(trace.pin("probe", Some("/p/zzprobe1/fixed")));
        assert!(trace.pinned("probe"));
        assert!(!trace.pinned("unrelated"));

        let message = key("probe", 1, 1);
        assert!(trace.mark(Stage::SpoolAdmitAttempt, &message, Pass::Final, 8, 0));
        assert!(trace.mark(Stage::SpoolAdmitOk, &message, Pass::Final, 8, 0));
        assert!(trace.mark(Stage::SpoolAssigned, &message, Pass::Final, 8, 42));
        assert!(trace.mark(Stage::SpoolDurable, &message, Pass::Final, 8, 42));
        // An event of a flow that was never pinned is never labelled.
        assert!(!trace.mark(
            Stage::SpoolAdmitOk,
            &key("unrelated", 1, 1),
            Pass::Final,
            8,
            0
        ));

        let summary = trace.flush().expect("summary");
        let line = summary.split('|').next().expect("line");
        assert!(line.contains("spool_admit_attempt@"), "{summary}");
        assert!(line.contains("spool_admit_ok@"), "{summary}");
        assert!(line.contains("spool_assigned@"), "{summary}");
        // `[aux]` is the spool sequence for these stages.
        assert!(
            line.contains("spool_durable@") && line.contains("[42]"),
            "{summary}"
        );
    }

    #[test]
    fn a_new_revision_clears_the_previous_spool_timeline() {
        let trace = ProbeTrace::with_path("/p/zzprobe");
        trace.pin("probe", Some("/p/zzprobe1/fixed"));
        let message = key("probe", 1, 1);
        assert!(trace.mark_revision(Stage::SpoolAdmitOk, &message, Pass::Final, 8, 0, Some(1)));
        assert!(trace.mark_revision(Stage::SpoolAssigned, &message, Pass::Final, 8, 42, Some(1)));
        // Revision 2 of the same message and pass is a different publication.
        // The revision-1 assignment must not be stitched to revision-2
        // durability, and the publish milestones (not recorded here) survive.
        assert!(trace.mark_revision(Stage::SpoolAdmitOk, &message, Pass::Final, 8, 0, Some(2)));
        assert!(trace.mark_revision(Stage::SpoolDurable, &message, Pass::Final, 8, 43, Some(2)));
        let summary = trace.flush().expect("summary");
        assert!(!summary.contains("[42]"), "{summary}");
        assert!(
            summary.contains("spool_durable@") && summary.contains("[43]"),
            "{summary}"
        );
    }

    #[test]
    fn a_late_older_revision_is_ignored_instead_of_erasing_the_newer_one() {
        let trace = ProbeTrace::with_path("/p/zzprobe");
        trace.pin("probe", Some("/p/zzprobe1/fixed"));
        let message = key("probe", 1, 1);
        assert!(trace.mark_revision(Stage::SpoolAdmitOk, &message, Pass::Final, 9, 0, Some(3)));
        assert!(trace.mark_revision(Stage::SpoolDurable, &message, Pass::Final, 9, 44, Some(3)));
        // A delayed observation from an older generation/revision must be
        // rejected, not allowed to erase the newer durable timeline.
        assert!(!trace.mark_revision(Stage::SpoolAssigned, &message, Pass::Final, 8, 42, Some(1)));
        let summary = trace.flush().expect("summary");
        assert!(!summary.contains("[42]"), "{summary}");
        assert!(summary.contains("[44]"), "{summary}");
    }

    #[test]
    fn stage_table_matches_the_capture_pipeline_order() {
        assert_eq!(Stage::ALL.len(), Stage::COUNT);
        for (index, stage) in Stage::ALL.iter().enumerate() {
            assert_eq!(stage.index(), index, "{}", stage.as_str());
        }
        let mut names: Vec<&str> = Stage::ALL.iter().map(|stage| stage.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Stage::COUNT, "stage names must be distinct");
    }

    #[test]
    fn entries_stay_fixed_size_and_own_nothing() {
        assert!(
            std::mem::size_of::<Entry>() <= 32,
            "Entry grew to {} bytes",
            std::mem::size_of::<Entry>()
        );
        assert!(!std::mem::needs_drop::<Entry>(), "Entry must own nothing");
    }

    #[test]
    fn flush_is_idempotent() {
        let trace = ProbeTrace::with_path("/p/zzprobe");
        trace.pin("flow", Some("/p/zzprobe/fixed"));
        trace.mark(Stage::Publish, &key("flow", 1, 1), Pass::Final, 1, 0);
        assert_eq!(trace.flush(), trace.flush());
    }
}
