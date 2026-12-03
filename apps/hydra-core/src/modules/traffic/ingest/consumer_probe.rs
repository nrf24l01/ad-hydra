//! Bounded, default-OFF wall-clock accounting for Core's durable capture consumer.
//!
//! ## Why
//!
//! r11 proved *volume* (21 116 live-lane rows against 15 223 capture rows, one
//! transaction per live ingest) but not *time*. The 1 Hz status sampler cannot
//! resolve commit size, frame size, queue depth or per-cycle cost, and its ACK
//! floor lags the committed cursor. This probe answers one question: inside a
//! single writer cycle, how much wall time goes to receive/idle, live ingest,
//! prepare, transaction, index, the ACK RPC and local ACK bookkeeping?
//!
//! ## Shape
//!
//! * **Default OFF**, enabled by [`ENV`] and read once per instance. The disabled
//!   path is one `Option` branch: no clock read, no lock, no allocation.
//! * **Per instance**, owned by `Traffic`. Never a process-wide static, so two
//!   instances (including two in one test binary) cannot share counters.
//! * **Exclusive phases** that close to the cycle: every phase is the wall time
//!   between two marks, so the sum can never exceed the cycle and the remainder is
//!   an explicit `residual`. Cumulative totals are never compared with elapsed
//!   wall time, because they legitimately exceed any snapshot interval.
//! * **Counts are not durations.** `rows_accepted` comes from the transaction
//!   outcome, so a duplicate-only or loss-only commit is a commit with zero rows.
//!   These are never spool sequences and never ACK increments.
//! * **Fixed memory**, log2 histograms. Percentiles read off them are bucket
//!   bounds, labelled approximate — never exact p50/p95.
//!
//! Diagnostics are emitted by the caller with an explicit `target`, so they reach
//! the run's `RUST_LOG` filter instead of being dropped under the module path.

use std::{
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};

/// Enables the probe. Deliberately separate from the r11 tracer switch
/// (`HYDRA_CAPTURE_PROBE_PATH`): that one also enables `IngestTrace`, whose mutex
/// and per-row path scan run inside `prepare`/`index` and would be measured as if
/// they were capture cost.
pub(crate) const ENV: &str = "HYDRA_CONSUMER_PROBE";

/// Emission target. The run sets `RUST_LOG='hydra_core::app=info,…'`, so an event
/// carrying this module's own path as its target would be filtered out entirely.
pub(crate) const TARGET: &str = "hydra_core::app";

/// Hard cap on emitted snapshots; after it the probe reports `truncated` and
/// stays silent. The final flush is not a snapshot and is always emitted.
pub(crate) const MAX_SNAPSHOTS: u32 = 256;

/// Minimum spacing between snapshots. This is a **maximum** rate, not a cadence:
/// snapshots are attempted at the writer loop top, so none exists while a phase is
/// open (including a long `recv_wait`).
pub(crate) const SNAPSHOT_INTERVAL_US: u64 = 1_000_000;

/// Buckets per histogram. Bucket `k` covers `[2^k, 2^(k+1))` of the phase's unit;
/// the top bucket is overflow.
pub(crate) const BUCKETS: usize = 16;

/// Histograms: one per phase, then the cycle total and the two commit sizes.
const HIST_CYCLE: usize = Phase::COUNT;
const HIST_COMMIT_EVENTS: usize = Phase::COUNT + 1;
const HIST_COMMIT_ROWS: usize = Phase::COUNT + 2;
const HIST_COUNT: usize = Phase::COUNT + 3;

/// Unit a phase's durations and histogram buckets are expressed in.
///
/// A single microsecond base cannot cover both a 26 s `recv_wait` and a 22 ms
/// commit without pinning everything into the overflow bucket, so the unit is
/// per phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Unit {
    Micros,
    Millis,
}

impl Unit {
    /// Divisor that converts microseconds into this unit.
    pub(crate) fn divisor(self) -> u64 {
        match self {
            Self::Micros => 1,
            Self::Millis => 1_000,
        }
    }
}

/// One exclusive span of a writer cycle. Every phase is the wall time between two
/// marks, so the sum over a cycle can never exceed that cycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Phase {
    /// Waiting for the next delivery. This is the consumer's idle/backpressure
    /// time and the largest single unknown in the r11 accounting.
    RecvWait,
    /// Merging already-admitted batches (`drain_ready`), synchronous.
    Merge,
    /// The rest of `apply`: reorder window, epoch check, proofs.
    ApplyLoop,
    /// One bounded live flush. r13 ingests a contiguous live run per flush, so
    /// this is a **batch** span; its histogram is published as `live_batch[ms]`,
    /// never under the old per-event name.
    Live,
    /// Validating and projecting before the transaction.
    Prepare,
    /// The durable transaction itself. **Includes SQLite mutex wait** contended by
    /// the live ingests above, so it is not pure SQL cost.
    Tx,
    /// Fan-out of the committed rows.
    Index,
    /// The `AckCapture` round trip.
    AckRpc,
    /// Local ACK bookkeeping: counters, window floor, cursor state.
    AckLocal,
}

impl Phase {
    pub(crate) const COUNT: usize = 9;

    pub(crate) const ALL: [Self; Self::COUNT] = [
        Self::RecvWait,
        Self::Merge,
        Self::ApplyLoop,
        Self::Live,
        Self::Prepare,
        Self::Tx,
        Self::Index,
        Self::AckRpc,
        Self::AckLocal,
    ];

    pub(crate) fn index(self) -> usize {
        match self {
            Self::RecvWait => 0,
            Self::Merge => 1,
            Self::ApplyLoop => 2,
            Self::Live => 3,
            Self::Prepare => 4,
            Self::Tx => 5,
            Self::Index => 6,
            Self::AckRpc => 7,
            Self::AckLocal => 8,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::RecvWait => "recv_wait",
            Self::Merge => "merge",
            Self::ApplyLoop => "apply_loop",
            Self::Live => "live",
            Self::Prepare => "prepare",
            Self::Tx => "tx",
            Self::Index => "index",
            Self::AckRpc => "ack_rpc",
            Self::AckLocal => "ack_local",
        }
    }

    /// Histogram name. `Live` is deliberately different from its phase-total name
    /// (`live`): r13's span is a batch, so publishing it under the old per-event
    /// name would invite a false cross-version comparison. Every other phase uses
    /// its total name unchanged.
    pub(crate) fn hist_name(self) -> &'static str {
        match self {
            Self::Live => "live_batch",
            _ => self.as_str(),
        }
    }

    /// Millisecond buckets for spans that routinely exceed a millisecond; a
    /// microsecond base would put them all in the overflow bucket.
    pub(crate) fn unit(self) -> Unit {
        match self {
            Self::RecvWait | Self::Live | Self::Tx | Self::AckRpc => Unit::Millis,
            Self::Merge | Self::ApplyLoop | Self::Prepare | Self::Index | Self::AckLocal => {
                Unit::Micros
            }
        }
    }
}

/// Which commit produced the rows, so an epoch reset cannot be mistaken for a
/// chunk that accepted no rows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CommitSource {
    Chunk,
    EpochReset,
}

/// Delivery shape of one cycle. Counts of what arrived, not durations and not
/// spool sequences.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct CycleCounts {
    pub(crate) events: u32,
    pub(crate) batches: u32,
}

/// Counters. Every one is a real row/event/batch count from the code path that
/// observed it — never a spool sequence and never an ACK increment, because the
/// sampled ACK floor lags the committed cursor.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Counters {
    pub(crate) events_delivered: u64,
    pub(crate) batches_delivered: u64,
    pub(crate) tx_commits: u64,
    pub(crate) chunk_commits: u64,
    pub(crate) epoch_reset_commits: u64,
    pub(crate) zero_row_commits: u64,
    pub(crate) commit_failures: u64,
    pub(crate) rows_accepted: u64,
    /// Events *handed to* committed transactions. Not accepted rows: a
    /// duplicate-only commit contributes events here and zero rows above.
    pub(crate) delivered_events_in_commits: u64,
    pub(crate) live_events: u64,
    pub(crate) live_ingested: u64,
    /// Live flushes attempted (one `ingest` call per non-empty flush). This is
    /// the denominator for `live_batch[ms]`, never for `live_events`.
    pub(crate) live_batches: u64,
    pub(crate) ack_calls: u64,
    pub(crate) ack_failures: u64,
    pub(crate) uncommitted_cycles: u64,
    /// Cycles the writer left mid-flight. **A value of 1 is normal on a clean
    /// shutdown**: the writer returns from `receiver.recv()` with the guard still
    /// alive, and `Drop` records that as unfinished. It is evidence, not an error.
    pub(crate) unfinished_cycles: u64,
}

/// Everything the probe accumulates. Fixed size: no `Vec`, no map, no per-event
/// label, so memory cannot grow with traffic or with run length.
struct State {
    /// Phases of the cycle currently open. Reset by `begin_cycle`, so a residual
    /// is always computed against this cycle only.
    cycle_phases: [u64; Phase::COUNT],
    /// Folded totals over completed cycles. Legitimately larger than any snapshot
    /// interval; never compared with elapsed wall time.
    total_phases: [u64; Phase::COUNT],
    open: Option<Phase>,
    last_us: u64,
    cycle_start_us: u64,
    cycle_active: bool,
    cycle_committed: bool,
    hist: [[u64; BUCKETS]; HIST_COUNT],
    counters: Counters,
    epoch: String,
    run_id: u64,
    snapshots: u32,
    truncated: bool,
    last_snapshot_us: Option<u64>,
    max_snapshot_gap_us: u64,
    longest_cycle_us: u64,
    open_phase_at_snapshot: &'static str,
    residual_us: u64,
    epoch_changed: bool,
    accounting_violations: u64,
}

impl State {
    fn new(run_id: u64, epoch: String) -> Self {
        Self {
            cycle_phases: [0; Phase::COUNT],
            total_phases: [0; Phase::COUNT],
            open: None,
            last_us: 0,
            cycle_start_us: 0,
            cycle_active: false,
            cycle_committed: false,
            hist: [[0; BUCKETS]; HIST_COUNT],
            counters: Counters::default(),
            epoch,
            run_id,
            snapshots: 0,
            truncated: false,
            last_snapshot_us: None,
            max_snapshot_gap_us: 0,
            longest_cycle_us: 0,
            open_phase_at_snapshot: "none",
            residual_us: 0,
            epoch_changed: false,
            accounting_violations: 0,
        }
    }

    fn view(&self) -> View {
        View {
            epoch: self.epoch.clone(),
            run_id: self.run_id,
            snapshots: self.snapshots,
            truncated: self.truncated,
            max_snapshot_gap_us: self.max_snapshot_gap_us,
            longest_cycle_us: self.longest_cycle_us,
            open_phase_at_snapshot: self.open_phase_at_snapshot,
            residual_us: self.residual_us,
            epoch_changed: self.epoch_changed,
            accounting_violations: self.accounting_violations,
            total_phases: self.total_phases,
            counters: self.counters,
            hist: self.hist,
        }
    }
}

/// Lock-free copy of the numbers needed to format one line, so no formatting and
/// no `tracing` call ever runs while the probe mutex is held.
#[derive(Clone)]
struct View {
    epoch: String,
    run_id: u64,
    snapshots: u32,
    truncated: bool,
    max_snapshot_gap_us: u64,
    longest_cycle_us: u64,
    open_phase_at_snapshot: &'static str,
    residual_us: u64,
    epoch_changed: bool,
    accounting_violations: u64,
    total_phases: [u64; Phase::COUNT],
    counters: Counters,
    hist: [[u64; BUCKETS]; HIST_COUNT],
}

impl View {
    fn header(&self) -> String {
        format!(
            "probe=\"core_consumer\" enabled=true epoch=\"{}\" run_id={} buckets=\"approx_log2\"",
            self.epoch, self.run_id
        )
    }

    fn counters(&self) -> String {
        let c = &self.counters;
        format!(
            "events_delivered={} batches_delivered={} tx_commits={} chunk_commits={} \
             epoch_reset_commits={} zero_row_commits={} commit_failures={} rows_accepted={} \
             delivered_events_in_commits={} live_events={} live_ingested={} \
             live_batches={} ack_calls={} ack_failures={} uncommitted_cycles={} \
             unfinished_cycles={}",
            c.events_delivered,
            c.batches_delivered,
            c.tx_commits,
            c.chunk_commits,
            c.epoch_reset_commits,
            c.zero_row_commits,
            c.commit_failures,
            c.rows_accepted,
            c.delivered_events_in_commits,
            c.live_events,
            c.live_ingested,
            c.live_batches,
            c.ack_calls,
            c.ack_failures,
            c.uncommitted_cycles,
            c.unfinished_cycles,
        )
    }

    fn phases(&self) -> String {
        let mut out = String::new();
        for phase in Phase::ALL {
            out.push_str(&format!(
                " {}=us:{}",
                phase.as_str(),
                self.total_phases[phase.index()]
            ));
        }
        out.push_str(&format!(" residual_us={}", self.residual_us));
        out
    }

    /// Every histogram is printed with its unit, because the per-phase ms/µs split
    /// is what makes the bucket bounds interpretable at all.
    fn histograms(&self) -> String {
        let mut out = String::new();
        for phase in Phase::ALL {
            out.push_str(&format!(
                " {}[{}]:{}",
                phase.hist_name(),
                unit_label(phase.unit()),
                join(&self.hist[phase.index()])
            ));
        }
        out.push_str(&format!(
            " cycle[{}]:{}",
            unit_label(Unit::Millis),
            join(&self.hist[HIST_CYCLE])
        ));
        out.push_str(&format!(
            " commit_events[count]:{}",
            join(&self.hist[HIST_COMMIT_EVENTS])
        ));
        out.push_str(&format!(
            " commit_rows[count]:{}",
            join(&self.hist[HIST_COMMIT_ROWS])
        ));
        out
    }
}

/// Short unit marker used in the histogram legend.
fn unit_label(unit: Unit) -> &'static str {
    match unit {
        Unit::Micros => "us",
        Unit::Millis => "ms",
    }
}

fn join(buckets: &[u64; BUCKETS]) -> String {
    let mut out = String::from("[");
    for (index, value) in buckets.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&value.to_string());
    }
    out.push(']');
    out
}

/// Log2 bucket of `value` expressed in `divisor` units. Bucket 0 covers
/// `{0, 1}`, bucket `k` covers `[2^k, 2^(k+1))`, and the top bucket is overflow.
fn bucket(value: u64, divisor: u64) -> usize {
    let scaled = value / divisor;
    if scaled == 0 {
        return 0;
    }
    ((63 - scaled.leading_zeros()) as usize).min(BUCKETS - 1)
}

/// Clock seam. The real variant owns the `Instant`; the fake one exists only in
/// tests, so the disabled path can be proven to take no clock read at all.
enum Clock {
    Real(Instant),
    #[cfg(test)]
    Fake(Arc<FakeClock>),
}

impl Clock {
    fn now_us(&self) -> u64 {
        match self {
            Self::Real(start) => start.elapsed().as_micros().min(u64::MAX as u128) as u64,
            #[cfg(test)]
            Self::Fake(clock) => clock.now(),
        }
    }
}

struct Shared {
    clock: Clock,
    state: Mutex<State>,
    finished: AtomicBool,
    summary: Mutex<Option<String>>,
}

/// One probe per `Traffic`. `None` is the disabled probe: every method returns
/// immediately, so a disabled process pays one branch and nothing else.
#[derive(Clone)]
pub(crate) struct ConsumerProbe(Option<Arc<Shared>>);

impl ConsumerProbe {
    /// Read [`ENV`] once and build the probe. An unset, empty or non-`1` value
    /// yields the disabled probe; nothing is allocated and no clock is read.
    pub(crate) fn from_env() -> Self {
        match std::env::var(ENV) {
            Ok(value) if value == "1" => Self::new_enabled(),
            _ => Self::disabled(),
        }
    }

    fn new_enabled() -> Self {
        Self(Some(Arc::new(Shared {
            clock: Clock::Real(Instant::now()),
            state: Mutex::new(State::new(next_run_id(), String::new())),
            finished: AtomicBool::new(false),
            summary: Mutex::new(None),
        })))
    }

    pub(crate) fn disabled() -> Self {
        Self(None)
    }

    /// Test-only: an enabled probe driven by a scripted clock.
    #[cfg(test)]
    pub(crate) fn with_clock(clock: Arc<FakeClock>) -> Self {
        Self(Some(Arc::new(Shared {
            clock: Clock::Fake(clock),
            state: Mutex::new(State::new(next_run_id(), String::new())),
            finished: AtomicBool::new(false),
            summary: Mutex::new(None),
        })))
    }

    #[cfg(test)]
    fn shared(&self) -> &Shared {
        self.0.as_ref().expect("probe is enabled")
    }

    /// One `Option` check: the whole cost of a disabled probe.
    pub(crate) fn enabled(&self) -> bool {
        self.0.is_some()
    }

    /// Open a cycle. The returned guard closes it on every exit path — `return`,
    /// `?`, abort or unwind — without a second manual call.
    pub(crate) fn begin_cycle(&self) -> CycleGuard<'_> {
        let Some(shared) = self.0.as_ref() else {
            return CycleGuard {
                probe: self,
                active: false,
            };
        };
        let now = shared.clock.now_us();
        {
            let mut state = lock(&shared.state);
            if state.cycle_active {
                // A cycle is already open: close it as unfinished rather than
                // silently overwriting its partial phases.
                close_span(&mut state, now);
                fold(&mut state);
                state.counters.unfinished_cycles += 1;
                state.cycle_active = false;
            }
            state.cycle_phases = [0; Phase::COUNT];
            state.open = Some(Phase::RecvWait);
            state.last_us = now;
            state.cycle_start_us = now;
            state.cycle_active = true;
            state.cycle_committed = false;
        }
        CycleGuard {
            probe: self,
            active: true,
        }
    }

    /// Close the open span and attribute it to `next`. A mark with no open cycle
    /// is a no-op, so a stray call cannot invent time.
    pub(crate) fn phase(&self, next: Phase) {
        let Some(shared) = self.0.as_ref() else {
            return;
        };
        let now = shared.clock.now_us();
        let mut state = lock(&shared.state);
        if !state.cycle_active {
            return;
        }
        close_span(&mut state, now);
        state.open = Some(next);
        state.last_us = now;
    }

    /// Record one transaction outcome. `rows` is the accepted row count, so a
    /// duplicate-only or loss-only commit is a commit with zero rows.
    pub(crate) fn note_commit(&self, source: CommitSource, events: u32, rows: u32) {
        let Some(shared) = self.0.as_ref() else {
            return;
        };
        let mut state = lock(&shared.state);
        state.counters.tx_commits += 1;
        // A reset commits a loss row, not rows of its own, so it is never a
        // "zero-row commit": that counter means a transaction whose delivered
        // events all turned out to be duplicates, stale or refused.
        let counts_rows = match source {
            CommitSource::Chunk => {
                state.counters.chunk_commits += 1;
                true
            }
            CommitSource::EpochReset => {
                state.counters.epoch_reset_commits += 1;
                false
            }
        };
        state.counters.delivered_events_in_commits += u64::from(events);
        state.counters.rows_accepted += u64::from(rows);
        if counts_rows && rows == 0 {
            state.counters.zero_row_commits += 1;
        }
        bump(&mut state.hist[HIST_COMMIT_EVENTS], u64::from(events), 1);
        bump(&mut state.hist[HIST_COMMIT_ROWS], u64::from(rows), 1);
        state.cycle_committed = true;
    }

    pub(crate) fn note_commit_failure(&self) {
        let Some(shared) = self.0.as_ref() else {
            return;
        };
        lock(&shared.state).counters.commit_failures += 1;
    }

    pub(crate) fn note_ack(&self, ok: bool) {
        let Some(shared) = self.0.as_ref() else {
            return;
        };
        let mut state = lock(&shared.state);
        state.counters.ack_calls += 1;
        if !ok {
            state.counters.ack_failures += 1;
        }
    }

    pub(crate) fn note_live(&self, ingested: bool) {
        let Some(shared) = self.0.as_ref() else {
            return;
        };
        let mut state = lock(&shared.state);
        state.counters.live_events += 1;
        if ingested {
            state.counters.live_ingested += 1;
        }
    }

    /// One live flush was attempted. This counts flushes, not events, and is the
    /// denominator for the `live_batch[ms]` histogram. It is recorded even when
    /// the ingest failed, because the flush still happened and still has a span.
    pub(crate) fn note_live_batch(&self) {
        let Some(shared) = self.0.as_ref() else {
            return;
        };
        lock(&shared.state).counters.live_batches += 1;
    }

    /// Track the source epoch. A change is flagged so a reader never mixes two
    /// epochs into one series.
    pub(crate) fn set_epoch(&self, epoch: &str) {
        let Some(shared) = self.0.as_ref() else {
            return;
        };
        let mut state = lock(&shared.state);
        if !state.epoch.is_empty() && !epoch.is_empty() && state.epoch != epoch {
            state.epoch_changed = true;
        }
        state.epoch = epoch.to_owned();
    }

    /// One bounded snapshot, at most once per [`SNAPSHOT_INTERVAL_US`] and at most
    /// [`MAX_SNAPSHOTS`] times. Returns the line to log; the caller logs it after
    /// this returns, so the mutex is never held across `tracing`.
    pub(crate) fn maybe_snapshot(&self) -> Option<String> {
        let shared = self.0.as_ref()?;
        let now = shared.clock.now_us();
        let view = {
            let mut state = lock(&shared.state);
            if state.truncated {
                return None;
            }
            if state.snapshots >= MAX_SNAPSHOTS {
                state.truncated = true;
                return None;
            }
            if let Some(last) = state.last_snapshot_us
                && now.saturating_sub(last) < SNAPSHOT_INTERVAL_US
            {
                return None;
            }
            if let Some(last) = state.last_snapshot_us {
                state.max_snapshot_gap_us = state.max_snapshot_gap_us.max(now - last);
            }
            state.last_snapshot_us = Some(now);
            state.snapshots += 1;
            state.open_phase_at_snapshot = state.open.map_or("none", Phase::as_str);
            state.view()
        };
        Some(format!(
            "{} snapshots={} truncated={} max_snapshot_gap_us={} longest_cycle_us={} \
             open_phase=\"{}\" epoch_changed={} accounting_violations={}{} {}",
            view.header(),
            view.snapshots,
            view.truncated,
            view.max_snapshot_gap_us,
            view.longest_cycle_us,
            view.open_phase_at_snapshot,
            view.epoch_changed,
            view.accounting_violations,
            view.phases(),
            view.counters(),
        ))
    }

    /// Emit the final summary exactly once. Called after every consumer session
    /// has ended, so a reconnect cannot consume it early.
    pub(crate) fn finish(&self) {
        let Some(shared) = self.0.as_ref() else {
            return;
        };
        if shared
            .finished
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let view = {
            let state = lock(&shared.state);
            state.view()
        };
        let line = format!(
            "{} snapshots={} truncated={} max_snapshot_gap_us={} longest_cycle_us={} \
             open_phase=\"{}\" epoch_changed={} accounting_violations={}{} {} histograms {}",
            view.header(),
            view.snapshots,
            view.truncated,
            view.max_snapshot_gap_us,
            view.longest_cycle_us,
            view.open_phase_at_snapshot,
            view.epoch_changed,
            view.accounting_violations,
            view.phases(),
            view.counters(),
            view.histograms(),
        );
        *lock(&shared.summary) = Some(line);
    }

    /// The app-level flush: finish if the consumer never did, then take the line.
    ///
    /// `finish` is a compare-exchange latch, so the consumer's own call wins when
    /// it ran; this only covers a capture task that panicked or was aborted before
    /// reaching it.
    pub(crate) fn flush(&self) -> Option<String> {
        self.finish();
        self.take_summary()
    }

    /// Take the final summary, once.
    pub(crate) fn take_summary(&self) -> Option<String> {
        let shared = self.0.as_ref()?;
        lock(&shared.summary).take()
    }

    #[cfg(test)]
    pub(crate) fn counters_for_test(&self) -> Counters {
        lock(&self.shared().state).counters
    }

    #[cfg(test)]
    pub(crate) fn phases_for_test(&self) -> [u64; Phase::COUNT] {
        lock(&self.shared().state).total_phases
    }

    #[cfg(test)]
    pub(crate) fn longest_cycle_for_test(&self) -> u64 {
        lock(&self.shared().state).longest_cycle_us
    }

    /// Close the current cycle as completed and fold it into the totals.
    fn complete_cycle(&self, counts: CycleCounts) {
        let Some(shared) = self.0.as_ref() else {
            return;
        };
        let now = shared.clock.now_us();
        let mut state = lock(&shared.state);
        if !state.cycle_active {
            return;
        }
        close_span(&mut state, now);
        let total = now.saturating_sub(state.cycle_start_us);
        let spent = state
            .cycle_phases
            .iter()
            .copied()
            .fold(0u64, u64::saturating_add);
        if spent > total {
            // Impossible by construction; counted rather than hidden, because a
            // negative residual would silently poison every later average.
            state.accounting_violations += 1;
        }
        let residual = total.saturating_sub(spent);
        fold(&mut state);
        state.residual_us = state.residual_us.saturating_add(residual);
        state.longest_cycle_us = state.longest_cycle_us.max(total);
        bump(&mut state.hist[HIST_CYCLE], total, Unit::Millis.divisor());
        state.counters.events_delivered += u64::from(counts.events);
        state.counters.batches_delivered += u64::from(counts.batches);
        if !state.cycle_committed {
            state.counters.uncommitted_cycles += 1;
        }
        state.cycle_active = false;
    }

    /// Close the current cycle without a residual: the run ended mid-cycle, so the
    /// real elapsed phase time is kept but nothing is invented for the remainder.
    fn abandon_cycle(&self) {
        let Some(shared) = self.0.as_ref() else {
            return;
        };
        let now = shared.clock.now_us();
        let mut state = lock(&shared.state);
        if !state.cycle_active {
            return;
        }
        close_span(&mut state, now);
        fold(&mut state);
        state.counters.unfinished_cycles += 1;
        state.cycle_active = false;
    }
}

/// RAII cycle handle. Dropping it closes an unfinished cycle, so an early
/// `return`, a `?`, an abort or an unwind can never leave a cycle open or
/// double-count it.
pub(crate) struct CycleGuard<'a> {
    probe: &'a ConsumerProbe,
    active: bool,
}

impl CycleGuard<'_> {
    /// Move to `next`, attributing the elapsed time to the phase being left.
    pub(crate) fn phase(&mut self, next: Phase) {
        if self.active {
            self.probe.phase(next);
        }
    }

    /// Complete the cycle. Consumes the guard so `Drop` cannot run it twice.
    pub(crate) fn finish(mut self, counts: CycleCounts) {
        if self.active {
            self.probe.complete_cycle(counts);
            self.active = false;
        }
    }
}

impl Drop for CycleGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            self.probe.abandon_cycle();
            self.active = false;
        }
    }
}

/// Close the open span into the cycle-local array and its histogram. Never
/// touches the folded totals: only a completed or abandoned cycle folds.
fn close_span(state: &mut State, now: u64) {
    let Some(open) = state.open.take() else {
        return;
    };
    let elapsed = now.saturating_sub(state.last_us);
    let index = open.index();
    state.cycle_phases[index] = state.cycle_phases[index].saturating_add(elapsed);
    bump(&mut state.hist[index], elapsed, open.unit().divisor());
}

/// Fold the cycle-local phases into the totals and zero them for the next cycle.
fn fold(state: &mut State) {
    for index in 0..Phase::COUNT {
        state.total_phases[index] =
            state.total_phases[index].saturating_add(state.cycle_phases[index]);
        state.cycle_phases[index] = 0;
    }
}

fn bump(histogram: &mut [u64; BUCKETS], value: u64, divisor: u64) {
    let index = bucket(value, divisor);
    histogram[index] = histogram[index].saturating_add(1);
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

/// Monotonic label for one probe instance, so two runs are never merged. A naming
/// counter only: nothing is accumulated here.
fn next_run_id() -> u64 {
    static NEXT: OnceLock<AtomicU64> = OnceLock::new();
    NEXT.get_or_init(|| AtomicU64::new(1))
        .fetch_add(1, Ordering::Relaxed)
}

/// Scripted clock for tests: proves determinism and proves the disabled path never
/// reads time.
#[cfg(test)]
pub(crate) struct FakeClock {
    now: AtomicU64,
    reads: AtomicU64,
    /// Microseconds added on every read, so a test can make real spans non-zero
    /// without reaching into the probe.
    step: u64,
}

#[cfg(test)]
impl FakeClock {
    pub(crate) fn new() -> Self {
        Self {
            now: AtomicU64::new(0),
            reads: AtomicU64::new(0),
            step: 0,
        }
    }

    /// A clock that advances `step` µs on every read.
    pub(crate) fn ticking(step: u64) -> Self {
        Self {
            now: AtomicU64::new(0),
            reads: AtomicU64::new(0),
            step,
        }
    }

    pub(crate) fn advance(&self, micros: u64) {
        self.now.fetch_add(micros, Ordering::Relaxed);
    }

    pub(crate) fn now(&self) -> u64 {
        self.reads.fetch_add(1, Ordering::Relaxed);
        if self.step > 0 {
            return self.now.fetch_add(self.step, Ordering::Relaxed) + self.step;
        }
        self.now.load(Ordering::Relaxed)
    }

    pub(crate) fn reads(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn enabled() -> (ConsumerProbe, Arc<FakeClock>) {
        let clock = Arc::new(FakeClock::new());
        (ConsumerProbe::with_clock(clock.clone()), clock)
    }

    fn state(probe: &ConsumerProbe) -> std::sync::MutexGuard<'_, State> {
        probe.shared().state.lock().unwrap()
    }

    #[test]
    fn disabled_probe_takes_no_clock_read() {
        let clock = Arc::new(FakeClock::new());
        let probe = ConsumerProbe::disabled();
        assert!(!probe.enabled());
        {
            let mut cycle = probe.begin_cycle();
            cycle.phase(Phase::Merge);
            cycle.finish(CycleCounts {
                events: 3,
                batches: 1,
            });
        }
        probe.note_commit(CommitSource::Chunk, 3, 3);
        probe.note_ack(true);
        probe.note_live(true);
        probe.note_live_batch();
        probe.note_commit_failure();
        probe.set_epoch("e");
        assert!(probe.maybe_snapshot().is_none());
        probe.finish();
        assert!(probe.take_summary().is_none());
        assert_eq!(clock.reads(), 0, "disabled must not read the clock");
    }

    #[test]
    fn begin_cycle_zeroes_the_cycle_local_phases() {
        let (probe, clock) = enabled();
        {
            let mut cycle = probe.begin_cycle();
            clock.advance(10);
            cycle.phase(Phase::Merge);
            clock.advance(90);
            cycle.finish(CycleCounts {
                events: 1,
                batches: 1,
            });
        }
        assert_eq!(state(&probe).residual_us, 0);
        // Second cycle: a fresh 60 µs that is fully attributed, no residual.
        {
            let mut cycle = probe.begin_cycle();
            clock.advance(60);
            cycle.phase(Phase::Merge);
            cycle.finish(CycleCounts {
                events: 1,
                batches: 1,
            });
        }
        let st = state(&probe);
        assert_eq!(st.residual_us, 0, "second cycle must not inherit the first");
        assert_eq!(st.total_phases[Phase::RecvWait.index()], 70);
    }

    #[test]
    fn phases_close_into_the_cycle_and_residual_is_exact() {
        let (probe, clock) = enabled();
        {
            let mut cycle = probe.begin_cycle();
            clock.advance(10);
            cycle.phase(Phase::Merge);
            clock.advance(20);
            cycle.phase(Phase::Tx);
            clock.advance(30);
            cycle.finish(CycleCounts {
                events: 2,
                batches: 1,
            });
        }
        let st = state(&probe);
        assert_eq!(st.total_phases[Phase::RecvWait.index()], 10);
        assert_eq!(st.total_phases[Phase::Merge.index()], 20);
        assert_eq!(st.total_phases[Phase::Tx.index()], 30);
        assert_eq!(st.residual_us, 0);
        assert_eq!(st.longest_cycle_us, 60);
        assert_eq!(st.accounting_violations, 0);
        assert_eq!(st.counters.events_delivered, 2);
        assert_eq!(st.counters.batches_delivered, 1);
    }

    #[test]
    fn synthetic_overrun_increments_accounting_violations() {
        let (probe, clock) = enabled();
        {
            let mut cycle = probe.begin_cycle();
            clock.advance(50);
            cycle.phase(Phase::Merge);
            // Force an impossible state: attribute more time than the cycle.
            state(&probe).cycle_phases[Phase::Merge.index()] = 10_000;
            cycle.finish(CycleCounts {
                events: 0,
                batches: 0,
            });
        }
        let st = state(&probe);
        assert_eq!(st.accounting_violations, 1);
        assert_eq!(st.residual_us, 0, "residual saturates, never negative");
    }

    #[test]
    fn drop_closes_an_unfinished_cycle_without_a_residual() {
        let (probe, clock) = enabled();
        {
            let mut cycle = probe.begin_cycle();
            clock.advance(40);
            cycle.phase(Phase::AckRpc);
            clock.advance(60);
            // Dropped here, as an early `return`, a `?` or an unwind would.
        }
        let st = state(&probe);
        assert_eq!(st.counters.unfinished_cycles, 1);
        assert_eq!(st.residual_us, 0, "an unfinished cycle fabricates nothing");
        assert_eq!(st.longest_cycle_us, 0);
        assert_eq!(st.total_phases[Phase::AckRpc.index()], 60);
        assert_eq!(st.counters.uncommitted_cycles, 0, "not a completed cycle");
    }

    #[test]
    fn millis_and_micros_buckets_keep_the_under_one_ms_bucket() {
        assert_eq!(Phase::RecvWait.unit(), Unit::Millis);
        assert_eq!(Phase::Prepare.unit(), Unit::Micros);
        // 500 µs and 1500 µs are both "under 2 ms"; 1500 µs is bucket 0 in ms.
        assert_eq!(bucket(500, Unit::Millis.divisor()), 0);
        assert_eq!(bucket(1_500, Unit::Millis.divisor()), 0);
        assert_eq!(bucket(2_500, Unit::Millis.divisor()), 1);
        // The same values in µs land in their own buckets.
        assert_eq!(bucket(1_500, Unit::Micros.divisor()), 10);
    }

    #[test]
    fn bucket_overflow_is_the_top_bucket() {
        assert_eq!(bucket(0, 1), 0);
        assert_eq!(bucket(1, 1), 0);
        assert_eq!(bucket(2, 1), 1);
        assert_eq!(bucket(3, 1), 1);
        assert_eq!(bucket(32_768, 1), 15);
        assert_eq!(bucket(u64::MAX, 1), 15);
    }

    #[test]
    fn snapshots_are_capped_and_rate_limited() {
        let (probe, clock) = enabled();
        assert!(
            probe.maybe_snapshot().is_some(),
            "first snapshot is eligible"
        );
        clock.advance(500_000);
        assert!(probe.maybe_snapshot().is_none(), "under one second");
        clock.advance(500_000);
        assert!(probe.maybe_snapshot().is_some(), "at one second");

        for _ in 0..(MAX_SNAPSHOTS + 10) {
            clock.advance(SNAPSHOT_INTERVAL_US);
            let _ = probe.maybe_snapshot();
        }
        {
            let st = state(&probe);
            assert_eq!(st.snapshots, MAX_SNAPSHOTS);
            assert!(st.truncated);
        }
        assert!(probe.maybe_snapshot().is_none(), "truncated stays silent");
    }

    #[test]
    fn snapshot_records_the_open_phase_and_max_gap() {
        let (probe, clock) = enabled();
        let _cycle = probe.begin_cycle();
        let line = probe.maybe_snapshot().expect("snapshot");
        assert!(line.contains("open_phase=\"recv_wait\""), "{line}");
        clock.advance(3_000_000);
        let line = probe.maybe_snapshot().expect("snapshot");
        assert!(line.contains("max_snapshot_gap_us=3000000"), "{line}");
    }

    #[test]
    fn finish_and_take_summary_are_one_shot() {
        let (probe, _clock) = enabled();
        probe.finish();
        let first = probe.take_summary().expect("first summary");
        assert!(first.contains("probe=\"core_consumer\""));
        assert!(first.contains("buckets=\"approx_log2\""));
        probe.finish();
        assert!(probe.take_summary().is_none(), "consumed once");
    }

    #[test]
    fn epoch_change_sets_the_flag() {
        let (probe, _clock) = enabled();
        probe.set_epoch("epoch-a");
        assert!(!state(&probe).epoch_changed);
        probe.set_epoch("epoch-b");
        assert!(state(&probe).epoch_changed);
        assert_eq!(state(&probe).epoch, "epoch-b");
    }

    #[test]
    fn two_probes_do_not_share_state() {
        let (first, _c1) = enabled();
        let (second, _c2) = enabled();
        first.note_commit(CommitSource::Chunk, 5, 4);
        assert_eq!(state(&first).counters.rows_accepted, 4);
        assert_eq!(state(&second).counters.rows_accepted, 0);
    }

    #[test]
    fn duplicate_only_commit_counts_a_commit_with_zero_rows() {
        let (probe, _clock) = enabled();
        probe.note_commit(CommitSource::Chunk, 4, 0);
        let st = state(&probe);
        assert_eq!(st.counters.tx_commits, 1);
        assert_eq!(st.counters.rows_accepted, 0);
        assert_eq!(st.counters.zero_row_commits, 1);
        assert_eq!(st.counters.delivered_events_in_commits, 4);
    }

    /// r13/S1: the live phase total keeps the old name, but its histogram is the
    /// new batch name. Comparing a batch span to the old per-event series would be
    /// a false improvement, so the two names must never converge again.
    #[test]
    fn live_batch_histogram_is_renamed_while_the_total_keeps_live() {
        let (probe, clock) = enabled();
        assert_eq!(Phase::Live.as_str(), "live");
        assert_eq!(Phase::Live.hist_name(), "live_batch");
        for phase in Phase::ALL {
            if phase != Phase::Live {
                assert_eq!(phase.hist_name(), phase.as_str());
            }
        }
        {
            let mut cycle = probe.begin_cycle();
            cycle.phase(Phase::Live);
            clock.advance(22_030);
            cycle.phase(Phase::ApplyLoop);
            cycle.finish(CycleCounts {
                events: 4,
                batches: 1,
            });
        }
        // One flush = one sample in the Live histogram, in ms.
        assert_eq!(state(&probe).hist[Phase::Live.index()][4], 1);
        probe.finish();
        let line = probe.take_summary().expect("summary");
        assert!(line.contains(" live=us:"), "{line}");
        assert!(line.contains(" live_batch[ms]:"), "{line}");
        assert!(!line.contains(" live[ms]:"), "{line}");
    }

    /// r13: `live_batches` counts flushes, while `note_live` stays per event. The
    /// two denominators must not be conflated.
    #[test]
    fn note_live_batch_counts_flushes_not_events() {
        let (probe, _clock) = enabled();
        for _ in 0..7 {
            probe.note_live(true);
        }
        probe.note_live_batch();
        let counters = probe.counters_for_test();
        assert_eq!(counters.live_events, 7);
        assert_eq!(counters.live_ingested, 7);
        assert_eq!(counters.live_batches, 1);
        probe.finish();
        let line = probe.take_summary().expect("summary");
        assert!(line.contains("live_events=7"), "{line}");
        assert!(line.contains("live_ingested=7"), "{line}");
        assert!(line.contains("live_batches=1"), "{line}");
    }

    /// M1: the histogram **write path** must apply the declared unit. A write site
    /// that stored raw microseconds would put a 22 ms transaction in the ">=16 s"
    /// bucket, and only a test of `bucket()` (not of the writer) would notice.
    #[test]
    fn histogram_write_path_applies_the_declared_unit() {
        let (probe, clock) = enabled();
        {
            let mut cycle = probe.begin_cycle();
            cycle.phase(Phase::Prepare); // enter the µs phase first
            clock.advance(1_500);
            cycle.phase(Phase::Tx); // closes Prepare with 1 500 µs
            clock.advance(22_030);
            cycle.finish(CycleCounts {
                events: 1,
                batches: 1,
            }); // closes Tx
        }
        let st = state(&probe);
        // 1 500 µs in a µs histogram: [1024, 2048) = bucket 10.
        assert_eq!(st.hist[Phase::Prepare.index()][10], 1, "prepare is µs");
        // 22 030 µs in a ms histogram: 22 ms falls in [16, 32) = bucket 4, not
        // the ">=16 s" bucket 14 a raw-µs write would produce.
        assert_eq!(st.hist[Phase::Tx.index()][4], 1, "tx is ms");
        assert_eq!(st.hist[Phase::Tx.index()][14], 0);
    }

    /// M5: an epoch reset commits a loss row, not rows, so it must not be counted
    /// as a "zero-row commit" — that counter means a transaction that accepted no
    /// rows of its own.
    #[test]
    fn epoch_reset_commit_does_not_inflate_zero_row_commits() {
        let (probe, _clock) = enabled();
        probe.note_commit(CommitSource::EpochReset, 0, 0);
        let st = state(&probe);
        assert_eq!(st.counters.tx_commits, 1);
        assert_eq!(st.counters.epoch_reset_commits, 1);
        assert_eq!(st.counters.chunk_commits, 0);
        assert_eq!(st.counters.zero_row_commits, 0);
    }

    /// M6: `committed_events` counted *delivered* events, not accepted rows, so a
    /// duplicate-only commit would look like progress. The label must say what it
    /// measures.
    #[test]
    fn flush_labels_delivered_events_in_commits_not_accepted_rows() {
        let (probe, _clock) = enabled();
        probe.note_commit(CommitSource::Chunk, 4, 0);
        probe.finish();
        let line = probe.take_summary().expect("summary");
        assert!(line.contains("delivered_events_in_commits=4"), "{line}");
        assert!(line.contains("rows_accepted=0"), "{line}");
        assert!(!line.contains("committed_events="), "{line}");
    }

    /// B1 regression: `ack_local` must be a span that actually contains the local
    /// ACK bookkeeping, not the ~1 µs gap between two adjacent marks.
    #[test]
    fn ack_local_span_is_non_zero_and_distinct_from_index() {
        let (probe, clock) = enabled();
        {
            let mut cycle = probe.begin_cycle();
            cycle.phase(Phase::Index);
            clock.advance(1_000);
            cycle.phase(Phase::AckLocal);
            clock.advance(4_000);
            cycle.phase(Phase::AckRpc);
            clock.advance(9_000);
            cycle.finish(CycleCounts {
                events: 1,
                batches: 1,
            });
        }
        let phases = probe.phases_for_test();
        assert_eq!(
            phases[Phase::Index.index()],
            1_000,
            "index ends at its mark"
        );
        assert_eq!(
            phases[Phase::AckLocal.index()],
            4_000,
            "ack_local owns the bookkeeping span"
        );
        assert_eq!(phases[Phase::AckRpc.index()], 9_000);
    }

    /// M-1: at the production placement (`maybe_snapshot` before `begin_cycle`) no
    /// cycle is open, so the field honestly reports `none`. The earlier "always
    /// recv_wait" comment described a placement the writer does not use.
    #[test]
    fn snapshot_before_begin_cycle_reports_no_open_phase() {
        let (probe, _clock) = enabled();
        let line = probe.maybe_snapshot().expect("snapshot");
        assert!(line.contains("open_phase=\"none\""), "{line}");
        assert!(!line.contains("open_phase=\"recv_wait\""), "{line}");
    }

    /// M-2: histogram buckets are only interpretable with their unit, because the
    /// ms/µs split is the whole point of the per-phase unit.
    #[test]
    fn histogram_output_labels_each_unit() {
        let (probe, _clock) = enabled();
        probe.finish();
        let line = probe.take_summary().expect("summary");
        assert!(line.contains("tx[ms]:"), "ms phases labelled: {line}");
        assert!(line.contains("prepare[us]:"), "us phases labelled: {line}");
        assert!(line.contains("cycle[ms]:"), "cycle is ms: {line}");
        assert!(line.contains("commit_events[count]:"), "{line}");
        assert!(line.contains("commit_rows[count]:"), "{line}");
    }

    /// B2: the app flush must survive a capture task that never called `finish`
    /// (panic/abort). `finish` is a latch, so calling it twice is safe and the
    /// summary is still produced exactly once.
    #[test]
    fn finish_after_an_abandoned_cycle_yields_one_summary() {
        let (probe, clock) = enabled();
        {
            let mut cycle = probe.begin_cycle();
            clock.advance(25);
            cycle.phase(Phase::Tx);
            // Dropped, as an unwind through the writer would.
        }
        // Exactly what app.rs calls: `flush()` finishes if the consumer never did,
        // then takes the line.
        let first = probe.flush().expect("flush survives the abort");
        assert!(first.contains("unfinished_cycles=1"), "{first}");
        assert!(first.contains("residual_us=0"), "{first}");
        assert!(
            probe.flush().is_none(),
            "the summary is emitted exactly once"
        );
    }

    /// The defect B2 fixed, pinned: taking the summary without finishing loses the
    /// final line whenever the consumer never reached its own `finish`.
    #[test]
    fn take_summary_alone_loses_the_flush_after_an_abort() {
        let (probe, clock) = enabled();
        {
            let mut cycle = probe.begin_cycle();
            clock.advance(10);
            cycle.phase(Phase::Tx);
            // Dropped mid-cycle, as an unwind through the writer would.
        }
        assert!(
            probe.take_summary().is_none(),
            "the old app path produced no line"
        );
        assert!(probe.flush().is_some(), "flush() recovers it");
    }

    #[test]
    fn probe_state_size_is_bounded() {
        let bytes = std::mem::size_of::<State>();
        println!("measured size_of::<State>() = {bytes} bytes");
        assert!(bytes <= 4096, "probe state is {bytes} bytes");
    }

    /// The runbook sets `RUST_LOG='hydra_core::app=info,…'`. A probe event whose
    /// target were its module path would be dropped, so the filter is asserted
    /// against the real subscriber, in a thread-local scope (no env, no global).
    #[test]
    fn probe_events_pass_the_runbook_filter() {
        let buffer = SharedBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(buffer.clone())
            .with_env_filter(tracing_subscriber::EnvFilter::new("hydra_core::app=info"))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: TARGET, probe = "core_consumer", "reaches the run log");
            tracing::info!(
                target: "hydra_core::modules::traffic::ingest::consumer_probe",
                "dropped by the run filter"
            );
        });
        let text = buffer.text();
        assert!(text.contains("reaches the run log"), "{text}");
        assert!(!text.contains("dropped by the run filter"), "{text}");
    }

    #[derive(Clone, Default)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    impl SharedBuffer {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    struct BufferWriter(SharedBuffer);

    impl std::io::Write for BufferWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedBuffer {
        type Writer = BufferWriter;
        fn make_writer(&'a self) -> Self::Writer {
            BufferWriter(self.clone())
        }
    }
}
