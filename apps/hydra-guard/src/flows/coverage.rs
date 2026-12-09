//! Capture completeness, kept strictly separate from any verdict.
//!
//! The five states are the ones required by the product contract:
//! `complete_for_scope`, `partial`, `gap`, `opaque`, `unknown`. A direction is
//! only complete when the flow start was observed, no sequence gap exists and
//! no record in that direction was truncated. Partial data never yields a
//! definitive negative inspection result: [`Coverage::is_definitive`] is true
//! only for `CompleteForScope`.

use std::fmt;

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum Coverage {
    CompleteForScope,
    Partial,
    Gap,
    Opaque,
    /// No observation was recorded for this scope yet. It is the neutral
    /// initial value in status reporting and is never treated as complete.
    #[default]
    Unknown,
}

impl Coverage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CompleteForScope => "complete_for_scope",
            Self::Partial => "partial",
            Self::Gap => "gap",
            Self::Opaque => "opaque",
            Self::Unknown => "unknown",
        }
    }

    /// Only complete bytes may support a definitive negative result.
    pub fn is_definitive(self) -> bool {
        matches!(self, Self::CompleteForScope)
    }

    /// Severity used when aggregating directions. `Unknown` is the absence of an
    /// observation and never masks a known gap.
    fn rank(self) -> u8 {
        match self {
            Self::CompleteForScope => 0,
            Self::Unknown => 1,
            Self::Opaque => 2,
            Self::Partial => 3,
            Self::Gap => 4,
        }
    }

    pub fn worst(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }
}

impl fmt::Display for Coverage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Bounded accounting behind one direction's coverage.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CoverageAccum {
    records: u64,
    records_truncated: u32,
    truncated_bytes: u64,
    gap: bool,
    opaque: bool,
    midstream: bool,
    start_observed: bool,
    pending: bool,
}

impl CoverageAccum {
    pub fn note_start_observed(&mut self) {
        self.start_observed = true;
    }

    pub fn note_midstream(&mut self) {
        self.midstream = true;
    }

    pub fn note_record(&mut self, truncated_bytes: u32) {
        self.records = self.records.saturating_add(1);
        if truncated_bytes > 0 {
            self.records_truncated = self.records_truncated.saturating_add(1);
            self.truncated_bytes = self
                .truncated_bytes
                .saturating_add(u64::from(truncated_bytes));
        }
    }

    pub fn note_gap(&mut self) {
        self.gap = true;
    }

    pub fn note_opaque(&mut self) {
        self.opaque = true;
    }

    /// True while an out-of-order segment is buffered. The bytes are not lost,
    /// but the direction is not yet a contiguous complete prefix.
    pub fn note_pending(&mut self, pending: bool) {
        self.pending = pending;
    }

    pub fn records(&self) -> u64 {
        self.records
    }

    pub fn records_truncated(&self) -> u32 {
        self.records_truncated
    }

    pub fn truncated_bytes(&self) -> u64 {
        self.truncated_bytes
    }

    pub fn has_gap(&self) -> bool {
        self.gap
    }

    pub fn coverage(&self) -> Coverage {
        if self.gap {
            return Coverage::Gap;
        }
        if self.records == 0 {
            return Coverage::Unknown;
        }
        if self.opaque {
            return Coverage::Opaque;
        }
        if self.truncated_bytes > 0 || self.midstream || self.pending || !self.start_observed {
            return Coverage::Partial;
        }
        Coverage::CompleteForScope
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_observation_is_unknown_not_complete() {
        assert_eq!(CoverageAccum::default().coverage(), Coverage::Unknown);
        assert!(!Coverage::Unknown.is_definitive());
    }

    #[test]
    fn complete_needs_start_observation_and_untruncated_records() {
        let mut accum = CoverageAccum::default();
        accum.note_start_observed();
        accum.note_record(0);
        assert_eq!(accum.coverage(), Coverage::CompleteForScope);
        assert!(accum.coverage().is_definitive());
    }

    #[test]
    fn any_truncation_is_partial_and_not_definitive() {
        let mut accum = CoverageAccum::default();
        accum.note_start_observed();
        accum.note_record(0);
        accum.note_record(1920);
        assert_eq!(accum.coverage(), Coverage::Partial);
        assert!(!accum.coverage().is_definitive());
        assert_eq!(accum.truncated_bytes(), 1920);
        assert_eq!(accum.records_truncated(), 1);
    }

    #[test]
    fn midstream_without_flow_start_is_partial() {
        let mut accum = CoverageAccum::default();
        accum.note_midstream();
        accum.note_record(0);
        assert_eq!(accum.coverage(), Coverage::Partial);
    }

    #[test]
    fn gap_outranks_partial_and_opaque() {
        let mut accum = CoverageAccum::default();
        accum.note_start_observed();
        accum.note_record(12);
        accum.note_opaque();
        assert_eq!(accum.coverage(), Coverage::Opaque);
        accum.note_gap();
        assert_eq!(accum.coverage(), Coverage::Gap);
        assert_eq!(Coverage::Gap.worst(Coverage::Partial), Coverage::Gap);
        assert_eq!(Coverage::Unknown.worst(Coverage::Gap), Coverage::Gap);
        assert_eq!(
            Coverage::CompleteForScope.worst(Coverage::Opaque),
            Coverage::Opaque
        );
    }
}
