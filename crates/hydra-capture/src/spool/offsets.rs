//! Pure helpers used by more than one crate's tests.
//!
//! These are not a testing framework and are not part of the runtime path. They live in an
//! always-compiled module so a caller's test build can use them without pulling the spool's whole
//! `#[cfg(test)]` suite into a non-test compilation.

use super::format::{RecordError, decode_record};

/// Byte offset of each valid record in a segment file.
///
/// Walks past a body-level defect so later offsets stay findable, and stops at a torn tail or
/// framing error (nothing after it is trustworthy). Used by the spool's own tests and, through the
/// `test-support` feature, by another crate's test build that drives the same spool.
pub fn record_offsets(bytes: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        match decode_record(&bytes[offset..]) {
            Ok((_, used)) => {
                offsets.push(offset);
                offset += used;
            }
            Err(error) => match error {
                RecordError::Body { total, .. } => {
                    offsets.push(offset);
                    offset += total;
                }
                RecordError::Tail { .. } | RecordError::Framing { .. } => break,
            },
        }
    }
    offsets
}
