//! Bounded random-access reader used by the L2 full-prefix parser.
//!
//! The parser never owns or clones the message. It reads sequential windows
//! from a store-provided reader starting at offset zero, so an eight-megabyte
//! message is re-parsed without a matching contiguous allocation.

use std::fmt;

/// A bounded read failure.
///
/// `WindowLimit` is deliberately distinct from `Unavailable`: a reader that
/// refuses an offset outside its bounded window must make the parser report
/// `window_limit`, never a truncated parse that claims to be entire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReaderError {
    /// The requested offset/window is outside the reader's bounded window.
    WindowLimit,
    /// The reader could not supply the requested bytes for another reason.
    Unavailable,
}

impl fmt::Display for ReaderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::WindowLimit => "window limit",
            Self::Unavailable => "unavailable",
        })
    }
}

impl std::error::Error for ReaderError {}

/// Read-only window access to one captured message prefix.
///
/// `len` is the number of bytes currently available. A parser pass always
/// starts at offset zero and reads sequentially. `read_at` may return fewer
/// bytes than requested; the parser loops until the window is full or the
/// prefix ends.
pub trait MessageReader {
    fn len(&self) -> u64;
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReaderError>;

    /// Convenience for empty-prefix checks; not a semantic claim of finality.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl MessageReader for &[u8] {
    fn len(&self) -> u64 {
        (*self).len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReaderError> {
        let Ok(offset) = usize::try_from(offset) else {
            return Ok(0);
        };
        if offset >= (*self).len() {
            return Ok(0);
        }
        let count = buf.len().min((*self).len() - offset);
        buf[..count].copy_from_slice(&(*self)[offset..offset + count]);
        Ok(count)
    }
}

impl MessageReader for Vec<u8> {
    fn len(&self) -> u64 {
        self.as_slice().len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReaderError> {
        self.as_slice().read_at(offset, buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_reader_returns_short_tail_and_clean_eof() {
        let data = b"abcdef";
        let slice: &[u8] = &data[..];
        let reader: &dyn MessageReader = &slice;
        let mut buf = [0u8; 3];
        assert_eq!(reader.len(), 6);
        assert_eq!(reader.read_at(0, &mut buf), Ok(3));
        assert_eq!(&buf, b"abc");
        assert_eq!(reader.read_at(4, &mut buf), Ok(2));
        assert_eq!(&buf[..2], b"ef");
        assert_eq!(reader.read_at(6, &mut buf), Ok(0));
        assert_eq!(reader.read_at(99, &mut buf), Ok(0));
    }

    #[test]
    fn vec_and_reference_readers_match_slice_readers() {
        let data = b"window".to_vec();
        let mut buf = [0u8; 4];
        assert_eq!(data.read_at(1, &mut buf), Ok(4));
        assert_eq!(&buf, b"indo");
        let reference = &data;
        assert_eq!(reference.len(), 6);
        assert_eq!(reference.read_at(4, &mut buf), Ok(2));
        assert_eq!(&buf[..2], b"ow");
    }

    #[test]
    fn empty_prefix_is_reported_as_empty() {
        let empty: &[u8] = &[];
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.read_at(0, &mut [0u8; 1]), Ok(0));
    }
}
