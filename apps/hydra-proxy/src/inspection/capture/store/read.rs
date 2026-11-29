//! Immutable prefix reads for the capture store.
//!
//! A read observes the committed prefix only. Concurrent appends extend the
//! prefix, so bytes below the observed length never change. Disk reads use
//! positional I/O across chunk records and never seek the writer.

use super::disk::DiskFile;
use super::format::CHUNK_OVERHEAD;
use super::message::MessageState;
use super::{CapturePlacement, MessageHandle, StoreError, StoreErrorKind};
use hydra_protocol_runtime::http_stream::{MessageReader, ReaderError};
use std::sync::{Arc, atomic::Ordering};

/// Pins a message against eviction for the duration of a read.
pub(crate) fn pin(message: Arc<MessageState>) -> ReaderGuard {
    ReaderGuard::new(message)
}

pub(crate) fn read_message(
    message: &Arc<MessageState>,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize, StoreError> {
    let committed = message.committed_len.load(Ordering::Acquire);
    if offset >= committed {
        return Ok(0);
    }
    let end = committed.min(offset.saturating_add(buf.len() as u64));
    let _reader = pin(message.clone());
    // Only the disk tier falls through; the RAM paths (live buffer or the frozen
    // spill view) return their bytes directly above.
    let (file, segments) = {
        let core = message.core.lock().unwrap_or_else(|e| e.into_inner());
        // While a spill owns the RAM prefix it lives in `spill_view`. That
        // allocation is the same one the spill is writing to disk, so the
        // committed prefix stays readable for the whole in-flight window.
        if let Some(view) = core.spill_view.as_ref() {
            let start = offset as usize;
            let finish = end as usize;
            if finish > view.len() {
                return Err(StoreError::new(
                    StoreErrorKind::Unavailable,
                    "store_short_ram",
                ));
            }
            buf[..finish - start].copy_from_slice(&view[start..finish]);
            return Ok(finish - start);
        }
        match core.placement {
            CapturePlacement::Ram => {
                let start = offset as usize;
                let finish = end as usize;
                if finish > core.ram.len() {
                    return Err(StoreError::new(
                        StoreErrorKind::Unavailable,
                        "store_short_ram",
                    ));
                }
                buf[..finish - start].copy_from_slice(&core.ram[start..finish]);
                return Ok(finish - start);
            }
            CapturePlacement::Disk => {
                // A terminal message releases its file handle so the store's FD
                // bound follows *active* messages, not retained ones. Reopen on
                // demand for reads; the handle is dropped again immediately.
                let file = match core.file.clone() {
                    Some(file) => Some(file),
                    None if core.file_len > 0 => DiskFile::open(&message.message_path).ok(),
                    None => None,
                };
                let Some(file) = file else {
                    return Err(StoreError::new(
                        StoreErrorKind::Unavailable,
                        "store_unavailable",
                    ));
                };
                let mut segments = Vec::new();
                let mut position = offset;
                while position < end {
                    let index = core
                        .chunk_ends
                        .partition_point(|&chunk_end| chunk_end <= position);
                    if index >= core.chunk_ends.len() {
                        return Err(StoreError::new(
                            StoreErrorKind::Unavailable,
                            "store_short_chunks",
                        ));
                    }
                    let chunk_start = if index == 0 {
                        0
                    } else {
                        core.chunk_ends[index - 1]
                    };
                    let chunk_end = core.chunk_ends[index];
                    // Chunk `index` occupies its data after its own header:
                    // raw_start + (index + 1) * CHUNK_OVERHEAD.
                    let file_data_start =
                        chunk_start + ((index as u64) + 1).saturating_mul(CHUNK_OVERHEAD as u64);
                    let segment_end = end.min(chunk_end);
                    segments.push((
                        file_data_start + (position - chunk_start),
                        (segment_end - position) as usize,
                        (position - offset) as usize,
                    ));
                    position = segment_end;
                }
                (file, segments)
            }
        }
    };
    {
        for (file_offset, length, destination) in segments {
            let mut read = 0;
            while read < length {
                match file.read_at(
                    file_offset + read as u64,
                    &mut buf[destination + read..destination + length],
                ) {
                    Ok(0) => {
                        return Err(StoreError::new(
                            StoreErrorKind::Unavailable,
                            "store_short_read",
                        ));
                    }
                    Ok(count) => read += count,
                    Err(_) => {
                        return Err(StoreError::new(StoreErrorKind::Io, "store_read"));
                    }
                }
            }
        }
    }
    Ok((end - offset) as usize)
}

impl MessageReader for MessageHandle {
    fn len(&self) -> u64 {
        self.inner
            .messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&self.id.as_string())
            .map_or(0, |message| message.committed_len.load(Ordering::Acquire))
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, ReaderError> {
        // Look up and pin under the map lock so eviction cannot remove the
        // message between the lookup and the pin.
        let (message, _pin) = {
            let messages = self
                .inner
                .messages
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let message = messages
                .get(&self.id.as_string())
                .cloned()
                .ok_or(ReaderError::Unavailable)?;
            let guard = pin(message.clone());
            drop(messages);
            (message, guard)
        };
        read_message(&message, offset, buf).map_err(|_| ReaderError::Unavailable)
    }
}

/// Keeps a reader count on the message for as long as it is alive; eviction
/// refuses messages with a live reader.
pub(crate) struct ReaderGuard {
    message: Arc<MessageState>,
}

impl ReaderGuard {
    fn new(message: Arc<MessageState>) -> Self {
        message.readers.fetch_add(1, Ordering::AcqRel);
        Self { message }
    }
}

impl Drop for ReaderGuard {
    fn drop(&mut self) {
        self.message.readers.fetch_sub(1, Ordering::AcqRel);
    }
}
