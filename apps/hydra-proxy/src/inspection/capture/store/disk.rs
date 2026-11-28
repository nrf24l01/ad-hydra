//! Bounded file access for disk-backed capture messages.
//!
//! One open file handle is owned by the store worker per active disk message;
//! readers clone the `Arc<File>` and use positional reads, so a read never
//! seeks the writer and never blocks on the relay.

use std::{fs::File, io, os::unix::fs::FileExt, path::Path, sync::Arc};

use super::format::{create_message_file, open_message_file};

#[derive(Clone, Debug)]
pub(crate) struct DiskFile {
    file: Arc<File>,
}

impl DiskFile {
    pub(crate) fn create(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: Arc::new(create_message_file(path)?),
        })
    }

    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: Arc::new(open_message_file(path)?),
        })
    }

    /// Open read+write. Required for rollback: `ftruncate` on a read-only
    /// descriptor fails with `EINVAL`, so a rollback through `open` is a silent
    /// no-op.
    pub(crate) fn open_rw(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: Arc::new(
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)?,
            ),
        })
    }

    pub(crate) fn write_at(&self, offset: u64, bytes: &[u8]) -> io::Result<u64> {
        self.file.write_all_at(bytes, offset)?;
        Ok(offset + bytes.len() as u64)
    }

    pub(crate) fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read_at(buf, offset)
    }

    pub(crate) fn sync(&self) -> io::Result<()> {
        self.file.sync_all()
    }

    /// Truncate the file to `len` bytes. Used to undo a partially written
    /// chunk record so physical bytes and the quota accounting stay equal.
    pub(crate) fn truncate(&self, len: u64) -> io::Result<()> {
        self.file.set_len(len)
    }

    /// Current physical length, used to verify a rollback actually happened.
    pub(crate) fn len(&self) -> io::Result<u64> {
        self.file.metadata().map(|metadata| metadata.len())
    }

    pub(crate) fn handle(&self) -> Arc<File> {
        self.file.clone()
    }
}
