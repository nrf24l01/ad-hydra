use rusqlite::{Connection, functions::FunctionFlags};
use std::sync::Mutex;

/// SQLite decoded-traffic views expand one bounded record, never an entire archive.
///
/// One [`hydra_compression::RecordEncoder`] is held **per connection**, not globally:
/// the context keeps an 8 MiB-class window buffer, so a bounded per-connection instance
/// is the only safe scope. Core calls `hydra_zstd` once per stored row, and constructing
/// a fresh encoder per call allocated 262 144 B for high-entropy records — twice musl's
/// 128 KiB `mmap` threshold, so each record paid `mmap` + a first-touch fault per page +
/// `munmap`. That is the `memset`/page-fault hot path measured in the Core profile.
pub(super) fn register(connection: &Connection) -> rusqlite::Result<()> {
    let flags = FunctionFlags::SQLITE_UTF8
        | FunctionFlags::SQLITE_DETERMINISTIC
        | FunctionFlags::SQLITE_INNOCUOUS;
    // Per-connection reusable context. `create_scalar_function` takes `Fn`, so the
    // interior mutability is explicit; a poisoned lock is recovered rather than wedging
    // the connection, and the encoder is validated to survive a refused input.
    let encoder = Mutex::new(hydra_compression::RecordEncoder::new());
    connection.create_scalar_function("hydra_zstd", 1, flags, move |ctx| {
        let text = ctx.get::<String>(0)?;
        if text.len() > hydra_compression::RECORD_MAX_BYTES {
            return Err(rusqlite::Error::UserFunctionError(
                "decoded record exceeds 64 KiB".into(),
            ));
        }
        let mut encoder = encoder
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        encoder
            .encode(text.as_bytes())
            .map_err(|error| rusqlite::Error::UserFunctionError(error.into()))
    })?;
    connection.create_scalar_function("hydra_text", 1, flags, |ctx| {
        let data = ctx.get::<Vec<u8>>(0)?;
        if data.len() > 65792 {
            return Err(rusqlite::Error::UserFunctionError(
                "compressed record exceeds limit".into(),
            ));
        }
        let decoded = hydra_compression::decode(&data, 65536)
            .map_err(|e| rusqlite::Error::UserFunctionError(e.into()))?;
        String::from_utf8(decoded).map_err(|e| rusqlite::Error::UserFunctionError(e.into()))
    })
}
