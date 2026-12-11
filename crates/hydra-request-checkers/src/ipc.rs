//! Length-prefixed request IPC and one-byte decision replies.
//!
//! Frame format (identical in both directions of the worker protocol):
//! * request: `u32` big-endian length followed by that many payload bytes;
//! * decision: a single `u8`, `0` (deny) or `1` (allow).
//!
//! The encoder refuses frames above [`MAX_REQUEST`] *before* writing, so an
//! oversized request can never reach the worker or wedge the pipe.

use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Maximum request payload accepted by the worker protocol.
pub const MAX_REQUEST: usize = 1024 * 1024;

/// Write one request frame. Oversized payloads are rejected with
/// [`io::ErrorKind::InvalidData`] and nothing is written.
pub async fn write_request<W>(sink: &mut W, bytes: &[u8]) -> io::Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    if bytes.len() > MAX_REQUEST {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request exceeds input limit",
        ));
    }
    sink.write_u32(bytes.len() as u32).await?;
    sink.write_all(bytes).await?;
    Ok(())
}

/// Read one decision byte. Anything other than `0`/`1` is a protocol error;
/// EOF maps to `UnexpectedEof` (worker exited mid-decision).
pub async fn read_decision<R>(source: &mut R) -> io::Result<bool>
where
    R: AsyncReadExt + Unpin,
{
    match source.read_u8().await? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(io::Error::other("invalid checker decision")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn round_trip(bytes: &[u8]) -> io::Result<bool> {
        let (mut writer, mut reader) = tokio::io::duplex(4096);
        let owned = bytes.to_vec();
        // The writer half runs concurrently: a payload larger than the duplex
        // buffer blocks until the reader drains, exactly like a real pipe.
        let write_half = tokio::spawn(async move {
            write_request(&mut writer, &owned).await?;
            writer.write_u8(1).await?;
            writer.flush().await?;
            Ok::<(), io::Error>(())
        });
        // Drain the request the way the runner does, then read the decision.
        let mut header = [0u8; 4];
        reader.read_exact(&mut header).await?;
        let size = u32::from_be_bytes(header) as usize;
        assert_eq!(size, bytes.len());
        let mut request = vec![0u8; size];
        reader.read_exact(&mut request).await?;
        assert_eq!(request, bytes);
        let decision = read_decision(&mut reader).await;
        write_half.await.unwrap()?;
        decision
    }

    #[tokio::test]
    async fn codec_round_trips_payload_and_decision() {
        assert!(round_trip(b"").await.unwrap());
        assert!(round_trip(b"hello checker").await.unwrap());
        let big = vec![0x7f; MAX_REQUEST];
        assert!(round_trip(&big).await.unwrap());
        let utf8 = "héllo→✓".as_bytes();
        assert!(round_trip(utf8).await.unwrap());
    }

    #[tokio::test]
    async fn oversize_request_is_rejected_before_any_write() {
        let mut sink = Vec::new();
        let oversized = vec![0u8; MAX_REQUEST + 1];
        let error = write_request(&mut sink, &oversized).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(sink.is_empty(), "no bytes may be written on rejection");
    }

    #[tokio::test]
    async fn invalid_decision_byte_is_a_protocol_error() {
        let data = [2u8];
        let mut source = std::io::Cursor::new(data);
        let error = read_decision(&mut source).await.unwrap_err();
        assert!(error.to_string().contains("invalid checker decision"));
    }
}
