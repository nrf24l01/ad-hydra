//! Versioned request IPC and typed decision replies.
//!
//! Frame format (both directions of the worker protocol):
//! * request: `u32` big-endian frame length, then
//!   `[metadata JSON] 0x00 [payload]`;
//! * decision: `u8 0x00` (NoMatch), `u8 0x01` (Match), or
//!   `u8 0x02 + u16 len + reason bytes` (program failure, bounded).
//!
//! Bounds are refused *before* writing: an oversized frame can never reach
//! the worker or wedge the pipe (the standing `MAX_REQUEST` discipline, now
//! split into envelope and payload budgets).

use serde::{Deserialize, Serialize};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Maximum metadata envelope accepted by the worker protocol.
pub const MAX_ENVELOPE: usize = 4096;
/// Maximum payload accepted by the worker protocol.
pub const MAX_PAYLOAD: usize = 1024 * 1024;
/// Maximum reason string carried by a `Decision::Failure`.
pub const MAX_REASON: usize = 512;

/// Per-check metadata. The Rust side owns the truth; the program cannot spoof it.
/// Absent fields mean the call site had no observation (never a guessed default).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Metadata {
    /// The rule (filter) id this check serves; the worker loads
    /// `/programs/<rule_id>.py`.
    pub rule_id: String,
    /// Handler kind: `"raw"`, `"validate"`. `"http"`/`"history"` are reserved.
    pub kind: String,
    /// `"client_to_server"` or `"server_to_client"`; absent when unobserved.
    pub direction: Option<String>,
    /// `"tcp"` or `"udp"`; absent when unobserved.
    pub transport: Option<String>,
    /// True when the payload is a partial observation (standing norm: partial
    /// data must never produce a definitive negative).
    pub truncated: bool,
}

/// One worker request: the envelope and the (possibly empty) payload bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub metadata: Metadata,
    pub payload: Vec<u8>,
}

/// The worker's decision. `Failure` carries a bounded, diagnosable reason —
/// it is always a counted `Unknown` on the caller side, never enforcement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Decision {
    NoMatch,
    Match,
    Failure(String),
}

#[derive(Serialize, Deserialize)]
struct Envelope<T> {
    v: u8,
    #[serde(flatten)]
    metadata: T,
}

/// Encode one request frame: `u32 len + [envelope] 0x00 [payload]`.
pub fn encode_request(request: &Request) -> io::Result<Vec<u8>> {
    let envelope = serde_json::to_vec(&Envelope {
        v: 1,
        metadata: &request.metadata,
    })
    .map_err(|e| io::Error::other(format!("metadata envelope: {e}")))?;
    if envelope.len() > MAX_ENVELOPE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "metadata envelope exceeds limit",
        ));
    }
    if request.payload.len() > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request exceeds input limit",
        ));
    }
    let frame_len = envelope.len() + 1 + request.payload.len();
    let mut out = Vec::with_capacity(4 + frame_len);
    out.extend_from_slice(&(frame_len as u32).to_be_bytes());
    out.extend_from_slice(&envelope);
    out.push(0u8);
    out.extend_from_slice(&request.payload);
    Ok(out)
}

/// Decode one request frame from `bytes` (the length prefix already consumed).
pub fn decode_request(bytes: &[u8]) -> io::Result<Request> {
    let separator = bytes
        .iter()
        .position(|b| *b == 0u8)
        .ok_or_else(|| io::Error::other("missing envelope separator"))?;
    let envelope = &bytes[..separator];
    if envelope.len() > MAX_ENVELOPE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "metadata envelope exceeds limit",
        ));
    }
    let Envelope { v, metadata }: Envelope<Metadata> = serde_json::from_slice(envelope)
        .map_err(|e| io::Error::other(format!("metadata envelope: {e}")))?;
    if v != 1 {
        return Err(io::Error::other("unknown checker envelope version"));
    }
    let payload = bytes[separator + 1..].to_vec();
    if payload.len() > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request exceeds input limit",
        ));
    }
    Ok(Request { metadata, payload })
}

/// Write one request frame. Oversized requests are rejected with
/// [`io::ErrorKind::InvalidData`] and nothing is written.
pub async fn write_request<W>(sink: &mut W, request: &Request) -> io::Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    let frame = encode_request(request)?;
    sink.write_all(&frame).await?;
    Ok(())
}

/// Read one request frame (the worker runner side).
pub async fn read_request<R>(source: &mut R) -> io::Result<Request>
where
    R: AsyncReadExt + Unpin,
{
    let mut header = [0u8; 4];
    source.read_exact(&mut header).await?;
    let size = u32::from_be_bytes(header) as usize;
    if size > 1 + MAX_ENVELOPE + MAX_PAYLOAD {
        return Err(io::Error::other("request too large"));
    }
    let mut frame = vec![0u8; size];
    source.read_exact(&mut frame).await?;
    decode_request(&frame)
}

/// Write one typed decision.
pub async fn write_decision<W>(sink: &mut W, decision: &Decision) -> io::Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    match decision {
        Decision::NoMatch => sink.write_u8(0).await?,
        Decision::Match => sink.write_u8(1).await?,
        Decision::Failure(reason) => {
            if reason.len() > MAX_REASON {
                return Err(io::Error::other("failure reason exceeds limit"));
            }
            sink.write_u8(2).await?;
            sink.write_u16(reason.len() as u16).await?;
            sink.write_all(reason.as_bytes()).await?;
        }
    }
    sink.flush().await?;
    Ok(())
}

/// Read one typed decision.
pub async fn read_decision<R>(source: &mut R) -> io::Result<Decision>
where
    R: AsyncReadExt + Unpin,
{
    let kind = source.read_u8().await?;
    match kind {
        0 => Ok(Decision::NoMatch),
        1 => Ok(Decision::Match),
        2 => {
            let mut len = [0u8; 2];
            source.read_exact(&mut len).await?;
            let len = u16::from_be_bytes(len) as usize;
            if len > MAX_REASON {
                return Err(io::Error::other("failure reason exceeds limit"));
            }
            let mut reason = vec![0u8; len];
            source.read_exact(&mut reason).await?;
            Ok(Decision::Failure(
                String::from_utf8(reason).map_err(io::Error::other)?,
            ))
        }
        _ => Err(io::Error::other("invalid checker decision")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata() -> Metadata {
        Metadata {
            rule_id: "r1".into(),
            kind: "raw".into(),
            direction: Some("client_to_server".into()),
            transport: Some("tcp".into()),
            truncated: false,
        }
    }

    async fn round_trip(request: &Request, decision: &Decision) -> io::Result<Decision> {
        let (mut writer, mut reader) = tokio::io::duplex(64 * 1024);
        let owned = request.clone();
        let expected = decision.clone();
        // The writer half runs concurrently: a payload larger than the duplex
        // buffer blocks until the reader drains, exactly like a real pipe.
        let write_half = tokio::spawn(async move {
            write_request(&mut writer, &owned).await?;
            write_decision(&mut writer, &expected).await?;
            Ok::<(), io::Error>(())
        });
        let seen = read_request(&mut reader).await?;
        assert_eq!(&seen, request, "request must round-trip byte-exact");
        let decision = read_decision(&mut reader).await;
        write_half.await.unwrap()?;
        decision
    }

    #[tokio::test]
    async fn one_length_prefix_and_utf8_failure() {
        let mut frame = Vec::new();
        write_request(
            &mut frame,
            &Request {
                metadata: metadata(),
                payload: vec![0, 255],
            },
        )
        .await
        .unwrap();
        assert_eq!(frame[4], b'{');
        let json: serde_json::Value = serde_json::from_slice(&frame[4..frame.len() - 3]).unwrap();
        assert_eq!(json["v"], 1);
        assert_eq!(
            read_decision(&mut &b"\x02\x00\x02\xc3\xa9"[..])
                .await
                .unwrap(),
            Decision::Failure("é".into())
        );
    }

    #[tokio::test]
    async fn codec_round_trips_envelope_payload_and_decisions() {
        let request = Request {
            metadata: metadata(),
            payload: b"hello".to_vec(),
        };
        assert_eq!(
            round_trip(&request, &Decision::Match).await.unwrap(),
            Decision::Match
        );
        assert_eq!(
            round_trip(&request, &Decision::NoMatch).await.unwrap(),
            Decision::NoMatch
        );
        assert_eq!(
            round_trip(&request, &Decision::Failure("no_handler".into()))
                .await
                .unwrap(),
            Decision::Failure("no_handler".into())
        );
        // Optional fields absent (a future call site without direction).
        let bare = Request {
            metadata: Metadata {
                rule_id: "r2".into(),
                kind: "raw".into(),
                ..Default::default()
            },
            payload: Vec::new(),
        };
        assert!(round_trip(&bare, &Decision::NoMatch).await.is_ok());
    }

    #[tokio::test]
    async fn payload_at_max_with_envelope_is_accepted() {
        let request = Request {
            metadata: metadata(),
            payload: vec![0x7f; MAX_PAYLOAD],
        };
        // 64 KiB duplex is smaller than the 1 MiB payload: use a large pipe.
        let (mut writer, mut reader) = tokio::io::duplex(2 * 1024 * 1024);
        let owned = request.clone();
        let write_half = tokio::spawn(async move {
            write_request(&mut writer, &owned).await?;
            write_decision(&mut writer, &Decision::Match).await?;
            Ok::<(), io::Error>(())
        });
        let seen = read_request(&mut reader).await.unwrap();
        assert_eq!(seen.payload.len(), MAX_PAYLOAD);
        assert!(read_decision(&mut reader).await.is_ok());
        write_half.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn oversized_payload_or_envelope_is_rejected_before_any_write() {
        let oversize = Request {
            metadata: metadata(),
            payload: vec![0u8; MAX_PAYLOAD + 1],
        };
        let mut sink = Vec::new();
        let error = write_request(&mut sink, &oversize).await.unwrap_err();
        assert!(sink.is_empty());
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let fat_envelope = Request {
            metadata: Metadata {
                rule_id: "x".repeat(MAX_ENVELOPE + 1),
                kind: "raw".into(),
                ..Default::default()
            },
            payload: Vec::new(),
        };
        let error = write_request(&mut sink, &fat_envelope).await.unwrap_err();
        assert!(sink.is_empty());
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn malformed_frames_and_reasons_are_protocol_errors() {
        // Missing 0x00 separator.
        assert!(decode_request(b"[]noseparator").is_err());
        // Oversized reason reply.
        let fat = [2u8]
            .iter()
            .copied()
            .chain(513u16.to_be_bytes())
            .collect::<Vec<u8>>();
        assert!(read_decision(&mut fat.as_slice()).await.is_err());
        // Invalid decision byte.
        assert!(read_decision(&mut &[7u8][..]).await.is_err());
        // Oversize frame at the reader.
        let (mut writer, mut reader) = tokio::io::duplex(4096);
        writer
            .write_u32((1 + MAX_ENVELOPE + MAX_PAYLOAD + 1) as u32)
            .await
            .unwrap();
        let error = read_request(&mut reader).await.unwrap_err();
        assert!(error.to_string().contains("too large"));
    }
}
