use crate::{DecodeError, ProtocolDecoder};
use hydra_protocol_sdk::{Direction, FieldSchema, FieldType, MAX_INPUT, ParsedMessage, Value};
use std::collections::BTreeMap;

/// Upper bound on the original input bytes represented by one emitted message.
/// The bound is on source bytes, not on decoded text or span count, so a read
/// with many invalid runs is grouped the same way as a read of valid text.
const SOURCE_BUDGET: usize = 4096;
/// Upper bound on typed spans per message. Reaching it compacts the accumulated
/// spans into one raw original-byte span instead of flushing an extra event.
const MAX_SPANS: usize = 64;
/// A UTF-8 code point is at most four bytes, so at most three trailing bytes
/// can be an incomplete code point split across transport reads.
const MAX_CARRY: usize = 3;

/// Bounded best-effort text decoder. It retains at most three trailing bytes
/// when a UTF-8 code point is split across transport reads.
#[derive(Default)]
pub struct Utf8Decoder {
    tails: [Vec<u8>; 2],
}

impl Utf8Decoder {
    pub fn feed(
        &mut self,
        direction: Direction,
        bytes: &[u8],
    ) -> Result<Vec<ParsedMessage>, DecodeError> {
        if bytes.len() > MAX_INPUT {
            return Err(DecodeError("UTF-8 decoder input exceeds 64 KiB".into()));
        }
        let tail = &mut self.tails[match direction {
            Direction::ClientToServer => 0,
            Direction::ServerToClient => 1,
        }];
        let mut input = Vec::with_capacity(tail.len() + bytes.len());
        input.extend_from_slice(tail);
        input.extend_from_slice(bytes);
        tail.clear();
        let mut decoded = TextMessages::new(direction);
        let mut offset = 0;
        while offset < input.len() {
            match std::str::from_utf8(&input[offset..]) {
                Ok(valid) => {
                    decoded.text(valid);
                    break;
                }
                Err(error) => {
                    let valid_end = offset + error.valid_up_to();
                    decoded.text(
                        std::str::from_utf8(&input[offset..valid_end])
                            .map_err(|error| DecodeError(error.to_string()))?,
                    );
                    offset = valid_end;
                    if let Some(invalid_len) = error.error_len() {
                        decoded.invalid(&input[offset..offset + invalid_len]);
                        offset += invalid_len;
                    } else {
                        tail.extend_from_slice(&input[offset..]);
                        if tail.len() > MAX_CARRY {
                            return Err(DecodeError(
                                "UTF-8 decoder retained an invalid tail".into(),
                            ));
                        }
                        break;
                    }
                }
            }
        }
        decoded.flush();
        Ok(decoded.messages)
    }
}

impl ProtocolDecoder for Utf8Decoder {
    fn feed(
        &mut self,
        direction: Direction,
        bytes: &[u8],
    ) -> Result<Vec<ParsedMessage>, DecodeError> {
        Utf8Decoder::feed(self, direction, bytes)
    }
    fn field_schema(&self) -> Vec<FieldSchema> {
        vec![
            FieldSchema {
                path: "utf8.text".into(),
                field_type: FieldType::String,
            },
            FieldSchema {
                path: "utf8.spans".into(),
                field_type: FieldType::List,
            },
        ]
    }
}

/// Groups one read into messages bounded by *original* input bytes, keeping at
/// most `MAX_SPANS` ordered spans per message.
///
/// `utf8.text` is the lossy display string (one U+FFFD per invalid run) and is
/// never emitted on its own as a substitute for bytes. `utf8.spans`, when any
/// byte was invalid, is the ordered lossless annotation: concatenating
/// `Value::String` (UTF-8 bytes) and `Value::Bytes` (original bytes, verbatim)
/// reproduces the original input exactly.
///
/// A `Value::Bytes` span normally holds a run of invalid bytes, but it is
/// defined as a raw segment of original bytes. Coalescing adjacent invalid runs
/// and compacting many spans therefore may place valid bytes inside a
/// `Value::Bytes` span; the reconstruction rule above stays exact.
///
/// Compaction is a one-way transition per message: once the span budget forces
/// it, every later source byte is appended to that single raw span until the
/// message is flushed at `SOURCE_BUDGET`. A message therefore pays for exactly
/// one flatten instead of re-flattening a growing prefix every `MAX_SPANS`
/// spans.
struct TextMessages {
    direction: Direction,
    messages: Vec<ParsedMessage>,
    text: String,
    spans: Vec<Value>,
    /// Original input bytes already represented by `text`/`spans`.
    source_bytes: usize,
    invalid: bool,
    /// Set once the span budget has been compacted away. While set, `spans`
    /// holds exactly one raw `Value::Bytes` span and new source bytes are
    /// appended to it directly; reset by `flush`.
    compacted: bool,
}

impl TextMessages {
    fn new(direction: Direction) -> Self {
        Self {
            direction,
            messages: Vec::new(),
            text: String::new(),
            spans: Vec::new(),
            source_bytes: 0,
            invalid: false,
            compacted: false,
        }
    }

    fn room(&self) -> usize {
        SOURCE_BUDGET - self.source_bytes
    }

    /// Append valid text, splitting only where the source-byte budget ends.
    fn text(&mut self, mut value: &str) {
        while !value.is_empty() {
            if self.room() == 0 {
                self.flush();
            }
            let mut end = value.len().min(self.room());
            while !value.is_char_boundary(end) {
                end -= 1;
            }
            if end == 0 {
                // Fewer than four bytes of room left and the next code point
                // does not fit: close this message and retry with a full budget.
                self.flush();
                continue;
            }
            self.push_text(&value[..end]);
            self.text.push_str(&value[..end]);
            self.source_bytes += end;
            value = &value[end..];
        }
    }

    /// Record one valid-text chunk: a typed span before compaction, raw bytes
    /// after it, so no temporary `String` span is built once compacted.
    fn push_text(&mut self, value: &str) {
        if self.compacted {
            self.raw_append(value.as_bytes());
        } else {
            self.push_span(Value::String(value.into()));
        }
    }

    /// Append one invalid run. Adjacent invalid runs share a single raw span so
    /// binary data does not consume one span per byte.
    fn invalid(&mut self, bytes: &[u8]) {
        debug_assert!(bytes.len() <= MAX_CARRY);
        if self.room() < bytes.len() {
            self.flush();
        }
        if matches!(self.spans.last(), Some(Value::Bytes(_))) {
            if let Some(Value::Bytes(last)) = self.spans.last_mut() {
                last.extend_from_slice(bytes);
            }
        } else {
            self.push_span(Value::Bytes(bytes.to_vec()));
        }
        self.text.push('\u{fffd}');
        self.source_bytes += bytes.len();
        self.invalid = true;
    }

    fn push_span(&mut self, span: Value) {
        if !self.compacted && self.spans.len() >= MAX_SPANS {
            self.compact();
        }
        if self.compacted {
            match span {
                Value::String(value) => self.raw_append(value.as_bytes()),
                Value::Bytes(value) => self.raw_append(&value),
                _ => debug_assert!(false, "UTF-8 spans are strings or bytes"),
            }
            return;
        }
        self.spans.push(span);
    }

    /// Fold every accumulated span into one raw original-byte span. The bytes
    /// and their order are preserved; valid text that was compacted now lives
    /// inside a `Value::Bytes` span, which the reconstruction rule permits.
    /// Called at most once per message: work and allocation are bounded by
    /// `SOURCE_BUDGET` and never repeat for the growing prefix.
    fn compact(&mut self) {
        debug_assert!(!self.compacted);
        let mut bytes = Vec::with_capacity(self.source_bytes);
        for span in self.spans.drain(..) {
            match span {
                Value::String(value) => bytes.extend_from_slice(value.as_bytes()),
                Value::Bytes(value) => bytes.extend_from_slice(&value),
                _ => debug_assert!(false, "UTF-8 spans are strings or bytes"),
            }
        }
        self.spans.push(Value::Bytes(bytes));
        self.compacted = true;
    }

    /// Append original bytes to the single compacted raw span. Amortized
    /// growth of that `Vec` is linear in `SOURCE_BUDGET`, so later spans cost
    /// no re-flatten and no new span slot.
    fn raw_append(&mut self, bytes: &[u8]) {
        match self.spans.last_mut() {
            Some(Value::Bytes(last)) => last.extend_from_slice(bytes),
            _ => debug_assert!(false, "compacted message holds one raw span"),
        }
    }

    fn flush(&mut self) {
        if self.text.is_empty() {
            debug_assert!(!self.compacted && self.spans.is_empty() && self.source_bytes == 0);
            return;
        }
        let mut fields = BTreeMap::new();
        fields.insert(
            "utf8.text".into(),
            Value::String(std::mem::take(&mut self.text)),
        );
        let spans = std::mem::take(&mut self.spans);
        if self.invalid {
            fields.insert("utf8.spans".into(), Value::List(spans));
        }
        self.invalid = false;
        self.compacted = false;
        self.source_bytes = 0;
        self.messages.push(ParsedMessage {
            protocol: "utf8".into(),
            message_type: "text".into(),
            direction: self.direction,
            fields,
        });
    }
}
