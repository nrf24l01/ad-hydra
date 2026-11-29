import { record, text, messageRows, type Message } from './traffic'

/**
 * Raw-first capture view model.
 *
 * The capture row carries three independent axes (`parse_state`, `body_availability`,
 * `retention_state`). This module never collapses them: the bytes are the primary
 * artifact and parser output is supplemental. Labels are allowlisted so untrusted
 * server text is never rendered as UI copy.
 */

/** One bounded body request. Core accepts at most 262,144 bytes per request. */
export const CAPTURE_PAGE_BYTES = 262_144
/** One hex row. */
export const CAPTURE_HEX_ROW_BYTES = 16
/** Rendered hex rows per window; the loaded page stays bounded separately. */
export const CAPTURE_RENDER_ROWS = 256
/** Maximum characters rendered by the text views. */
export const CAPTURE_TEXT_RENDER_BYTES = 65_536

export type CaptureBytesMode = 'hex' | 'utf8' | 'ascii'

/** Additive `message_update` WS frame (docs/traffic-ws-frame-contract.md). */
export interface MessageUpdate {
  type: 'message_update'
  /** WS session/selection generation. Never used as the capture body guard. */
  generation?: number
  /** Exact capture-store generation for this milestone; the body-fetch guard. */
  capture_generation?: number
  flow_id?: string
  message_id?: string
  revision?: number
  state?: string
  direction?: number
  prefix_len?: number
  body_bytes_seen?: number
  has_body_length?: boolean
  body_length?: number
  preview_mode?: string
  preview?: string
  preview_offset?: number
  preview_truncated?: boolean
  entire_parse?: boolean
}

export interface CaptureView {
  /** True when capture metadata exists and raw bytes can be requested. */
  showBytes: boolean
  /** True when the row claims capture metadata at all (legacy rows are false). */
  hasCapture: boolean
  metadataMissing: boolean
  stateLabel: string
  parseState: string
  bodyState: string
  bodyAvailability: string
  retentionState: string
  /** Last known raw byte count, or the captured prefix when the total is unknown. */
  bytesLabel: string | undefined
  reasonText: string | undefined
  emptyMessage: string | undefined
  reason: string
  generation: number | undefined
  prefixLen: number | undefined
  durablePrefix: number | undefined
  wireBytes: number | undefined
  opaqueOffset: number | undefined
  entityBytes: number | undefined
  parsedThrough: number | undefined
  reparseCount: number | undefined
  bytesReparsed: number | undefined
  amplification: number | undefined
  bodyBytesSeen: number | undefined
  hasBodyLength: boolean | undefined
  bodyLength: number | undefined
  entireParse: boolean | undefined
  entireParseSupported: boolean | undefined
  captureComplete: boolean | undefined
  captureIncomplete: boolean | undefined
  contentDecoded: boolean | undefined
  captureGap: boolean | undefined
  previewMode: string
  previewText: string | undefined
  previewOffset: number | undefined
  previewTruncated: boolean | undefined
  parsedFieldCount: number
}

export interface CaptureBytesProps {
  messageId: string
  generation?: number
  prefixLen?: number
  state: string
  reason?: string
  wireBytes?: number
  opaqueOffset?: number
  bodyAvailability?: string
  retentionState?: string
  entireParse?: boolean
  bodyBytesSeen?: number
  hasBodyLength?: boolean
  bodyLength?: number
  preview?: string
  previewMode?: string
  previewTruncated?: boolean
  parsedFieldCount?: number
  durablePrefix?: number
  entityBytes?: number
  parsedThrough?: number
  reparseCount?: number
  bytesReparsed?: number
  contentDecoded?: boolean
  entireParseSupported?: boolean
  captureIncomplete?: boolean
  captureGap?: boolean
}

const STATE_LABELS: Record<string, string> = {
  started: 'Capturing',
  pending: 'Parsing',
  partial: 'Partial',
  final: 'Complete',
  opaque: 'Opaque',
  incomplete: 'Incomplete',
  aborted: 'Aborted',
}

/** Allowlisted parse-state labels. Unknown values never render server text. */
export function captureStateLabel(state: string): string {
  return STATE_LABELS[state] ?? 'Unknown state'
}

const REASON_TEXT: Record<string, string> = {
  obs_fold: 'A header used obsolete line folding (obs-fold); parsed headers are unavailable, but the captured bytes are shown.',
  header_limit: 'A header block exceeded the capture limit; only the observed header bytes are retained.',
  header_syntax: 'A header was not valid HTTP; parsed headers are unavailable, but the captured bytes are shown.',
  header_encoding: 'A header value was not valid text; parsed headers are unavailable, but the captured bytes are shown.',
  bare_lf: 'A header line ended with a bare line feed; parsed headers are unavailable, but the captured bytes are shown.',
  whitespace_before_colon: 'A header had whitespace before its colon; parsed headers are unavailable, but the captured bytes are shown.',
  trailer_limit: 'A trailer block exceeded the capture limit; only the observed trailer bytes are retained.',
  trailer_syntax: 'A trailer was not valid HTTP; parsed trailers are unavailable, but the captured bytes are shown.',
  unsupported_version: 'The HTTP version was not supported by the parser; the captured bytes are shown.',
  unsupported_transfer_encoding: 'The transfer encoding was not supported for parsing; the captured bytes are shown unchanged.',
  conflicting_framing: 'The message had conflicting framing headers; the parser did not guess a body, and the captured bytes are shown.',
  conflicting_content_length: 'The message had conflicting content lengths; the parser did not guess a body, and the captured bytes are shown.',
  invalid_content_length: 'The message had an invalid content length; the parser did not guess a body, and the captured bytes are shown.',
  body_overrun: 'The captured prefix continued past the declared body; parsed fields stop at the boundary and the captured bytes are shown.',
  start_mismatch: 'The full-prefix parse did not match the observed start line; the captured bytes are shown.',
  framing_mismatch: 'The full-prefix parse did not match the observed framing; the captured bytes are shown.',
  method_unknown: 'The request method was not observed, so the response could not be parsed; the captured bytes are shown.',
  method_queue_limit: 'The request-method queue was full; parsed pairing is incomplete, but the captured bytes are shown.',
  http2_passthrough: 'The connection used HTTP/2 and was passed through unread; the captured bytes are shown.',
  capture_cap_exceeded: 'The message exceeded the 8 MiB per-message capture cap; only the admitted prefix is retained.',
  message_cap: 'The message exceeded the 8 MiB per-message capture cap; only the admitted prefix is retained.',
  append_queue_full: 'The capture queue was full; only the admitted prefix is retained and the rest was not stored.',
  ram_budget: 'Capture memory was exhausted; only the admitted prefix is retained.',
  store_quota: 'The capture store quota was reached; older captured bytes may have been evicted.',
  capture_store_full: 'The capture store quota was reached; older captured bytes may have been evicted.',
  store_tail_lost: 'The capture store tail was lost during recovery; only the recovered prefix is available.',
  store_fsync_failed: 'The capture store could not make the capture durable; the bytes are not claimed as complete.',
  fsync_failed: 'The capture store could not make the capture durable; the bytes are not claimed as complete.',
  window_limit: 'The parser could not read a contiguous capture window; parsed fields are partial and the captured bytes are shown.',
  worker_queue_full: 'The parser queue was full; parsing stopped at the observed prefix and the captured bytes are shown.',
  reparse_queue_full: 'The parser queue was full; parsing stopped at the observed prefix and the captured bytes are shown.',
  worker_index_full: 'The parser index was full; parsing stopped at the observed prefix and the captured bytes are shown.',
  worker_unavailable: 'The parser is unavailable; the captured bytes are shown without complete parsed fields.',
  store_meta_failed: 'Capture metadata could not be saved; the captured bytes may be incomplete.',
  store_unavailable: 'The capture store is temporarily unavailable; retry the body request.',
  store_io: 'The capture store reported an I/O error; only the readable prefix is shown.',
  store_read: 'The capture store could not read the requested range; only the readable prefix is shown.',
  store_short_read: 'The capture store returned a shorter range than requested; only the readable prefix is shown.',
  store_short_chunks: 'The capture store recovered fewer chunks than expected; only the recovered prefix is shown.',
  store_short_ram: 'The capture store lost part of its in-memory prefix; only the readable prefix is shown.',
  store_length_mismatch: 'The capture store length did not match its metadata; only the readable prefix is shown.',
  store_metadata_corrupt: 'Capture metadata was corrupt; only the readable prefix is shown.',
  store_duplicate_id: 'The capture store found a duplicate message id; only one readable copy is shown.',
  store_stale_generation: 'The capture generation was superseded; reload the session to read the current capture.',
  store_id_mismatch: 'The capture store id did not match the requested message; the bytes were not served.',
  store_terminal: 'The capture store is closed; the bytes cannot be read from this process.',
  store_closed: 'The capture store is closed; the bytes cannot be read from this process.',
  store_aborted: 'The capture was aborted before it could be stored; only the observed prefix is shown.',
  store_directory: 'The capture store directory was unavailable; the bytes cannot be read.',
  store_recovered_partial: 'The capture was recovered partially after a restart; only the recovered prefix is shown.',
  store_evicted: 'The capture was evicted before it finished parsing; the last known byte count is shown.',
  capture_store_evicted: 'The capture was evicted before it finished parsing; the last known byte count is shown.',
  evicted: 'The captured bytes were evicted by the capture store quota; the last known byte count is shown.',
  expired: 'The captured bytes expired after the retention window; the last known byte count is shown.',
  unavailable: 'The captured bytes are temporarily unavailable; retry the body request.',
  aborted: 'The capture was aborted before it completed; only the observed prefix is shown.',
}

/** Allowlisted reason copy. Unknown reasons return undefined, never raw server text. */
export function captureReasonText(reason: string): string | undefined {
  return Object.hasOwn(REASON_TEXT, reason) ? REASON_TEXT[reason] : undefined
}

const BODY_STATE_LABELS: Record<string, string> = {
  available: 'Available',
  evicted: 'Evicted',
  expired: 'Expired',
  unavailable: 'Unavailable',
}

/** Current body availability. This is not a promise that a later fetch will succeed. */
export function bodyAvailabilityText(state: string): string {
  return BODY_STATE_LABELS[state] ?? 'Unknown'
}

const RETENTION_LABELS: Record<string, string> = {
  retained: 'Retained',
  partial: 'Partially retained',
  expired: 'Expired',
}

export function retentionStateText(state: string): string {
  return RETENTION_LABELS[state] ?? 'Unknown'
}

function count(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) return Math.trunc(value)
  if (typeof value === 'string' && value.trim() !== '') {
    const parsed = Number(value)
    if (Number.isFinite(parsed)) return Math.trunc(parsed)
  }
  return undefined
}

function flag(value: unknown): boolean | undefined {
  return typeof value === 'boolean' ? value : undefined
}

const group = new Intl.NumberFormat('en-US')

export function formatCaptureBytes(value: number): string {
  return group.format(Math.max(0, Math.trunc(value)))
}

/** Build the raw-first view for one message row or `message_update` payload. */
export function captureView(input: unknown): CaptureView {
  const source = record(input)
  const bodyRef = record(source.body_ref)
  const parseState = text(source.parse_state) || text(source.producer_state) || text(source.capture_state)
  const bodyAvailability = text(source.body_availability)
  const retentionState = text(source.retention_state)
  const reason = text(source.reason)
  const wireBytes = count(source.wire_bytes)
  const prefixLen = count(source.prefix_len) ?? count(bodyRef.prefix_len)
  // Capture generation only. A WS `message_update` carries the session generation separately
  // as `capture_generation`, so the session value can never become the body-fetch guard.
  const generation = count(source.capture_generation) ?? count(source.generation) ?? count(bodyRef.generation)
  const hasCapture = parseState !== '' || bodyAvailability !== '' || retentionState !== '' || reason !== '' ||
    wireBytes !== undefined || prefixLen !== undefined || generation !== undefined ||
    count(source.durable_prefix) !== undefined || flag(source.entire_parse) !== undefined ||
    count(source.body_bytes_seen) !== undefined || flag(source.metadata_missing) !== undefined ||
    flag(source.capture_complete) !== undefined || flag(source.capture_incomplete) !== undefined || count(source.opaque_offset) !== undefined
  const metadataMissing = flag(source.metadata_missing) === true ||
    (hasCapture && parseState === '' && wireBytes === undefined && prefixLen === undefined && generation === undefined)
  const showBytes = hasCapture && !metadataMissing

  let emptyMessage: string | undefined
  if (metadataMissing) emptyMessage = 'Capture metadata is missing for this message; raw bytes cannot be located.'
  else if (hasCapture && !(wireBytes !== undefined && wireBytes > 0) && !(prefixLen !== undefined && prefixLen > 0)) {
    if (parseState === 'pending' || parseState === 'started') emptyMessage = 'Capture is pending; no bytes are available yet.'
    else if (wireBytes === 0) emptyMessage = 'No bytes were captured for this message.'
  }

  const bodyState = bodyAvailability !== ''
    ? bodyAvailabilityText(bodyAvailability)
    : retentionState === 'expired' ? 'Expired' : 'Unknown'
  const bytesLabel = wireBytes !== undefined
    ? `${formatCaptureBytes(wireBytes)} bytes captured`
    : prefixLen !== undefined ? `${formatCaptureBytes(prefixLen)} bytes captured so far` : undefined
  const previewText = typeof source.preview === 'string' ? source.preview : undefined
  const captureIncomplete = flag(source.capture_incomplete)
  const captureComplete = flag(source.capture_complete) ?? (captureIncomplete === undefined ? undefined : !captureIncomplete)

  return {
    showBytes,
    hasCapture,
    metadataMissing,
    stateLabel: metadataMissing ? 'Metadata missing' : captureStateLabel(parseState),
    parseState,
    bodyState,
    bodyAvailability,
    retentionState,
    bytesLabel,
    reasonText: captureReasonText(reason),
    emptyMessage,
    reason,
    generation,
    prefixLen,
    durablePrefix: count(source.durable_prefix),
    wireBytes,
    opaqueOffset: count(source.opaque_offset),
    entityBytes: count(source.entity_bytes),
    parsedThrough: count(source.parsed_through),
    reparseCount: count(source.reparse_count),
    bytesReparsed: count(source.bytes_reparsed),
    amplification: count(source.amplification),
    bodyBytesSeen: count(source.body_bytes_seen),
    hasBodyLength: flag(source.has_body_length),
    bodyLength: count(source.body_length),
    entireParse: flag(source.entire_parse),
    entireParseSupported: flag(source.entire_parse_supported),
    captureComplete,
    captureIncomplete,
    contentDecoded: flag(source.content_decoded),
    captureGap: flag(source.capture_gap),
    previewMode: text(source.preview_mode),
    previewText,
    previewOffset: count(source.preview_offset),
    previewTruncated: flag(source.preview_truncated),
    parsedFieldCount: count(source.parsed_field_count) ?? Object.keys(record(source.fields)).length,
  }
}

/** Props for `CaptureBytes.vue`; kept in one place so every caller sends the same truth. */
export function captureBytesProps(message: Message): CaptureBytesProps {
  const view = captureView(message)
  return {
    messageId: message.message_id,
    generation: view.generation,
    prefixLen: view.prefixLen,
    state: view.parseState,
    reason: view.reason || undefined,
    wireBytes: view.wireBytes,
    opaqueOffset: view.opaqueOffset,
    bodyAvailability: view.bodyAvailability || undefined,
    retentionState: view.retentionState || undefined,
    entireParse: view.entireParse,
    bodyBytesSeen: view.bodyBytesSeen,
    hasBodyLength: view.hasBodyLength,
    bodyLength: view.bodyLength,
    preview: view.previewText,
    previewMode: view.previewMode || undefined,
    previewTruncated: view.previewTruncated,
    parsedFieldCount: view.parsedFieldCount,
    durablePrefix: view.durablePrefix,
    entityBytes: view.entityBytes,
    parsedThrough: view.parsedThrough,
    reparseCount: view.reparseCount,
    bytesReparsed: view.bytesReparsed,
    contentDecoded: view.contentDecoded,
    entireParseSupported: view.entireParseSupported,
    captureIncomplete: view.captureIncomplete,
    captureGap: view.captureGap,
  }
}

/** The exact view input `CaptureBytes.vue` builds from its props; one tested transform. */
export function captureBytesViewInput(props: CaptureBytesProps): Record<string, unknown> {
  return {
    message_id: props.messageId,
    generation: props.generation,
    prefix_len: props.prefixLen,
    parse_state: props.state,
    reason: props.reason,
    wire_bytes: props.wireBytes,
    opaque_offset: props.opaqueOffset,
    body_availability: props.bodyAvailability,
    retention_state: props.retentionState,
    entire_parse: props.entireParse,
    entire_parse_supported: props.entireParseSupported,
    body_bytes_seen: props.bodyBytesSeen,
    has_body_length: props.hasBodyLength,
    body_length: props.bodyLength,
    preview: props.preview,
    preview_mode: props.previewMode,
    preview_truncated: props.previewTruncated,
    parsed_field_count: props.parsedFieldCount,
    durable_prefix: props.durablePrefix,
    entity_bytes: props.entityBytes,
    parsed_through: props.parsedThrough,
    reparse_count: props.reparseCount,
    bytes_reparsed: props.bytesReparsed,
    content_decoded: props.contentDecoded,
    capture_incomplete: props.captureIncomplete,
    capture_gap: props.captureGap,
  }
}

export interface CaptureCounters {
  captured: number
  fields: number
  label: string
}

/** Conversation counters: captured rows and decoded fields are separate facts. */
export function captureCounters(messages: Array<{ fields: Record<string, unknown> }>): CaptureCounters {
  let fields = 0
  for (const message of messages) fields += Object.keys(record(message.fields)).length
  const capturedLabel = `${formatCaptureBytes(messages.length)} captured ${messages.length === 1 ? 'message' : 'messages'}`
  const fieldLabel = `${formatCaptureBytes(fields)} decoded ${fields === 1 ? 'field' : 'fields'}`
  return { captured: messages.length, fields, label: `${capturedLabel} · ${fieldLabel}` }
}

export interface HexWindow {
  startRow: number
  endRow: number
  totalRows: number
  lines: string[]
  hasPrev: boolean
  hasNext: boolean
  startOffset: number
  endOffset: number
}

function printable(byte: number): string {
  return byte >= 32 && byte < 127 ? String.fromCharCode(byte) : '.'
}

/** Bounded hex window over one loaded page; offsets stay absolute in the message. */
export function hexDumpWindow(
  bytes: Uint8Array | ArrayLike<number>,
  startRow = 0,
  rows = CAPTURE_RENDER_ROWS,
  absoluteOffset = 0,
): HexWindow {
  const length = bytes.length
  const totalRows = Math.ceil(length / CAPTURE_HEX_ROW_BYTES)
  const first = Math.max(0, Math.min(Math.trunc(startRow) || 0, Math.max(0, totalRows - 1)))
  const limit = Math.max(1, Math.trunc(rows) || CAPTURE_RENDER_ROWS)
  const end = Math.min(totalRows, first + limit)
  const lines: string[] = []
  for (let row = first; row < end; row++) {
    const from = row * CAPTURE_HEX_ROW_BYTES
    const to = Math.min(length, from + CAPTURE_HEX_ROW_BYTES)
    const values: string[] = []
    let ascii = ''
    for (let index = from; index < to; index++) {
      const byte = bytes[index]!
      values.push(byte.toString(16).padStart(2, '0'))
      ascii += printable(byte)
    }
    const offset = absoluteOffset + from
    lines.push(`${offset.toString(16).padStart(8, '0')}  ${values.join(' ').padEnd(47, ' ')}  ${ascii}`)
  }
  return {
    startRow: first,
    endRow: end,
    totalRows,
    lines,
    hasPrev: first > 0,
    hasNext: end < totalRows,
    startOffset: absoluteOffset + first * CAPTURE_HEX_ROW_BYTES,
    endOffset: absoluteOffset + Math.min(length, end * CAPTURE_HEX_ROW_BYTES),
  }
}

export interface TextView {
  text: string
  truncated: boolean
  shownBytes: number
}

/** Explicit UTF-8/ASCII views. Invalid bytes become the replacement character. */
export function captureText(bytes: Uint8Array, mode: 'utf8' | 'ascii', limit = CAPTURE_TEXT_RENDER_BYTES): TextView {
  const max = Math.max(1, Math.trunc(limit) || CAPTURE_TEXT_RENDER_BYTES)
  if (mode === 'utf8') {
    const decoded = new TextDecoder('utf-8').decode(bytes)
    const truncated = decoded.length > max
    return { text: truncated ? decoded.slice(0, max) : decoded, truncated, shownBytes: bytes.length }
  }
  const shown = Math.min(bytes.length, max)
  let text = ''
  for (let index = 0; index < shown; index++) {
    const byte = bytes[index]!
    text += byte === 9 || byte === 10 || byte === 13 || (byte >= 32 && byte < 127) ? String.fromCharCode(byte) : '·'
  }
  return { text, truncated: shown < bytes.length, shownBytes: shown }
}

/** Clamp a request limit to Core's documented maximum. */
export function clampCaptureLimit(limit: number): number {
  return Math.max(1, Math.min(CAPTURE_PAGE_BYTES, Math.trunc(limit) || CAPTURE_PAGE_BYTES))
}

export interface CapturePageRange {
  offset: number
  limit: number
  eof: boolean
}

export function capturePageRange(offset: number, totalLen: number | undefined, limit = CAPTURE_PAGE_BYTES): CapturePageRange {
  const start = Math.max(0, Math.trunc(offset) || 0)
  const size = clampCaptureLimit(limit)
  const eof = totalLen !== undefined && start + size >= Math.max(0, Math.trunc(totalLen))
  return { offset: start, limit: size, eof }
}

/** Next page offset; a zero-length response does not advance forever. */
export function nextCaptureOffset(offset: number, received: number, totalLen: number | undefined): number {
  const next = Math.max(0, Math.trunc(offset) || 0) + Math.max(0, Math.trunc(received) || 0)
  return totalLen !== undefined ? Math.min(next, Math.max(0, Math.trunc(totalLen))) : next
}

export type BodyFailureState = 'pending' | 'expired' | 'evicted' | 'unavailable' | 'notfound' | 'error'

export interface BodyFailure {
  state: BodyFailureState
  text: string
}

const BODY_ERROR_CODES = new Set([
  'pending', 'generation_mismatch', 'evicted', 'expired', 'unavailable', 'not_found', 'notfound',
  'store_tail_lost', 'store_evicted', 'capture_store_evicted', 'store_unavailable',
])

/** Only an exact allowlisted code from a JSON error body is used for classification. */
export function captureErrorCode(message: string): string | undefined {
  return BODY_ERROR_CODES.has(message) ? message : undefined
}

/** Map a body fetch failure without rendering raw server text. */
export function bodyFetchFailure(status: number, code?: string, retentionState = '', bodyAvailability = ''): BodyFailure {
  // Core's route reports `notfound`; the repo convention is `not_found`. Accept both so a
  // genuine missing message is never misreported as a missing route.
  if (code === 'not_found' || code === 'notfound') return { state: 'notfound', text: 'No captured bytes were found for this message. The capture may have expired or the row may be stale.' }
  // Core's route always returns an allowlisted JSON code; a bare 404 means the
  // bounded body route is not deployed in this build, so do not claim the capture is gone.
  if (status === 404) return { state: 'unavailable', text: 'The capture body route is not available in this build; captured bytes cannot be fetched yet. The message metadata above is still current.' }
  if (status === 409) {
    if (code === 'generation_mismatch') return { state: 'unavailable', text: 'The capture changed since this view opened. Reload the session to fetch its current generation.' }
    return { state: 'pending', text: 'The capture is still being written. Try again shortly.' }
  }
  if (status === 410) {
    if (code === 'evicted' || code === 'store_evicted' || code === 'capture_store_evicted' || bodyAvailability === 'evicted') return { state: 'evicted', text: 'The captured bytes were evicted by the capture store quota; only the last known byte count remains.' }
    if (code === 'expired' || retentionState === 'expired' || bodyAvailability === 'expired') return { state: 'expired', text: 'The captured bytes expired after the retention window; only the last known byte count remains.' }
    return { state: 'unavailable', text: 'The captured bytes are unavailable now; only the last known byte count remains.' }
  }
  if (status === 401 || status === 403) return { state: 'unavailable', text: 'Your session is not authorized to read these captured bytes. Sign in again or refresh the session.' }
  if (status === 0) return { state: 'error', text: 'Captured bytes could not be loaded. Check the connection and retry.' }
  return { state: 'unavailable', text: 'Captured bytes are temporarily unavailable. Retry the body request.' }
}

function revisionOf(message: Pick<Message, 'revision'> | undefined): number | undefined {
  return message ? count(message.revision) : undefined
}

/**
 * Merge one row by `message_id` and producer `revision`. A lower revision never
 * overwrites a newer one; an equal revision only fills display annotations.
 */
export function mergeCaptureMessage(current: Message | undefined, incoming: Message): Message {
  if (!current) return incoming
  const currentRevision = revisionOf(current)
  const incomingRevision = revisionOf(incoming)
  if (currentRevision !== undefined && incomingRevision !== undefined && incomingRevision < currentRevision) return current
  const partial = incoming.capture_update === true
  const merged = { ...current } as Record<string, unknown>
  for (const [key, value] of Object.entries(incoming)) {
    if (value === undefined) continue
    if (partial && (value === '' || (Array.isArray(value) && value.length === 0))) continue
    merged[key] = value
  }
  merged.fields = { ...current.fields, ...incoming.fields }
  merged.display_text = incoming.display_text ?? current.display_text
  merged.flag_spans = incoming.flag_spans?.length ? incoming.flag_spans : current.flag_spans
  merged.message_type = incoming.message_type || current.message_type
  merged.protocol_id = incoming.protocol_id || current.protocol_id
  merged.occurred_ms = incoming.occurred_ms ?? current.occurred_ms
  merged.stream_sequence = incoming.stream_sequence ?? current.stream_sequence
  merged.direction = incoming.direction ?? current.direction
  merged.truncated = incoming.truncated || current.truncated
  merged.blocked = incoming.blocked || current.blocked
  // A milestone without an exact capture generation must not clobber the previous one.
  if (incoming.generation === undefined) {
    merged.generation = current.generation
    if (current.capture_generation !== undefined) merged.capture_generation = current.capture_generation
  }
  return merged as unknown as Message
}

/** Convert a `message_update` frame into one mergeable row (never a new row per milestone). */
export function messageUpdateMessage(update: MessageUpdate): Message | undefined {
  if (!update.message_id) return undefined
  const row: Record<string, unknown> = {
    message_id: update.message_id,
    flow_id: update.flow_id,
    revision: update.revision,
    parse_state: update.state,
    // Only the exact capture generation may become the row's body-fetch guard. The frame's
    // top-level `generation` is the WS session generation and is deliberately never copied.
    generation: update.capture_generation,
    capture_generation: update.capture_generation,
    prefix_len: update.prefix_len,
    body_bytes_seen: update.body_bytes_seen,
    has_body_length: update.has_body_length,
    body_length: update.body_length,
    preview_mode: update.preview_mode,
    preview: update.preview,
    preview_offset: update.preview_offset,
    preview_truncated: update.preview_truncated,
    entire_parse: update.entire_parse,
    direction: update.direction,
    capture_update: true,
  }
  const message = messageRows({ items: [row], next_cursor: null })[0]
  return message ? { ...message, capture_update: true } : undefined
}

/** Apply a `message_update` frame to the loaded rows by id and revision. */
export function applyMessageUpdate(current: Message[], update: MessageUpdate): Message[] {
  const message = messageUpdateMessage(update)
  if (!message) return current
  const index = current.findIndex(item => item.message_id === message.message_id)
  if (index < 0) return [...current, message].slice(-500)
  const merged = mergeCaptureMessage(current[index], message)
  // A stale or identical milestone must not replace the array and re-render the row.
  if (merged === current[index]) return current
  const next = [...current]
  next[index] = merged
  return next
}
