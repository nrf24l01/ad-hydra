import { expect, test } from 'bun:test'
import {
 applyMessageUpdate,
 bodyAvailabilityText,
 bodyFetchFailure,
 captureBytesProps,
 captureBytesViewInput,
 captureCounters,
 captureErrorCode,
 capturePageRange,
 captureReasonText,
 captureStateLabel,
 captureText,
 captureView,
 clampCaptureLimit,
 formatCaptureBytes,
 hexDumpWindow,
 mergeCaptureMessage,
 messageUpdateMessage,
 nextCaptureOffset,
 retentionStateText,
 CAPTURE_PAGE_BYTES,
 CAPTURE_RENDER_ROWS,
 type MessageUpdate,
} from '../src/features/traffic/capture'
import { mergeMessages,eventMessage } from '../src/features/traffic/live'
import { receiveMessageUpdate } from '../src/features/traffic/live'
import { messageRows, type Message } from '../src/features/traffic/traffic'
import { parseServerFrame } from '../src/features/traffic/liveSocket'
import { captureBodyPath } from '../src/features/traffic/captureClient'
import { captureHaltView, formatHaltedDuration } from '../src/features/traffic/captureStatus'
import type { CaptureStatus, ProxyView } from '../src/generated/contracts'

function message(row: Record<string, unknown>): Message {
 return messageRows({ items: [row], next_cursor: null })[0]!
}

test('opaque_message_still_shows_bytes', () => {
 const view = captureView({ parse_state: 'opaque', reason: 'obs_fold', prefix_len: 812 })
 expect(view.showBytes).toBe(true)
 expect(view.stateLabel).toBe('Opaque')
 expect(view.reasonText).toContain('header')
 expect(view.emptyMessage).toBeUndefined()
})

test('evicted body reports evicted with the last known byte count, never "no traffic"', () => {
 const view = captureView({ parse_state: 'final', body_availability: 'evicted', wire_bytes: 1048576 })
 expect(view.bytesLabel).toBe('1,048,576 bytes captured')
 expect(view.bodyState).toBe('Evicted')
 expect(view.emptyMessage).toBeUndefined()
})

test('parsed fields are supplemental, not a precondition', () => {
 expect(captureView({ parse_state: 'incomplete', fields: {} }).showBytes).toBe(true)
})

test('parse states map to fixed labels and never echo server text', () => {
 expect(['started', 'pending', 'partial', 'final', 'opaque', 'incomplete', 'aborted'].map(captureStateLabel))
  .toEqual(['Capturing', 'Parsing', 'Partial', 'Complete', 'Opaque', 'Incomplete', 'Aborted'])
 expect(captureStateLabel('final\u0000<script>')).toBe('Unknown state')
})

test('reason copy is allowlisted and unknown reasons are omitted', () => {
 expect(captureReasonText('obs_fold')).toContain('header')
 expect(captureReasonText('header_limit')).toContain('header')
 expect(captureReasonText('store_tail_lost')).toContain('recovery')
 expect(captureReasonText('worker_queue_full')).toContain('parser')
 expect(captureReasonText('<img src=x onerror=alert(1)>')).toBeUndefined()
 expect(captureReasonText('')).toBeUndefined()
})

test('body availability and retention are separate axes', () => {
 expect(['available', 'evicted', 'expired', 'unavailable'].map(bodyAvailabilityText))
  .toEqual(['Available', 'Evicted', 'Expired', 'Unavailable'])
 expect(bodyAvailabilityText('other')).toBe('Unknown')
 expect(retentionStateText('retained')).toBe('Retained')
 expect(retentionStateText('partial')).toBe('Partially retained')
 expect(retentionStateText('expired')).toBe('Expired')
 const view = captureView({ parse_state: 'final', body_availability: 'evicted', retention_state: 'expired', wire_bytes: 99 })
 expect(view.stateLabel).toBe('Complete')
 expect(view.bodyState).toBe('Evicted')
 expect(view.retentionState).toBe('expired')
 expect(view.showBytes).toBe(true)
})

test('empty states distinguish missing metadata, pending, expired and genuinely empty captures', () => {
 expect(captureView({ metadata_missing: true }).showBytes).toBe(false)
 expect(captureView({ metadata_missing: true }).stateLabel).toBe('Metadata missing')
 expect(captureView({ metadata_missing: true }).emptyMessage).toContain('metadata')
 expect(captureView({ parse_state: 'pending' }).emptyMessage).toContain('pending')
 expect(captureView({ parse_state: 'pending', prefix_len: 12 }).emptyMessage).toBeUndefined()
 expect(captureView({ parse_state: 'final', retention_state: 'expired', body_availability: 'unavailable', wire_bytes: 4096 }).bodyState).toBe('Unavailable')
 expect(captureView({ parse_state: 'final', retention_state: 'expired' }).bodyState).toBe('Expired')
 expect(captureView({ parse_state: 'final', wire_bytes: 0 }).emptyMessage).toContain('No bytes')
 expect(captureView({ parse_state: 'final', wire_bytes: 1 }).emptyMessage).toBeUndefined()
 expect(captureView({ parse_state: 'incomplete', capture_incomplete: true }).captureComplete).toBe(false)
 expect(captureView({ parse_state: 'final', capture_incomplete: false }).captureComplete).toBe(true)
 // A legacy row with no capture metadata stays a legacy row, not a warning.
 expect(captureView({ message_id: 'legacy', fields: { a: { type: 'string', value: 'x' } } })).toMatchObject({ showBytes: false, hasCapture: false, metadataMissing: false, emptyMessage: undefined })
})

test('byte labels use the captured total, then the captured prefix', () => {
 expect(formatCaptureBytes(1048576)).toBe('1,048,576')
 expect(captureView({ parse_state: 'partial', wire_bytes: '812' }).bytesLabel).toBe('812 bytes captured')
 expect(captureView({ parse_state: 'partial', prefix_len: 812 }).bytesLabel).toBe('812 bytes captured so far')
 expect(captureView({ parse_state: 'partial' }).bytesLabel).toBeUndefined()
})

test('opaque offset keeps known byte 0 distinct from an absent offset', () => {
 expect(captureView({ parse_state: 'opaque', opaque_offset: 0 }).opaqueOffset).toBe(0)
 expect(captureView({ parse_state: 'opaque' }).opaqueOffset).toBeUndefined()
 expect(captureBytesProps(message({ message_id: 'f1:1:0', parse_state: 'opaque', opaque_offset: 0 })).opaqueOffset).toBe(0)
})

test('body_ref remains a fallback for generation and prefix length', () => {
 const view = captureView({ parse_state: 'partial', body_ref: { generation: 4096, prefix_len: 4096, placement: 'disk' } })
 expect(view.generation).toBe(4096)
 expect(view.prefixLen).toBe(4096)
 expect(view.bytesLabel).toBe('4,096 bytes captured so far')
 expect(captureBytesProps(message({ message_id: 'f1:1:0', parse_state: 'partial', body_ref: { generation: 4096, prefix_len: 4096 } })).generation).toBe(4096)
})

test('hex windows stay bounded and keep absolute offsets', () => {
 const bytes = new Uint8Array(4096 + 32)
 bytes.fill(0x41)
 bytes[0] = 0
 bytes[1] = 0xff
 const window = hexDumpWindow(bytes, 0, CAPTURE_RENDER_ROWS, 4096)
 expect(window.lines).toHaveLength(CAPTURE_RENDER_ROWS)
 expect(window.totalRows).toBe(Math.ceil(bytes.length / 16))
 expect(window.lines[0]).toStartWith('00001000  00 ff 41')
 expect(window.lines[0]).toContain('..A')
 expect(window.hasNext).toBe(true)
 const next = hexDumpWindow(bytes, CAPTURE_RENDER_ROWS, CAPTURE_RENDER_ROWS, 4096)
 expect(next.hasPrev).toBe(true)
 expect(next.lines[0]).toStartWith('00002000')
 expect(next.hasNext).toBe(false)
})

test('UTF-8 and ASCII are explicit views with replacement characters, never HTML', () => {
 const bytes = new TextEncoder().encode('A\u0000\u20ac')
 expect(captureText(bytes, 'utf8').text).toBe('A\u0000\u20ac')
 expect(captureText(bytes, 'ascii').text).toBe('A····')
 const invalid = new Uint8Array([0x41, 0xff, 0x42])
 expect(captureText(invalid, 'utf8').text).toBe('A\ufffdB')
 const long = new Uint8Array(100).fill(0x61)
 const bounded = captureText(long, 'ascii', 10)
 expect(bounded.text).toBe('a'.repeat(10))
 expect(bounded.truncated).toBe(true)
})

test('body paging is clamped to 256 KiB and reports eof', () => {
 expect(clampCaptureLimit(10_000_000)).toBe(CAPTURE_PAGE_BYTES)
 expect(clampCaptureLimit(0)).toBe(CAPTURE_PAGE_BYTES)
 expect(capturePageRange(-4, undefined)).toEqual({ offset: 0, limit: CAPTURE_PAGE_BYTES, eof: false })
 expect(capturePageRange(0, CAPTURE_PAGE_BYTES)).toEqual({ offset: 0, limit: CAPTURE_PAGE_BYTES, eof: true })
 expect(capturePageRange(0, CAPTURE_PAGE_BYTES + 1).eof).toBe(false)
 expect(nextCaptureOffset(0, 10, 100)).toBe(10)
 expect(nextCaptureOffset(90, 20, 100)).toBe(100)
 expect(nextCaptureOffset(0, 0, undefined)).toBe(0)
})

test('body client builds the exact bounded route with an encoded id and generation', () => {
 expect(captureBodyPath({ messageId: 'f1:1:0', generation: 8192, offset: 0 })).toBe('/traffic/messages/f1%3A1%3A0/body?offset=0&limit=262144&generation=8192')
 expect(captureBodyPath({ messageId: 'a b', offset: -1, limit: 999999 })).toBe('/traffic/messages/a%20b/body?offset=0&limit=262144')
 expect(captureBodyPath({ messageId: 'm', offset: 262144, totalLen: 262145 })).toBe('/traffic/messages/m/body?offset=262144&limit=262144')
})

test('body fetch failures distinguish pending, mismatch, evicted, expired, missing and transport errors', () => {
 expect(bodyFetchFailure(404, 'not_found').state).toBe('notfound')
 // Core's current Task 8 WIP emits `notfound`; a genuine missing message must not be
 // misreported as a missing route. Accept both spellings for compatibility.
 expect(bodyFetchFailure(404, 'notfound').state).toBe('notfound')
 expect(captureErrorCode('notfound')).toBe('notfound')
 expect(captureErrorCode('not_found')).toBe('not_found')
 // A bare 404 without any allowlisted code still means the route is not deployed.
 expect(bodyFetchFailure(404).state).toBe('unavailable')
 expect(bodyFetchFailure(404).text).toContain('route')
 expect(bodyFetchFailure(404, 'notfound').text).not.toContain('route')
 expect(bodyFetchFailure(409).state).toBe('pending')
 expect(bodyFetchFailure(409, 'generation_mismatch').state).toBe('unavailable')
 expect(bodyFetchFailure(410, 'evicted').state).toBe('evicted')
 expect(bodyFetchFailure(410, 'expired').state).toBe('expired')
 expect(bodyFetchFailure(410, 'store_tail_lost').state).toBe('unavailable')
 expect(bodyFetchFailure(410, undefined, 'expired').state).toBe('expired')
 expect(bodyFetchFailure(410, undefined, '', 'evicted').state).toBe('evicted')
 expect(bodyFetchFailure(0).state).toBe('error')
 expect(bodyFetchFailure(500).state).toBe('unavailable')
 expect(new Set([bodyFetchFailure(409).text, bodyFetchFailure(410, 'evicted').text, bodyFetchFailure(0).text]).size).toBe(3)
 expect(captureErrorCode('evicted')).toBe('evicted')
 expect(captureErrorCode('<script>alert(1)</script>')).toBeUndefined()
})

test('message rows keep capture metadata and revisions without collapsing axes', () => {
 const row = message({
  message_id: 'f1:1:0', flow_id: 'f1', direction: 1, revision: 4, parse_state: 'partial',
  generation: 8192, prefix_len: 8192, durable_prefix: 4096, wire_bytes: 8192,
  body_availability: 'available', retention_state: 'retained', reason: 'window_limit',
  entire_parse: false, body_bytes_seen: 7000, has_body_length: true, body_length: 1048576,
  preview_mode: 'snapshot', preview: 'GET / HTTP/1.1', preview_offset: 0, preview_truncated: false,
  fields: { 'http.method': { type: 'string', value: 'GET' } },
 })
 expect(row).toMatchObject({
  revision: 4, parse_state: 'partial', generation: 8192, prefix_len: 8192, durable_prefix: 4096,
  wire_bytes: 8192, body_availability: 'available', retention_state: 'retained', reason: 'window_limit',
  entire_parse: false, body_bytes_seen: 7000, has_body_length: true, body_length: 1048576,
 })
 expect(captureView(row)).toMatchObject({ showBytes: true, stateLabel: 'Partial', bodyState: 'Available', bytesLabel: '8,192 bytes captured' })
 expect(captureBytesProps(row)).toMatchObject({ messageId: 'f1:1:0', generation: 8192, state: 'partial', wireBytes: 8192 })
})

test('message updates merge on message_id + revision and never append per milestone', () => {
 const base = message({ message_id: 'f1:1:0', flow_id: 'f1', direction: 1, stream_sequence: 3, occurred_ms: 10, revision: 1, parse_state: 'started', prefix_len: 100, fields: { a: { type: 'string', value: 'one' } } })
 const update: MessageUpdate = { type: 'message_update', flow_id: 'f1', message_id: 'f1:1:0', revision: 2, state: 'partial', direction: 1, prefix_len: 200, body_bytes_seen: 150, has_body_length: true, body_length: 900, preview_mode: 'delta', preview: 'abc', preview_offset: 100, preview_truncated: false, entire_parse: false }
 const merged = mergeMessages([base], [messageUpdateMessage(update)!])
 expect(merged).toHaveLength(1)
 expect(merged[0]).toMatchObject({ message_id: 'f1:1:0', revision: 2, parse_state: 'partial', prefix_len: 200, stream_sequence: 3, occurred_ms: 10 })
 expect(merged[0]!.fields).toEqual(base.fields)
 // A stale update never regresses the row.
 const stale = mergeMessages(merged, [messageUpdateMessage({ ...update, revision: 1, prefix_len: 50 })!])
 expect(stale[0]).toMatchObject({ revision: 2, prefix_len: 200 })
 // An equal revision keeps display annotations.
 const annotated = { ...base, revision: 2, display_text: 'GET / HTTP/1.1', flag_spans: [[0, 3]] as [number, number][] }
 const equal = mergeCaptureMessage(annotated, messageUpdateMessage({ ...update, revision: 2, prefix_len: 200 })!)
 expect(equal.display_text).toBe('GET / HTTP/1.1')
 expect(equal.flag_spans).toEqual([[0, 3]])
})

test('a pending capture update can create one row and is then updated in place', () => {
 const update: MessageUpdate = { type: 'message_update', flow_id: 'f1', message_id: 'f1:2:0', revision: 1, state: 'started', direction: 2, prefix_len: 0 }
 const rows = applyMessageUpdate([], update)
 expect(rows).toHaveLength(1)
 expect(captureView(rows[0]).stateLabel).toBe('Capturing')
 const next = applyMessageUpdate(rows, { ...update, revision: 2, state: 'pending', prefix_len: 512 })
 expect(next).toHaveLength(1)
 expect(next[0]).toMatchObject({ revision: 2, parse_state: 'pending', prefix_len: 512 })
})

test('message_update frames parse from the WS contract and reject unknown shapes', () => {
 const frame = parseServerFrame(JSON.stringify({ type: 'message_update', generation: 3, flow_id: 'f1', message_id: 'f1:1:0', revision: 7, state: 'partial', direction: 1, prefix_len: 8192, body_bytes_seen: 8192, has_body_length: true, body_length: 1048576, preview_mode: 'delta', preview: 'abc', preview_offset: 4096, preview_truncated: false, entire_parse: false }))
 expect(frame).toMatchObject({ type: 'message_update', generation: 3, flow_id: 'f1', message_id: 'f1:1:0', revision: 7, state: 'partial', prefix_len: 8192, has_body_length: true, entire_parse: false })
 expect(parseServerFrame(JSON.stringify({ type: 'message_update', preview: { html: '<b>x</b>' } }))).toMatchObject({ type: 'message_update', preview: undefined })
 expect(parseServerFrame(JSON.stringify({ type: 'not_a_frame' }))).toBeUndefined()
 const event = eventMessage({ kind: 'message_update', flow_id: 'f1', service_id: 's', message_id: 'f1:1:0', revision: 7, state: 'partial', direction: 1, prefix_len: 8192 })
 expect(event).toMatchObject({ message_id: 'f1:1:0', revision: 7, parse_state: 'partial', prefix_len: 8192 })
})

test('live message_update dispatch scopes to the selected or pending flow and merges in place', () => {
 const base = message({ message_id: 'f1:1:0', flow_id: 'f1', direction: 1, stream_sequence: 1, occurred_ms: 1, revision: 1, parse_state: 'started', prefix_len: 100, fields: { a: { type: 'string', value: 'one' } } })
 const frame = parseServerFrame(JSON.stringify({ type: 'message_update', generation: 3, flow_id: 'f1', message_id: 'f1:1:0', revision: 2, state: 'partial', direction: 1, prefix_len: 8192, body_bytes_seen: 8000, preview_mode: 'delta', preview: 'GET / HTTP/1.1', preview_offset: 100 }))
 expect(frame?.type).toBe('message_update')
 if (frame?.type !== 'message_update') throw new Error('frame did not parse')
 // A milestone for another flow is ignored, not appended.
 expect(receiveMessageUpdate([base], { ...frame, flow_id: 'other' }, 'f1', undefined)).toHaveLength(1)
 expect(receiveMessageUpdate([base], { ...frame, flow_id: 'other' }, 'f1', undefined)[0]!.prefix_len).toBe(100)
 // The selected flow is updated in place at a newer revision.
 const updated = receiveMessageUpdate([base], frame, 'f1', undefined)
 expect(updated).toHaveLength(1)
 expect(updated[0]).toMatchObject({ message_id: 'f1:1:0', revision: 2, parse_state: 'partial', prefix_len: 8192, preview: 'GET / HTTP/1.1', stream_sequence: 1 })
 expect(updated[0]!.fields).toEqual(base.fields)
 // A pending selection receives milestones before its row exists, then keeps one row.
 const pending = receiveMessageUpdate([], frame, undefined, 'f1')
 expect(pending).toHaveLength(1)
 expect(pending[0]).toMatchObject({ message_id: 'f1:1:0', revision: 2 })
 // Stale revisions never regress what is already shown, and do not replace the array.
 const staleRows = receiveMessageUpdate(updated, { ...frame, revision: 1, prefix_len: 50 }, 'f1', undefined)
 expect(staleRows[0]).toMatchObject({ revision: 2, prefix_len: 8192 })
 expect(staleRows).toBe(updated)
 // With no selection at all nothing is accepted.
 expect(receiveMessageUpdate([base], frame, undefined, undefined)).toHaveLength(1)
})

test('captureBytesProps threads every approved counter and completeness indicator into the panel', () => {
 const row = message({
  message_id: 'f1:1:0', flow_id: 'f1', direction: 1, revision: 5, parse_state: 'incomplete',
  generation: 8192, prefix_len: 8192, durable_prefix: 4096, wire_bytes: 8192,
  entity_bytes: 7000, parsed_through: 8192, reparse_count: 3, bytes_reparsed: 24576,
  content_decoded: true, entire_parse: false, entire_parse_supported: false,
  capture_incomplete: true, capture_gap: true, retention_state: 'partial', reason: 'window_limit',
  fields: { 'http.method': { type: 'string', value: 'GET' } },
 })
 const props = captureBytesProps(row)
 expect(props).toMatchObject({
  durablePrefix: 4096, entityBytes: 7000, parsedThrough: 8192, reparseCount: 3,
  bytesReparsed: 24576, contentDecoded: true, entireParseSupported: false,
  captureIncomplete: true, captureGap: true,
 })
 // The component's own props→view transform must surface the same truth.
 const view = captureView(captureBytesViewInput(props))
 expect(view).toMatchObject({
  durablePrefix: 4096, entityBytes: 7000, parsedThrough: 8192, reparseCount: 3,
  bytesReparsed: 24576, contentDecoded: true, entireParseSupported: false,
  captureIncomplete: true, captureGap: true, captureComplete: false,
 })
 // No invented completeness and no false gap/decoded badges.
 const clean = captureView(captureBytesViewInput(captureBytesProps(message({
  message_id: 'f1:1:1', flow_id: 'f1', parse_state: 'final', capture_incomplete: false,
  entire_parse: true, entire_parse_supported: true, content_decoded: false, capture_gap: false,
 }))))
 expect(clean).toMatchObject({ captureComplete: true, captureIncomplete: false, captureGap: false, contentDecoded: false, entireParseSupported: true })
 expect(clean.entireParse).toBe(true)
})

test('live milestone keeps the WS session generation out of the capture body guard', () => {
 const prior = message({
  message_id: 'f1:1:0', flow_id: 'f1', direction: 1, revision: 1, parse_state: 'partial',
  generation: 4096, prefix_len: 4096, body_ref: { generation: 4096, prefix_len: 4096, placement: 'ram' },
 })
 const update: MessageUpdate = {
  type: 'message_update', generation: 7, capture_generation: 65536, flow_id: 'f1',
  message_id: 'f1:1:0', revision: 2, state: 'partial', direction: 1, prefix_len: 65536,
 }
 const merged = receiveMessageUpdate([prior], update, 'f1', undefined)
 expect(merged).toHaveLength(1)
 expect(merged[0]).toMatchObject({ generation: 65536, prefix_len: 65536, revision: 2 })
 expect(merged[0]!.generation).not.toBe(7)
 const props = captureBytesProps(merged[0]!)
 expect(props.generation).toBe(65536)
 const path = captureBodyPath({ messageId: props.messageId, generation: props.generation })
 expect(path).toContain('generation=65536')
 expect(path).not.toContain('generation=7')
})

test('a milestone without capture_generation retains the row generation and never uses the session one', () => {
 const prior = message({
  message_id: 'f1:1:0', flow_id: 'f1', revision: 1, parse_state: 'partial',
  generation: 4096, prefix_len: 4096, body_ref: { generation: 4096, prefix_len: 4096 },
 })
 const legacyUpdate: MessageUpdate = {
  type: 'message_update', generation: 7, flow_id: 'f1', message_id: 'f1:1:0',
  revision: 2, state: 'partial', prefix_len: 8192,
 }
 const merged = receiveMessageUpdate([prior], legacyUpdate, 'f1', undefined)
 // Not the session generation, and not invented from prefix_len.
 expect(merged[0]!.generation).toBe(4096)
 expect(merged[0]).toMatchObject({ prefix_len: 8192, revision: 2 })
 expect(captureBytesProps(merged[0]!).generation).toBe(4096)
 // A brand-new row from a legacy milestone must not invent a capture generation either.
 const created = receiveMessageUpdate([], legacyUpdate, 'f1', undefined)
 expect(created).toHaveLength(1)
 expect(created[0]!.generation).toBeUndefined()
 expect(captureView(created[0]).showBytes).toBe(true)
})

test('parseServerFrame keeps the WS session generation and the capture generation separate', () => {
 const frame = parseServerFrame(JSON.stringify({ type: 'message_update', generation: 7, capture_generation: 65536, flow_id: 'f1', message_id: 'f1:1:0', revision: 2, state: 'partial', prefix_len: 65536 }))
 expect(frame).toMatchObject({ type: 'message_update', generation: 7, capture_generation: 65536 })
 const legacy = parseServerFrame(JSON.stringify({ type: 'message_update', generation: 7, flow_id: 'f1', message_id: 'f1:1:0' }))
 expect(legacy).toMatchObject({ type: 'message_update', generation: 7, capture_generation: undefined })
})

test('a REST capture row keeps its own generation even when it carries a session-like value', () => {
 const row = message({
  message_id: 'f1:1:0', flow_id: 'f1', parse_state: 'final',
  generation: 65536, capture_generation: 65536, prefix_len: 65536, wire_bytes: 65536,
 })
 expect(captureBytesProps(row).generation).toBe(65536)
 expect(captureBodyPath({ messageId: row.message_id, generation: captureBytesProps(row).generation })).toContain('generation=65536')
})

test('conversation counters separate captured messages from decoded fields', () => {
 expect(captureCounters([])).toMatchObject({ captured: 0, fields: 0, label: '0 captured messages · 0 decoded fields' })
 const one = captureCounters([{ fields: { a: {} } }])
 expect(one).toMatchObject({ captured: 1, fields: 1, label: '1 captured message · 1 decoded field' })
 const many = captureCounters([{ fields: { a: {}, b: {} } }, { fields: {} }])
 expect(many.label).toBe('2 captured messages · 2 decoded fields')
})

test('a halted spool renders the capture-halted indicator with rejections and total halted time', () => {
 const capture: CaptureStatus = {
  store_bytes: 1024, store_messages: 2, store_evicted: 0, spool_path_hash: 'a'.repeat(64),
  spool_durable_sequence: 10, spool_acked_floor: 8, spool_degraded: true,
  spool_halted: true, spool_halt_rejections: 1234, spool_resumes: 7,
  spool_degraded_events: 9, spool_halted_ms: 45678, worker_queue_depth: 0,
  reparse_lag: 0, protocol_version: 1,
 }
 const view = captureHaltView(capture)
 expect(view).toMatchObject({ title: 'Capture halted', rejections: '1,234 rejections', haltedFor: '45s' })
 expect(view?.summary).toContain('1,234 capture admissions have been refused')
})

test('the generated contract type carries every halt field the banner reads', () => {
 // Typed as the generated ProxyView so `bun run typecheck` fails if the checked-in
 // OpenAPI stops describing what Core's CaptureStatus serializes.
 const status: ProxyView = {
  active_flows: 0, applied_rules_revision: 1, applied_services_revision: 1, connected: true,
  critical_dropped: 0, critical_spool_bytes: 0, dropped_udp_datagrams: 0, events_received: 0,
  history_dropped: 0, history_per_service_bytes: 0, indexing_dropped: 0,
  last_request_checker_error: '', proxy_epoch_id: 'epoch', rejected_flows: 0,
  request_checker_errors: 0, sample_dropped: 0, service_metrics: [], telemetry_dropped: 0,
  capture: {
   store_bytes: 0, store_messages: 0, store_evicted: 0, spool_path_hash: '', spool_durable_sequence: 0,
   spool_acked_floor: 0, spool_degraded: false, spool_halted: true, spool_halt_rejections: 3,
   spool_resumes: 1, spool_degraded_events: 2, spool_halted_ms: 61_000, worker_queue_depth: 0,
   reparse_lag: 0, protocol_version: 1,
  },
 }
 expect(status.capture?.spool_halted).toBe(true)
 expect(captureHaltView(status.capture)).toMatchObject({ title: 'Capture halted', rejections: '3 rejections', haltedFor: '1m 1s' })
 // A legacy Proxy sends `capture: null`, which is not a halted capture.
 expect(captureHaltView({ ...status, capture: null }.capture)).toBeUndefined()
})

test('a healthy, degraded-only, missing or legacy capture block renders no halted indicator', () => {
 expect(captureHaltView({ spool_halted: false, spool_degraded: true, spool_halt_rejections: 0 })).toBeUndefined()
 expect(captureHaltView({ spool_halted: false, spool_degraded: false })).toBeUndefined()
 expect(captureHaltView(null)).toBeUndefined()
 expect(captureHaltView(undefined)).toBeUndefined()
 // An old wire without the field must not be mistaken for measured health.
 expect(captureHaltView({ store_bytes: 10 })).toBeUndefined()
})

test('a halted spool with missing counters stays honest instead of rendering zero', () => {
 const view = captureHaltView({ spool_halted: true })
 expect(view).toBeDefined()
 expect(view?.rejections).toBeUndefined()
 expect(view?.haltedFor).toBeUndefined()
 expect(view?.summary).not.toContain('0')
 // A zero that the Proxy really measured is shown; absence is not turned into zero.
 expect(captureHaltView({ spool_halted: true, spool_halt_rejections: 0, spool_halted_ms: 0 }))
  .toMatchObject({ rejections: '0 rejections', haltedFor: '0 ms' })
})

test('halted duration is formatted readably', () => {
 expect(formatHaltedDuration(0)).toBe('0 ms')
 expect(formatHaltedDuration(999)).toBe('999 ms')
 expect(formatHaltedDuration(1000)).toBe('1s')
 expect(formatHaltedDuration(45_678)).toBe('45s')
 expect(formatHaltedDuration(90_000)).toBe('1m 30s')
 expect(formatHaltedDuration(3_600_000)).toBe('1h')
 expect(formatHaltedDuration(3_930_000)).toBe('1h 5m')
})
