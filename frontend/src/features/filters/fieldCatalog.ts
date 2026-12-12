import type { FieldKind, RuleField } from './ruleBuilder'

export interface DecoderFieldSchema { path: string; field_type: string }
export interface FieldService { id: string; protocol_id: string }

/** Built-in schemas only: the WASM decoder activation surface is gone. */
const NATIVE_SCHEMAS: Record<string, DecoderFieldSchema[]> = {
  raw: [{ path: 'raw.bytes', field_type: 'bytes' }],
  utf8: [{ path: 'utf8.text', field_type: 'string' }],
  http: [
    { path: 'http.method', field_type: 'string' },
    { path: 'http.path', field_type: 'string' },
    { path: 'http.user_agent', field_type: 'string' },
    { path: 'http.headers', field_type: 'list' },
    { path: 'http.trailers', field_type: 'list' },
    { path: 'http.body_length', field_type: 'unsigned' },
    { path: 'http.status_code', field_type: 'unsigned' },
    { path: 'http.reason', field_type: 'string' },
    { path: 'http.content_type', field_type: 'string' },
    { path: 'http.body_text', field_type: 'string' },
    { path: 'http.body_preview_truncated', field_type: 'bool' },
  ],
}

const universal: RuleField[] = [
  { value: 'stream.text', label: 'Raw stream window (text)', kind: 'string' },
  { value: 'body.size', label: 'Body/transfer size (live bytes)', kind: 'number' },
  { value: 'transfer.bytes', label: 'Total transferred (this direction)', kind: 'number' },
  { value: 'packet.size', label: 'Read/datagram size (bytes)', kind: 'number' },
  { value: 'body.size_scope', label: 'Body size scope', kind: 'string' },
  { value: 'network.src_ip', label: 'Client IP', kind: 'string' },
  { value: 'network.src_port', label: 'Client port', kind: 'number' },
  { value: 'network.dst_ip', label: 'Server IP', kind: 'string' },
  { value: 'network.dst_port', label: 'Server port', kind: 'number' },
  { value: 'transport.kind', label: 'Transport', kind: 'string' },
  { value: 'direction', label: 'Direction', kind: 'string' },
]
const labels: Record<string, string> = {
  'http.method': 'HTTP method', 'http.path': 'HTTP path', 'http.user_agent': 'HTTP user agent',
  'http.body_text': 'HTTP body (UTF-8)', 'http.body_length': 'HTTP body size (bytes)',
  'utf8.text': 'UTF-8 text', 'raw.bytes': 'Raw bytes (hex)', payload: 'Framed payload (hex)',
}
function kind(fieldType: string): FieldKind | undefined {
  if (fieldType === 'string') return 'string'
  if (fieldType === 'bytes') return 'bytes'
  if (fieldType === 'bool') return 'boolean'
  if (['signed', 'unsigned', 'double', 'int', 'uint', 'number'].includes(fieldType)) return 'number'
  return undefined
}
export function fieldsForService(service: FieldService): RuleField[] {
  const schema = NATIVE_SCHEMAS[service.protocol_id] ?? []
  const decoded = schema.flatMap(field => {
    const fieldKind = kind(field.field_type)
    return fieldKind ? [{ value: field.path, label: labels[field.path] ?? field.path, kind: fieldKind, schemaType: field.field_type }] : []
  })
  const fields = [...universal, ...decoded]
  return [...new Map(fields.map(field => [field.value, field])).values()]
}
