import { expect, test } from 'bun:test'
import { fieldsForService } from './fieldCatalog'

test('lists universal and built-in decoder scalar fields with native types', () => {
  const fields = fieldsForService({ id: 'svc', protocol_id: 'http' })
  expect(fields.map(field => field.value)).toContain('http.method')
  expect(fields.find(field => field.value === 'http.body_length')?.kind).toBe('number')
  expect(fields.map(field => field.value)).toContain('body.size')
  expect(fields.map(field => field.value)).toContain('network.src_ip')
})

test('uses built-in raw, UTF-8 and HTTP schemas only', () => {
  expect(fieldsForService({ id: 'raw-service', protocol_id: 'raw' }).map(field => field.value)).toContain('raw.bytes')
  expect(fieldsForService({ id: 'text-service', protocol_id: 'utf8' }).map(field => field.value)).toContain('utf8.text')
  expect(fieldsForService({ id: 'http-service', protocol_id: 'http' }).map(field => field.value)).toContain('http.path')
  // An unknown profile still offers the universal fields, but no decoded ones.
  expect(fieldsForService({ id: 'unknown', protocol_id: 'custom-wasm' }).map(field => field.value)).not.toContain('http.method')
})
