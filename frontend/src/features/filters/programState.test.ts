import { expect, test } from 'bun:test'
import { saveDraft, type Draft } from './programState'

const value = {
  filter_type: 'python', service_id: 'svc', backend: 'userspace', name: 'example',
  enabled: true, mode: 'enforce', priority: 1, expression: {}, action: { type: 'drop_packet' }, description: '',
}

test('validation failure leaves a disabled draft and retry reuses its id', async () => {
  const draft: Draft = { source: 'invalid', expected_sha256: '' }
  const calls: unknown[] = []
  const send = async (path: string, method: string, body: unknown) => {
    calls.push([path, method, body])
    if (method === 'POST') return { filter_id: 'new', rules: { revision: 4 } }
    if (method === 'PUT' && draft.source === 'invalid') throw new Error('no_handler')
    return { applied: true, sha256: 'saved' }
  }
  await expect(saveDraft(send, value, 3, undefined, draft)).rejects.toThrow('no_handler')
  expect(calls).toEqual([
    ['/filters', 'POST', { ...value, enabled: false, expected_revision: 3 }],
    ['/filters/new/program', 'PUT', { source: 'invalid', expected_sha256: '' }],
  ])
  draft.source = 'def raw_filter(p): return "accept"'
  await saveDraft(send, value, 4, undefined, draft)
  expect(calls.slice(2)).toEqual([
    ['/filters/new/program', 'PUT', { source: draft.source, expected_sha256: '' }],
    ['/filters/new', 'PATCH', { ...value, expected_revision: 4 }],
  ])
})

test('regex saves do not send a Python program', async () => {
  const paths: string[] = []
  await saveDraft(async path => { paths.push(path); return {} }, { ...value, filter_type: 'regex' }, 5, 'existing')
  expect(paths).toEqual(['/filters/existing'])
})

test('pending program installation never enables a new rule', async () => {
  const methods: string[] = []
  const draft: Draft = { source: 'test', expected_sha256: '' }
  await expect(saveDraft(async (_, method) => {
    methods.push(method)
    return method === 'POST' ? { filter_id: 'draft', rules: { revision: 4 } } : { applied: false, sha256: 'saved' }
  }, value, 3, undefined, draft)).rejects.toThrow('pending')
  expect(methods).toEqual(['POST', 'PUT'])
  expect(draft.expected_sha256).toBe('saved')
})
