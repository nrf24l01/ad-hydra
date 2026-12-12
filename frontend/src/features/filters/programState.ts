import type { FilterInput, ProgramInput, ProgramReceipt } from '@/generated/contracts'

export type Draft = ProgramInput & { filterId?: string }
type Send = (path: string, method: string, body: unknown) => Promise<unknown>
export const starter = `from hydra_filters import ACCEPT, DROP, RawPacket

def raw_filter(packet: RawPacket):
    if packet.is_input and b"test-marker" in packet.data:
        return DROP
    return ACCEPT
`

export function programError(source: string) {
  if (!source.trim()) return 'Enter a Python program.'
  if (new TextEncoder().encode(source).length > 65536) return 'Program exceeds 64 KiB.'
  return ''
}

export async function saveDraft(send: Send, value: Omit<FilterInput, 'expected_revision'>,
  revision: number, existing?: string, draft?: Draft) {
  let id = existing
  if (value.filter_type === 'python') {
    if (!draft || programError(draft.source)) throw new Error(programError(draft?.source ?? ''))
    id ??= draft.filterId
    // Reserve the ID with a disabled rule. Never let a missing program
    // trigger fail-closed enforcement while the operator corrects an error.
    if (!id) {
      const created = await send('/filters', 'POST', { ...value, enabled: false, expected_revision: revision })
      if (!created || typeof created !== 'object' || !('filter_id' in created) || typeof created.filter_id !== 'string') {
        throw new Error('Missing filter ID. Refresh the filter list.')
      }
      id = draft.filterId = created.filter_id
      if (!('rules' in created) || !created.rules || typeof created.rules !== 'object' ||
          !('revision' in created.rules) || typeof created.rules.revision !== 'number') throw new Error('Missing filter revision.')
      revision = created.rules.revision
    }
    const body: ProgramInput = { source: draft.source, expected_sha256: draft.expected_sha256 }
    const result = await send(`/filters/${encodeURIComponent(id)}/program`, 'PUT', body)
    if (!isReceipt(result)) throw new Error('Guard did not confirm the program.')
    draft.expected_sha256 = result.sha256
    if (!result.applied) throw new Error('Program saved, Guard installation pending. Retry before enabling.')
  }
  await send(id ? `/filters/${encodeURIComponent(id)}` : '/filters', id ? 'PATCH' : 'POST',
    { ...value, expected_revision: revision })
}

function isReceipt(value: unknown): value is ProgramReceipt {
  return !!value && typeof value === 'object' && 'applied' in value && typeof value.applied === 'boolean'
    && 'sha256' in value && typeof value.sha256 === 'string'
}
