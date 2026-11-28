import { expect, test } from 'bun:test'
import { flowRows, messageRows, type Flow, type Message } from '../src/features/traffic/traffic'
import {
  loadedTrafficSummary,
  nextSelection,
  pinSelectedFlow,
} from '../src/features/traffic/workspaceState'

// Real `Flow`/`Message` rows, built through the same adapters the page uses.
// Nothing here invents a shape the workspace cannot receive.
function flow(id: string, options: { closed?: boolean; port?: number; occurred?: number } = {}): Flow {
  return flowRows({
    items: [{
      flow_id: id,
      service_id: 'svc-docs',
      transport: 1,
      occurred_ms: options.occurred ?? 1,
      client: { ip: '192.0.2.9', port: options.port ?? 4000 },
      upstream: { ip: '127.0.0.1', port: 8080 },
      ...(options.closed
        ? { closed: { bytes_client_to_server: '10', bytes_server_to_client: '20' } }
        : {}),
    }],
    next_cursor: null,
  })[0]!
}

function message(id: string, direction = 2): Message {
  return messageRows({
    items: [{
      message_id: id,
      direction,
      message_type: 'text',
      protocol_id: 'utf8',
      occurred_ms: 1,
      fields: {},
    }],
    next_cursor: null,
  })[0]!
}

test('loaded summary reports real loaded/open/message counts, not session counters', () => {
  const rows = [flow('a'), flow('b'), flow('c', { closed: true })]
  const messages = [message('m1'), message('m2')]
  expect(loadedTrafficSummary(rows, messages, 'a')).toEqual({
    loadedSessions: 3,
    loadedOpen: 2,
    selectedMessages: 2,
  })
  // A selected flow with no decoded messages yet is a truthful zero.
  expect(loadedTrafficSummary(rows, [], 'a')).toEqual({
    loadedSessions: 3,
    loadedOpen: 2,
    selectedMessages: 0,
  })

  // The zero session counters a fresh socket legitimately reports
  // (`0 open · 0 seen · 0 messages`) are not an input to the summary: the
  // loaded page keeps its own truthful numbers.
  const zeroCounters = { flows_open: 0, flows_seen: 0, messages_seen: 0 }
  const page = Array.from({ length: 100 }, (_, index) => flow(`f${index}`, { closed: index !== 0 }))
  const summary = loadedTrafficSummary(page, [message('m1')], 'f0')
  expect(summary).toEqual({ loadedSessions: 100, loadedOpen: 1, selectedMessages: 1 })
  expect(zeroCounters.flows_seen).toBe(0)
  expect(summary.loadedSessions).not.toBe(zeroCounters.flows_seen)
  expect(summary.loadedOpen).not.toBe(zeroCounters.flows_open)
  expect(summary.selectedMessages).not.toBe(zeroCounters.messages_seen)

  // Header and list are fed the *same* card list, so a selection pinned
  // outside the page is part of the loaded count on both sides. There is no
  // header-only `+1`: the summary counts exactly the cards SessionList renders.
  const pinnedSelected = flow('selected', { closed: true, port: 4555 })
  const cards = pinSelectedFlow(page, pinnedSelected)
  expect(cards).toHaveLength(101)
  expect(loadedTrafficSummary(cards, [message('m1'), message('m2')], 'selected')).toEqual({
    loadedSessions: cards.length,
    loadedOpen: 1,
    selectedMessages: 2,
  })
})

test('an empty workspace or missing selection reports zero and selects nothing', () => {
  expect(loadedTrafficSummary([], [], undefined)).toEqual({
    loadedSessions: 0,
    loadedOpen: 0,
    selectedMessages: 0,
  })
  // Decoded messages without a selection are not attributed to anything.
  expect(loadedTrafficSummary([], [message('m1')], undefined)).toEqual({
    loadedSessions: 0,
    loadedOpen: 0,
    selectedMessages: 0,
  })
  expect(nextSelection([], undefined)).toBeUndefined()
  expect(pinSelectedFlow([], undefined)).toEqual([])
  expect(pinSelectedFlow([], flow('only'))).toHaveLength(1)
})

test('a selected flow survives a 100-row resync that no longer contains it', () => {
  const selected = flow('selected', { closed: true, port: 4555 })
  const resync = Array.from({ length: 100 }, (_, index) => flow(`r${index}`))

  const pinned = pinSelectedFlow(resync, selected)
  expect(pinned).toHaveLength(101)
  expect(pinned[0]).toBe(resync[0])
  expect(pinned[100]).toBe(selected) // the exact known object, not a copy
  expect(pinned.filter(row => row.flow_id === 'selected')).toHaveLength(1)
  expect(pinned.filter(row => row.flow_id === selected.flow_id)).toHaveLength(1)

  // The replaced window has no matching row, so the selection keeps its
  // real metadata instead of being dropped or switched to a neighbour.
  expect(nextSelection(resync, selected)).toBe(selected)
  expect(nextSelection(pinned, selected)).toBe(selected)
})

test('fresher matching metadata wins while a stale selection is replaced', () => {
  const stale = flow('a')
  const fresher = flow('a', { closed: true })
  const next = nextSelection([fresher], stale)
  expect(next).toBe(fresher)
  expect(next?.state).toBe('Closed')

  // The page row wins in the list too; the pinned copy never shadows it.
  const pinned = pinSelectedFlow([fresher], stale)
  expect(pinned).toHaveLength(1)
  expect(pinned[0]).toBe(fresher)
  expect(pinned[0]?.state).toBe('Closed')
})

test('pin deduplicates, keeps the exact known object and stays bounded', () => {
  const first = flow('a')
  const second = flow('b')
  const deduped = pinSelectedFlow([first, second, first], undefined)
  expect(deduped.map(row => row.flow_id)).toEqual(['a', 'b'])
  expect(deduped[0]).toBe(first)

  const full = Array.from({ length: 500 }, (_, index) => flow(`p${index}`))
  const outside = flow('outside')
  const bounded = pinSelectedFlow(full, outside)
  expect(bounded).toHaveLength(500)
  expect(bounded[499]).toBe(outside)
  expect(bounded.filter(row => row.flow_id === 'outside')).toHaveLength(1)
  expect(bounded.slice(0, 499)).toEqual(full.slice(0, 499))

  // A selection already inside a full list is neither re-added nor moved.
  const inside = full[250]!
  const same = pinSelectedFlow(full, inside)
  expect(same).toHaveLength(500)
  expect(same[250]).toBe(inside)

  // Edge limits.
  expect(pinSelectedFlow(full, outside, 0)).toEqual([])
  expect(pinSelectedFlow(full, outside, 1)).toHaveLength(1)
  expect(pinSelectedFlow(full, outside, 1)[0]).toBe(outside)
  expect(pinSelectedFlow(full, undefined, 3)).toHaveLength(3)
  expect(pinSelectedFlow(full, undefined, 600)).toHaveLength(500)

  // Every requested limit is hard-clamped to the global 500 -- oversized and
  // non-finite requests included -- and the pinned selection keeps its exact
  // identity instead of being copied or silently dropped.
  const many = Array.from({ length: 600 }, (_, index) => flow(`m${index}`))
  for (const requested of [600, Infinity, NaN]) {
    const clamped = pinSelectedFlow(many, outside, requested)
    expect(clamped).toHaveLength(500)
    expect(clamped[499]).toBe(outside)
    expect(clamped.filter(row => row.flow_id === 'outside')).toHaveLength(1)
    expect(clamped.slice(0, 499)).toEqual(many.slice(0, 499))
  }
  // A selected row beyond the clamped window is pinned by identity, not
  // replaced with a neighbour or a fresh copy.
  const deepSelected = many[550]!
  const deepPinned = pinSelectedFlow(many, deepSelected, Infinity)
  expect(deepPinned).toHaveLength(500)
  expect(deepPinned[499]).toBe(deepSelected)
  expect(deepPinned.filter(row => row.flow_id === deepSelected.flow_id)).toHaveLength(1)
})

test('a pending search selection never auto-switches the list', () => {
  const rows = [flow('a'), flow('b')]
  expect(nextSelection(rows, undefined, true)).toBeUndefined()
  expect(nextSelection(rows, flow('a'), true)).toBeUndefined()
  expect(nextSelection([], flow('a'), true)).toBeUndefined()
})

test('first-load auto-selection picks the first visible row and is preserved later', () => {
  const rows = [flow('first'), flow('second')]
  expect(nextSelection(rows, undefined)).toBe(rows[0])
  expect(nextSelection([], undefined)).toBeUndefined()

  const chosen = nextSelection(rows, undefined)!
  expect(chosen.flow_id).toBe('first')
  // The auto-selected row then survives a window that no longer holds it.
  expect(nextSelection([rows[1]!], chosen)).toBe(chosen)
})
