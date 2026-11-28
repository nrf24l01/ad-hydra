import type { Flow, Message } from './traffic'

/**
 * Counters for the traffic workspace's *loaded* scope.
 *
 * These numbers describe what this browser has loaded: the visible session
 * cards (after the blocked/favourite filters) and the decoded messages of the
 * current selection. They are never database-wide totals and never trigger a
 * counting query or an HTTP traffic fallback.
 */
export type LoadedTrafficSummary = {
  /** Session cards currently loaded and visible in the list window. */
  loadedSessions: number
  /** Of those, the ones whose state is `Open`. */
  loadedOpen: number
  /** Decoded messages held for the current selection (0 when nothing is selected). */
  selectedMessages: number
}

export function loadedTrafficSummary(
  rows: readonly Flow[],
  messages: readonly Message[],
  selectedId?: string,
): LoadedTrafficSummary {
  let loadedOpen = 0
  for (const row of rows) if (row.state === 'Open') loadedOpen += 1
  return {
    loadedSessions: rows.length,
    loadedOpen,
    selectedMessages: selectedId ? messages.length : 0,
  }
}

/**
 * Keep the selected session's real metadata in the card list even when its row
 * is outside the current loaded window (page, service scope, filters).
 *
 * Page rows always win over the pinned copy, duplicates are dropped, and the
 * result never exceeds `limit` (500 by default) so the list stays bounded.
 */
export const MAX_PINNED_SESSIONS = 500

/**
 * The one bounded card limit. `600`, `Infinity` and `NaN` all resolve to the
 * list's real cap, so no caller can render more cards than the workspace holds.
 */
export function pinnedLimit(limit: number = MAX_PINNED_SESSIONS): number {
  const requested = Number.isFinite(limit) ? Math.floor(limit) : MAX_PINNED_SESSIONS
  return Math.min(MAX_PINNED_SESSIONS, Math.max(0, requested))
}

/** The page's known scope; a pinned card must still belong to it. */
export type PinScope = {
  /** `null`/undefined means all services. */
  serviceId?: string | null
  showBlocked?: boolean
  favoritesOnly?: boolean
}

/**
 * Reject a pin that contradicts a known service, blocked or favourite filter.
 * Explicit scope changes reset the selection instead of pinning across scopes.
 */
export function pinScopeAllows(flow: Flow | undefined, scope?: PinScope): boolean {
  if (!flow || !scope) return true
  if (scope.serviceId && flow.service_id !== scope.serviceId) return false
  if (scope.showBlocked === false && flow.blocked) return false
  if (scope.favoritesOnly === true && !flow.favorite) return false
  return true
}

export function pinSelectedFlow(
  rows: Flow[],
  selected: Flow | undefined,
  limit: number = MAX_PINNED_SESSIONS,
  scope?: PinScope,
): Flow[] {
  const capped = pinnedLimit(limit)
  if (capped === 0) return []
  const pinned: Flow[] = []
  const seen = new Set<string>()
  for (const row of rows) {
    if (seen.has(row.flow_id)) continue
    seen.add(row.flow_id)
    pinned.push(row)
    if (pinned.length === capped) break
  }
  if (!selected || !pinScopeAllows(selected, scope) || seen.has(selected.flow_id)) return pinned
  if (pinned.length >= capped) pinned[capped - 1] = selected
  else pinned.push(selected)
  return pinned
}

/**
 * Resolve the selection after the list window is replaced (snapshot, resync,
 * page merge).
 *
 * - A real current selection is preserved; a fresher matching row is adopted
 *   when the window still contains it, otherwise the selected metadata stays.
 * - While a search selection is pending, never auto-select a different row.
 * - Only an empty workspace selects the first visible row.
 */
export function nextSelection(visible: Flow[], selected: Flow | undefined, pending = false): Flow | undefined {
  if (pending) return undefined
  if (selected) return visible.find(flow => flow.flow_id === selected.flow_id) ?? selected
  return visible[0]
}
