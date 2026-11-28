# Traffic workspace

In **Services**, click a service's **Color** button. Choose one of twelve named presets, enter a custom `#RRGGBB` color, or reset to the automatic palette. Save applies to all users and survives restarts. It does not reconnect clients or change relay configuration. The service dropdown and stream-card stripe use the same color. Unconfigured services use distinct presets until all twelve have been used; you can deliberately reuse a configured color.

In **Traffic**, the checkbox inside each stream card selects that stream for filter creation. Clicking the rest of the card opens its conversation. Selection remains limited to fifty streams from one service.

On desktop, drag the divider between cards and the conversation. You can also focus the divider and use the arrow keys. **Expand traffic** fills the browser window and preserves the current card-column width. **Exit expanded view** or Escape returns to the regular layout. Live delivery, the selected session and filter selections continue across expansion.

Below 768px window width, the list sits above the conversation. When the conversation pane itself is at least 768px wide, client blocks align left and server blocks align right; narrower panes use the full available width. Blocks retain their chronological order and direction labels in decoded, saved UTF-8 and saved hex views.

**Flags**, **Submissions**, **Submission attempts** and Farm **Run history** start collapsed. Click a heading to open its list, pagination and controls. Closing a history stops its background list polling. Starting a Farm run opens its history automatically.

Service colors are saved in Core's SQLite database and are included in database backups. The networking configuration export does not contain this presentation setting. The public color API is documented in Swagger: `PUT /api/v1/services/{id}/color`, with `{"color":"#66d9e8"}` or `{"color":null}` to reset. No internal Proxy protocol changes are required.

## Search and live byte workspace

**Search all traffic** opens the retained-text panel. Enter at least two characters; input is debounced, literal and case-insensitive. Scope selects messages, flows or both, and the service selector defaults to all services. Results show service, time, direction, protocol, snippet and a flag badge when the flow has a retained finding. A result can open a flow that is outside the current list page. The panel states when coverage is partial and does not claim that a partial scan is complete.

The selected stream's **Captured bytes** view uses the same WebSocket. For an open stream it shows a bounded live tail per direction (64 KiB / 1,024 chunks) and labels it as partial; evicted head bytes produce a visible gap marker. For a closed stream the server sends the persisted history with `active=false`, so no HTTP poll and no 409 alert is involved. The list keeps at most 500 sessions and merges snapshots/events by flow ID without forcing scroll.

### Partial history failures

Core emits one generic `message` on every WebSocket `error` frame, so the `code` field, not the text, names the failing phase. `frontend/src/features/traffic/historyErrors.ts` maps exactly four retained-capture codes to the **Captured bytes** state; every other code, including `flow_unavailable`, stays a real error:

| `code` | Meaning | UI |
|---|---|---|
| `history_pending` | Core's bounded poll budget is spent; the Proxy is still saving the flow's history and Core stops polling | Terminal **Captured bytes not yet persisted** notice with manual **Refresh to try again** |
| `history_unavailable` | Active or closed history read failed, timed out or is unsupported | Terminal **Captured bytes unavailable** notice |
| `active_bytes_unavailable` | Active retained tail not served (no selection/socket, or Proxy reports the read unsupported) | Terminal **Captured bytes unavailable for this session** notice |
| `flow_not_found` | Closed history read returned NotFound (emitted only by the history path; flow metadata uses `flow_unavailable`) | Terminal **No retained capture is stored for this session** notice |
| `flow_unavailable` | Flow *metadata* read failed | Metadata-unavailable notice with retry |

`history_pending` is terminal, not a retry loop: Core emits it only after `HISTORY_RETRIES` and sets `history_done`, so the workspace marks the capture unavailable and offers **Refresh to try again** instead of staying in a loading state. An interim `active_bytes` snapshot with `pending=true` still counts as loading, because Core really is polling then.

These notices never claim packet, capture or byte loss. A failed history read is not evidence that bytes were dropped, and eviction is only ever reported by an actual snapshot gap marker. The notice carries the frame's `request_id` so the failure can be traced in Core logs; flow metadata and already loaded decoded messages stay visible, and the flow is never marked missing.

### Counter scope

The primary status line is exactly `Live · N sessions loaded` and, while a session is selected, `· M decoded messages in selection`. Raw session-window counters are never primary text: they live in the status element's accessible title/description, which state that they count events since this connection subscribed (not retained or global totals) and that the message count covers the selected session's loaded messages only.

| Number | Scope | Element |
|---|---|---|
| `Live` / `Reconnecting live traffic…` / `Connecting live traffic…` | Live connection state | `#traffic-live-status` text node |
| `N sessions loaded` | The **one** loaded scope: the exact bounded card collection rendered by the session list, including a pinned selected session when it is outside the list window (max 500) | `#traffic-loaded-count` |
| `N decoded messages in selection` | Decoded messages held for the current selected flow only; shown only while a flow is selected | `#traffic-selection-message-count` |
| `session window: N open · N seen · N messages` | Events counted by the live connection since it subscribed; resets when the query/scope changes. Rendered only in the status title and the screen-reader description (`#traffic-live-scope`) | `#traffic-live-status` `title` + `aria-describedby` |

There is a single loaded scope. The header count and the list header both derive from `cards`, the bounded collection passed to `SessionList` (`pinSelectedFlow` then `loadedTrafficSummary` in `frontend/src/features/traffic/workspaceState.ts`), so two different numbers can never both be labelled "sessions loaded". These counts never issue a counting query or fall back to HTTP traffic. A fresh socket's `0 open · 0 messages` counters are never presented as the loaded numbers.

`pinSelectedFlow` clamps its limit to 500 for every input — `600`, `Infinity` and `NaN` all resolve to 500 — and refuses to pin a selected flow that contradicts a known service, blocked-visibility or favourites filter (`PinScope`), so a pinned card can never smuggle a row past the page's own scope.

### Selection invariant

A real selection survives list-window replacement. Snapshots, resyncs, page merges and flow events may reorder or replace rows, but they never clear the selected flow, its metadata or its loaded messages; a fresher matching row is adopted when the window still contains it (`nextSelection`). If the selected flow is outside the loaded window, its exact metadata is pinned into the card list for one bounded slot, with page rows winning duplicates and the list never exceeding 500 (`pinSelectedFlow`); missing-flow metadata is never fabricated. Matching live events update the selected flow's metadata even when its row is outside the page.

Selection is cleared only by an explicit user scope change — service, blocked-visibility or favourite filter, or query submit — or when the operator picks another session. **Refresh** with an unchanged scope is not a scope change: it re-subscribes, keeps the chosen session, its decoded messages, its captured history and its server-side selection. This matches Core, whose `subscribe` snapshot preserves `session.selected` and clears it only on an explicit `select` with a null flow; the page therefore re-sends the select frame on refresh so the UI is never pinned while the server is deselected, and deselects on every real scope change. The scope that produced the current subscription is seeded by the `onMounted` subscription, so the first Refresh is never mistaken for a scope change. While a search result is pending its metadata over the live connection, the workspace never auto-selects a different row.
