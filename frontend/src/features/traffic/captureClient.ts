import { apiBytes } from '@/shared/api/client'
import { CAPTURE_PAGE_BYTES, capturePageRange } from './capture'

/**
 * Typed client for Task 8's bounded body route.
 *
 * `GET /api/v1/traffic/messages/{id}/body?offset=&limit=&generation=` returns
 * `application/octet-stream` plus `X-Hydra-Total-Len`, `X-Hydra-Generation` and
 * `X-Hydra-Eof`. Auth, refresh, trace references and JSON error mapping stay in the
 * shared API client; this module only owns the route shape and response types.
 */
export interface CaptureBodyRequest {
  messageId: string
  generation?: number
  offset?: number
  limit?: number
  totalLen?: number
  signal?: AbortSignal
}

export interface CaptureBodyPage {
  data: Uint8Array
  offset: number
  totalLen?: number
  generation?: number
  eof: boolean
  requestId?: string
}

/** Build the exact route, clamped to the documented 256 KiB request bound. */
export function captureBodyPath(request: Pick<CaptureBodyRequest, 'messageId' | 'generation' | 'offset' | 'limit' | 'totalLen'>): string {
  const range = capturePageRange(request.offset ?? 0, request.totalLen, request.limit ?? CAPTURE_PAGE_BYTES)
  const parameters = new URLSearchParams({ offset: String(range.offset), limit: String(range.limit) })
  if (request.generation !== undefined) parameters.set('generation', String(request.generation))
  return `/traffic/messages/${encodeURIComponent(request.messageId)}/body?${parameters.toString()}`
}

/** Fetch one bounded page. Callers must ignore results after their own cancellation token. */
export async function fetchCaptureBody(request: CaptureBodyRequest): Promise<CaptureBodyPage> {
  const range = capturePageRange(request.offset ?? 0, request.totalLen, request.limit ?? CAPTURE_PAGE_BYTES)
  const path = captureBodyPath({ ...request, offset: range.offset, limit: range.limit })
  const response = await apiBytes(path, { signal: request.signal })
  return {
    data: response.data,
    offset: range.offset,
    totalLen: response.totalLen,
    generation: response.generation,
    eof: response.eof ?? response.data.length === 0,
    requestId: response.requestId,
  }
}
