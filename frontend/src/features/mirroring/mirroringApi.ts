/**
 * HTTP adapter for the diagnostic mirroring API.
 *
 * Routes and payloads are the **actual** Core handlers
 * (`apps/hydra-core/src/modules/mirroring/http.rs` + `dto.rs`), mirrored in
 * `contracts/openapi.yaml`:
 *
 *   GET    /api/v1/mirroring/status
 *   GET    /api/v1/mirroring/destinations
 *   POST   /api/v1/mirroring/destinations
 *   PUT    /api/v1/mirroring/destinations/{id}
 *   DELETE /api/v1/mirroring/destinations/{id}
 *   GET    /api/v1/mirroring/policies
 *   POST   /api/v1/mirroring/policies
 *   PUT    /api/v1/mirroring/policies/{id}
 *   DELETE /api/v1/mirroring/policies/{id}
 *   POST   /api/v1/mirroring/policies/{id}/toggle
 *   POST   /api/v1/mirroring/policies/{id}/raw-approval
 *   GET    /api/v1/mirroring/history?limit=
 *
 * No method pretends success: every response is parsed by `contract.ts` and a
 * missing/incompatible payload raises `MirrorContractError`. A 404/405/501 means
 * the Core build did not publish the route, and the page disables mutations.
 */

import { api, ApiError } from '@/shared/api/client'
import {
  parseDestinationsResponse,
  parseHistoryResponse,
  parseMirrorStatus,
  parsePoliciesResponse,
  parsePolicyView,
  parseDestinationView,
  type DestinationInput,
  type DestinationView,
  type DestinationsResponse,
  type HistoryResponse,
  type MirrorStatusView,
  type PoliciesResponse,
  type PolicyInput,
  type PolicyView,
} from './contract'

export const MIRRORING_ROUTES = {
  status: '/mirroring/status',
  destinations: '/mirroring/destinations',
  destination: (id: string) => `/mirroring/destinations/${encodeURIComponent(id)}`,
  policies: '/mirroring/policies',
  policy: (id: string) => `/mirroring/policies/${encodeURIComponent(id)}`,
  toggle: (id: string) => `/mirroring/policies/${encodeURIComponent(id)}/toggle`,
  rawApproval: (id: string) => `/mirroring/policies/${encodeURIComponent(id)}/raw-approval`,
  history: '/mirroring/history',
  guard: '/system/guard',
} as const

export interface MirroringTransport {
  get(path: string): Promise<unknown>
  post(path: string, body: unknown): Promise<unknown>
  put(path: string, body: unknown): Promise<unknown>
  delete(path: string): Promise<unknown>
}

/** Runtime transport. Uses the console's single JWT/refresh/error client. */
export const httpMirroringTransport: MirroringTransport = {
  get: path => api<unknown>(path),
  post: (path, body) => api<unknown>(path, 'POST', body),
  put: (path, body) => api<unknown>(path, 'PUT', body),
  delete: path => api<unknown>(path, 'DELETE'),
}

export interface MirroringApi {
  getStatus(): Promise<MirrorStatusView>
  listDestinations(): Promise<DestinationsResponse>
  createDestination(input: DestinationInput): Promise<DestinationView>
  updateDestination(id: string, input: DestinationInput): Promise<DestinationView>
  deleteDestination(id: string): Promise<void>
  listPolicies(): Promise<PoliciesResponse>
  createPolicy(input: PolicyInput): Promise<PolicyView>
  updatePolicy(id: string, input: PolicyInput): Promise<PolicyView>
  deletePolicy(id: string): Promise<void>
  togglePolicy(id: string, enabled: boolean, expectedRevision: number): Promise<PolicyView>
  setRawApproval(id: string, approved: boolean): Promise<PolicyView>
  history(limit?: number): Promise<HistoryResponse>
  getGuard(): Promise<unknown>
}

export function createMirroringApi(transport: MirroringTransport): MirroringApi {
  return {
    async getStatus() {
      return parseMirrorStatus(await transport.get(MIRRORING_ROUTES.status))
    },
    async listDestinations() {
      return parseDestinationsResponse(await transport.get(MIRRORING_ROUTES.destinations))
    },
    async createDestination(input) {
      return parseDestinationView(await transport.post(MIRRORING_ROUTES.destinations, input))
    },
    async updateDestination(id, input) {
      return parseDestinationView(await transport.put(MIRRORING_ROUTES.destination(id), input))
    },
    async deleteDestination(id) {
      await transport.delete(MIRRORING_ROUTES.destination(id))
    },
    async listPolicies() {
      return parsePoliciesResponse(await transport.get(MIRRORING_ROUTES.policies))
    },
    async createPolicy(input) {
      return parsePolicyView(await transport.post(MIRRORING_ROUTES.policies, input))
    },
    async updatePolicy(id, input) {
      return parsePolicyView(await transport.put(MIRRORING_ROUTES.policy(id), input))
    },
    async deletePolicy(id) {
      await transport.delete(MIRRORING_ROUTES.policy(id))
    },
    async togglePolicy(id, enabled, expectedRevision) {
      return parsePolicyView(await transport.post(MIRRORING_ROUTES.toggle(id), { enabled, expected_revision: expectedRevision }))
    },
    async setRawApproval(id, approved) {
      return parsePolicyView(await transport.post(MIRRORING_ROUTES.rawApproval(id), { approved }))
    },
    async history(limit) {
      const query = limit === undefined ? '' : `?limit=${encodeURIComponent(String(limit))}`
      return parseHistoryResponse(await transport.get(`${MIRRORING_ROUTES.history}${query}`))
    },
    async getGuard() {
      return transport.get(MIRRORING_ROUTES.guard)
    },
  }
}

/** A 404/405/501 means the Core build has not published the route yet. */
export function isMirroringUnavailable(error: unknown): boolean {
  return error instanceof ApiError && [404, 405, 501].includes(error.status)
}
