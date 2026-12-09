/**
 * Mirror policy save/approval workflow.
 *
 * Core's actual behaviour (`apps/hydra-core/src/modules/mirroring/service.rs`):
 *
 * * `persist_policy` stores a policy whose only defect is a missing audited
 *   raw-content approval as **pending approval** — visible to the operator,
 *   `raw_content_approved = false`, `applied_revision = null`, and excluded from
 *   the Guard snapshot. Every other validation error is still a hard rejection.
 * * `MirrorPolicy::revise` clears `raw_content_approved` whenever the redaction,
 *   capture level, selection or destination changes. A name-only or enabled-only
 *   edit preserves it.
 * * The dedicated `POST /mirroring/policies/{id}/raw-approval` route records the
 *   approval (and bumps `desired_revision`).
 *
 * So the correct client sequence is: **persist the desired spec first**, then —
 * only if the operator explicitly consented — request the separate approval.
 * Approving before the exposure is stored cannot work, because the later update
 * clears the approval again.
 */

import type { PolicyInput, PolicyView } from './contract'
import { needsRawApproval, pendingRawApproval } from './contract'

/** The subset of `MirroringApi` the workflow needs (keeps it unit-testable). */
export interface PolicyWriteApi {
  createPolicy(input: PolicyInput): Promise<PolicyView>
  updatePolicy(id: string, input: PolicyInput): Promise<PolicyView>
  setRawApproval(id: string, approved: boolean): Promise<PolicyView>
}

export type ApprovalOutcome = 'not_needed' | 'approved' | 'pending' | 'failed'

export interface PolicySaveResult {
  /** The persisted policy (pending when approval did not complete). */
  saved: PolicyView
  approval: ApprovalOutcome
  /** Present only when `approval === 'failed'`. */
  approvalError?: string
}

function message(cause: unknown): string {
  if (cause instanceof Error) return cause.message
  return 'Raw approval request failed'
}

/**
 * Persist `input` and, when the operator consented and the stored policy still
 * needs approval, request the dedicated audited approval.
 *
 * Approval failure never claims success and never enables raw exposure: the
 * saved pending policy is returned with the error so the UI can keep it visible
 * and let the operator retry from the policy row.
 */
export async function savePolicyWithApproval(
  api: PolicyWriteApi,
  editing: PolicyView | undefined,
  input: PolicyInput,
  consentToApprove: boolean,
): Promise<PolicySaveResult> {
  const saved = editing
    ? await api.updatePolicy(editing.id, { ...input, expected_revision: editing.desired_revision })
    : await api.createPolicy({ ...input, expected_revision: 0 })

  // Already approved (e.g. a name-only edit) or no approval required at all.
  if (!needsRawApproval(saved) || saved.raw_content_approved) {
    return { saved, approval: 'not_needed' }
  }
  // Stored but pending: the operator did not explicitly consent to approve now.
  if (!consentToApprove) {
    return { saved, approval: 'pending' }
  }
  try {
    const approved = await api.setRawApproval(saved.id, true)
    return { saved: approved, approval: 'approved' }
  } catch (cause) {
    return { saved, approval: 'failed', approvalError: message(cause) }
  }
}

/** Request the dedicated audited approval for an existing pending policy. */
export async function approveRawPolicy(api: Pick<PolicyWriteApi, 'setRawApproval'>, policy: PolicyView): Promise<PolicyView> {
  return api.setRawApproval(policy.id, true)
}

/**
 * Revoke the stored approval. Core returns the policy to `pending approval`
 * (`applied_revision = null`), so the caller must refresh from the response.
 */
export async function revokeRawPolicy(api: Pick<PolicyWriteApi, 'setRawApproval'>, policy: PolicyView): Promise<PolicyView> {
  return api.setRawApproval(policy.id, false)
}

/** True when the row should offer an approval action. */
export function canApproveRaw(policy: PolicyView): boolean {
  return pendingRawApproval(policy)
}

/** True when the row should offer a revoke action. */
export function canRevokeRaw(policy: PolicyView): boolean {
  return policy.raw_content_approved && needsRawApproval(policy)
}

export interface SaveNotice {
  text: string
  tone: 'success' | 'warning'
}

/**
 * Truthful operator-facing message for a completed save. `failed` is a warning,
 * never a success, and never implies the raw policy is applied.
 */
export function saveNotice(result: PolicySaveResult, created: boolean): SaveNotice {
  switch (result.approval) {
    case 'approved':
      return {
        text: `${created ? 'Policy created' : 'Policy saved'} and raw exposure approved. The data plane applies it on the next reconcile.`,
        tone: 'success',
      }
    case 'pending':
      return {
        text: `${created ? 'Policy created' : 'Policy saved'} as pending raw approval. It is stored but not applied until you approve raw capture.`,
        tone: 'warning',
      }
    case 'failed':
      return {
        text: `${created ? 'Policy created' : 'Policy saved'}, but raw approval failed: ${result.approvalError ?? 'unknown error'}. It remains pending and is not applied; retry approval from the policy row.`,
        tone: 'warning',
      }
    default:
      return {
        text: created
          ? `Policy created${result.saved.enabled ? '' : ' and left disabled'}. The data plane applies it on the next reconcile.`
          : 'Policy saved. The data plane applies the new revision on the next reconcile.',
        tone: 'success',
      }
  }
}
