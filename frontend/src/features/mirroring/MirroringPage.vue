<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Switch } from '@/components/ui/switch'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import DataTable from '@/components/DataTable.vue'
import { api, ApiError, errorMessage } from '@/shared/api/client'
import { guardStatusDetail, guardStatusLabel, parseGuardCapability, type GuardCapability } from '@/shared/guard'
import {
  captureLevelLabel,
  directionLabel,
  formatCount,
  formatDuration,
  formatTimestamp,
  pendingRawApproval,
  policyStatusView,
  redactionLabel,
  transportLabel,
  type DestinationInput,
  type DestinationView,
  type HistoryEntry,
  type PolicyInput,
  type PolicyView,
} from './contract'
import {
  approveRawPolicy,
  canApproveRaw,
  canRevokeRaw,
  revokeRawPolicy,
  saveNotice,
  savePolicyWithApproval,
} from './mirroringWorkflow'
import { createMirroringApi, httpMirroringTransport, isMirroringUnavailable } from './mirroringApi'
import MirrorPolicyForm from './MirrorPolicyForm.vue'
import MirrorDestinationForm from './MirrorDestinationForm.vue'

interface ServiceRow {
  id: string
  name?: string | null
}

const client = createMirroringApi(httpMirroringTransport)

const policies = ref<PolicyView[]>([])
const destinations = ref<DestinationView[]>([])
const services = ref<ServiceRow[]>([])
const history = ref<HistoryEntry[]>([])
const guard = ref<GuardCapability>()
const desiredRevision = ref(0)
const appliedRevision = ref(0)
const hasEnabledPolicy = ref(false)
const loading = ref(false)
const loaded = ref(false)
const busyPolicy = ref<string>()
const busyDestination = ref<string>()
const error = ref('')
const notice = ref('')
const warning = ref(false)
const unavailable = ref(false)
const policyOpen = ref(false)
const policyEditing = ref<PolicyView>()
const destinationOpen = ref(false)
const destinationEditing = ref<DestinationView>()
let disposed = false
let refreshTimer: ReturnType<typeof setInterval> | undefined
let refreshBusy = false

const sourceServices = computed(() => services.value.map(service => ({ id: service.id, name: service.name?.trim() || service.id })))
const disabledReason = computed(() =>
  unavailable.value
    ? 'The Core build did not publish the mirroring API. Mutations are disabled until it does; this page never submits to a guessed route.'
    : '',
)

function destinationName(id: string): string {
  return destinations.value.find(destination => destination.id === id)?.name ?? id
}

function serviceNames(ids: string[]): string {
  return ids.map(id => services.value.find(service => service.id === id)?.name?.trim() || id).join(', ')
}

function destinationTarget(destination: DestinationView): string {
  return destination.target_id
}

async function loadGuard() {
  try {
    guard.value = parseGuardCapability(await client.getGuard())
  } catch {
    guard.value = undefined
  }
}

async function load() {
  if (loading.value) return
  loading.value = true
  error.value = ''
  try {
    const status = await client.getStatus()
    if (disposed) return
    policies.value = status.policies
    destinations.value = status.destinations
    desiredRevision.value = status.desired_revision
    appliedRevision.value = status.applied_revision
    hasEnabledPolicy.value = status.has_enabled_policy
    services.value = (await api<{ items: ServiceRow[] }>('/services').catch(() => ({ items: [] as ServiceRow[] }))).items
    history.value = (await client.history(50).catch(() => ({ entries: [] as HistoryEntry[] }))).entries
    loaded.value = true
    unavailable.value = false
  } catch (cause) {
    if (disposed) return
    if (isMirroringUnavailable(cause)) {
      unavailable.value = true
      error.value = ''
    } else {
      error.value = errorMessage(cause)
    }
  } finally {
    if (!disposed) loading.value = false
  }
}

/** Refresh revisions/status only; keep the current tables when the request fails. */
async function refresh() {
  if (refreshBusy || unavailable.value || !loaded.value) return
  refreshBusy = true
  try {
    const status = await client.getStatus()
    if (disposed) return
    policies.value = status.policies
    destinations.value = status.destinations
    desiredRevision.value = status.desired_revision
    appliedRevision.value = status.applied_revision
    hasEnabledPolicy.value = status.has_enabled_policy
    history.value = (await client.history(50).catch(() => ({ entries: history.value }))).entries
  } catch {
    // Keep the last known values; a transient failure is not rendered as zero.
  } finally {
    refreshBusy = false
  }
}

async function conflictRefresh(cause: unknown): Promise<boolean> {
  if (!(cause instanceof ApiError) || cause.status !== 409) return false
  await load()
  notice.value = `Mirroring configuration changed on the server. The list was refreshed; review your draft before saving again.`
  return true
}

function openPolicy(policy?: PolicyView) {
  policyEditing.value = policy
  policyOpen.value = true
}

function openDestination(destination?: DestinationView) {
  destinationEditing.value = destination
  destinationOpen.value = true
}

async function savePolicy(input: PolicyInput, acknowledgeRaw: boolean) {
  const editing = policyEditing.value
  busyPolicy.value = editing?.id ?? 'new'
  error.value = ''
  try {
    // Persist the desired spec first; Core stores a raw-exposure policy as pending and
    // only the dedicated approval route activates it. Approval failure keeps the saved
    // pending policy visible instead of claiming success.
    const result = await savePolicyWithApproval(client, editing, input, acknowledgeRaw)
    policyOpen.value = false
    const outcome = saveNotice(result, editing === undefined)
    notice.value = outcome.text
    warning.value = outcome.tone === 'warning'
    await load()
  } catch (cause) {
    if (!(await conflictRefresh(cause))) error.value = errorMessage(cause)
  } finally {
    busyPolicy.value = undefined
  }
}

async function approvePolicy(policy: PolicyView) {
  busyPolicy.value = policy.id
  error.value = ''
  try {
    await approveRawPolicy(client, policy)
    notice.value = `Raw exposure approved for “${policy.name}”. The data plane applies it on the next reconcile.`
    warning.value = false
    await load()
  } catch (cause) {
    // The policy stays pending and unapplied; this is not a success.
    const conflicted = await conflictRefresh(cause)
    error.value = conflicted
      ? 'The policy changed while approval was requested. The list was refreshed and the policy stays pending; retry approval.'
      : `Raw approval failed: ${errorMessage(cause)}. The policy remains pending and is not applied.`
  } finally {
    busyPolicy.value = undefined
  }
}

async function revokePolicy(policy: PolicyView) {
  if (!window.confirm(`Revoke raw-content approval for “${policy.name}”? It returns to pending and stops being applied.`)) return
  busyPolicy.value = policy.id
  error.value = ''
  try {
    await revokeRawPolicy(client, policy)
    notice.value = `Raw approval revoked for “${policy.name}”. The policy is pending again and is not applied.`
    warning.value = true
    await load()
  } catch (cause) {
    if (!(await conflictRefresh(cause))) error.value = errorMessage(cause)
  } finally {
    busyPolicy.value = undefined
  }
}

async function togglePolicy(policy: PolicyView, enabled: boolean) {
  busyPolicy.value = policy.id
  error.value = ''
  try {
    await client.togglePolicy(policy.id, enabled, policy.desired_revision)
    notice.value = enabled
      ? 'Mirroring enabled. Only diagnostic copies are affected; the service and filters are unchanged.'
      : 'Mirroring disabled. No new copies start without restarting the data plane.'
    await load()
  } catch (cause) {
    if (!(await conflictRefresh(cause))) error.value = errorMessage(cause)
  } finally {
    busyPolicy.value = undefined
  }
}

async function deletePolicy(policy: PolicyView) {
  if (!window.confirm(`Delete mirror policy “${policy.name}”? The original service is unaffected.`)) return
  busyPolicy.value = policy.id
  error.value = ''
  try {
    await client.deletePolicy(policy.id)
    notice.value = 'Mirror policy deleted.'
    await load()
  } catch (cause) {
    if (!(await conflictRefresh(cause))) error.value = errorMessage(cause)
  } finally {
    busyPolicy.value = undefined
  }
}

async function saveDestination(input: DestinationInput) {
  const editing = destinationEditing.value
  busyDestination.value = editing?.id ?? 'new'
  error.value = ''
  try {
    if (editing) await client.updateDestination(editing.id, input)
    else await client.createDestination(input)
    destinationOpen.value = false
    notice.value = editing ? 'Destination saved.' : 'Destination created.'
    await load()
  } catch (cause) {
    // A destination 409 is "still referenced/in use" (or a concurrent change); refresh and keep
    // the server message visible rather than hiding it behind a generic notice.
    if (cause instanceof ApiError && cause.status === 409) await load()
    error.value = errorMessage(cause)
  } finally {
    busyDestination.value = undefined
  }
}

async function deleteDestination(destination: DestinationView) {
  if (!window.confirm(`Delete destination “${destination.name}”? A policy that still references it blocks deletion.`)) return
  busyDestination.value = destination.id
  error.value = ''
  try {
    await client.deleteDestination(destination.id)
    notice.value = 'Destination deleted.'
    await load()
  } catch (cause) {
    // A destination 409 is "still referenced/in use" (or a concurrent change); refresh and keep
    // the server message visible rather than hiding it behind a generic notice.
    if (cause instanceof ApiError && cause.status === 409) await load()
    error.value = errorMessage(cause)
  } finally {
    busyDestination.value = undefined
  }
}

const policyColumns = [
  { key: 'name', label: 'Policy' },
  { key: 'enabled', label: 'ON/OFF' },
  { key: 'revision', label: 'Revision' },
  { key: 'destination', label: 'Destination' },
  { key: 'exposure', label: 'Capture / payload' },
  { key: 'attribution', label: 'Created / edited' },
  { key: 'actions', label: 'Actions' },
]

const destinationColumns = [
  { key: 'name', label: 'Destination' },
  { key: 'kind', label: 'Kind' },
  { key: 'target', label: 'Identity / archive' },
  { key: 'enabled', label: 'Enabled' },
  { key: 'attribution', label: 'Owner' },
  { key: 'actions', label: 'Actions' },
]

onMounted(() => {
  void loadGuard()
  void load()
  refreshTimer = setInterval(() => {
    if (!document.hidden) void refresh()
  }, 5000)
})
onBeforeUnmount(() => {
  disposed = true
  if (refreshTimer !== undefined) clearInterval(refreshTimer)
})
</script>

<template>
  <section class="space-y-5" data-mirroring-page>
    <header class="space-y-1">
      <h1 class="text-2xl font-semibold">Mirroring</h1>
      <p class="text-sm text-muted-foreground">
        Diagnostic copies of selected service traffic to an approved collector or managed archive.
        This is <strong>not</strong> the historical “TCP mirroring” forwarding action, not flag
        substitution and not a filter. It is off by default, never replaces the original response and
        cannot backpressure a service.
      </p>
      <p class="text-xs text-muted-foreground" data-guard-capability>
        {{ guardStatusLabel(guard) }} — {{ guardStatusDetail(guard) }}
      </p>
    </header>

    <Alert v-if="unavailable" variant="destructive" data-mirroring-unavailable>
      <AlertTitle>Mirroring API unavailable</AlertTitle>
      <AlertDescription>{{ disabledReason }}</AlertDescription>
    </Alert>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <p v-if="notice" role="status" class="text-sm" :class="warning ? 'text-amber-400' : 'text-muted-foreground'">{{ notice }}</p>

    <div class="flex flex-wrap items-center gap-3">
      <p v-if="loaded" class="text-sm text-muted-foreground">
        Desired snapshot revision {{ desiredRevision }} · applied {{ appliedRevision }}
        · {{ hasEnabledPolicy ? 'at least one policy is enabled' : 'no policy is enabled' }}
      </p>
      <Button :disabled="loading || unavailable" @click="openPolicy()">New policy</Button>
      <Button variant="outline" :disabled="loading || unavailable" @click="openDestination()">New destination</Button>
      <Button variant="outline" :disabled="loading" @click="load()">{{ loading ? 'Loading…' : 'Refresh' }}</Button>
    </div>

    <p v-if="loading && !loaded" role="status">Loading mirroring configuration…</p>

    <section v-if="loaded" class="space-y-2" aria-labelledby="mirror-policies-heading">
      <h2 id="mirror-policies-heading" class="text-lg font-medium">Policies</h2>
      <p v-if="!policies.length" class="text-sm text-muted-foreground">No mirror policies are configured. Mirroring stays off until one is created and enabled.</p>
      <DataTable v-else :columns="policyColumns" :rows="policies">
        <template #cell-name="{ row }">
          <span class="font-medium">{{ row.name }}</span>
          <span class="mt-1 block text-xs text-muted-foreground">
            {{ serviceNames(row.selection.service_ids) }} · {{ row.selection.directions.map(directionLabel).join(', ') }} · {{ transportLabel(row.selection.transport) }}
          </span>
          <span v-if="row.selection.local_ports.length || row.selection.remote_ports.length" class="block text-xs text-muted-foreground">
            Filters: <template v-if="row.selection.local_ports.length">local {{ row.selection.local_ports.join(', ') }}</template>
            <template v-if="row.selection.remote_ports.length"> · remote {{ row.selection.remote_ports.join(', ') }}</template>
          </span>
        </template>
        <template #cell-enabled="{ row }">
          <div class="flex items-center gap-2">
            <Switch
              :model-value="row.enabled"
              :disabled="busyPolicy === row.id || unavailable"
              :aria-label="`${row.enabled ? 'Disable' : 'Enable'} ${row.name}`"
              @update:model-value="value => togglePolicy(row, value === true)"
            />
            <span class="text-xs text-muted-foreground">{{ row.enabled ? 'On' : 'Off' }}</span>
          </div>
        </template>
        <template #cell-revision="{ row }">
          <Badge
            :variant="policyStatusView(row).state === 'applied' ? 'default' : policyStatusView(row).state === 'pending_approval' ? 'destructive' : 'secondary'"
          >{{ policyStatusView(row).label }}</Badge>
          <span class="mt-1 block font-mono text-[11px] text-muted-foreground">{{ row.applied_revision ?? '—' }}/{{ row.desired_revision }}</span>
          <span
            v-if="policyStatusView(row).state !== 'applied'"
            class="mt-1 block break-words text-[11px] text-muted-foreground"
            :data-policy-state="policyStatusView(row).state"
          >{{ policyStatusView(row).detail }}</span>
        </template>
        <template #cell-destination="{ row }">
          <span class="break-all text-xs">{{ destinationName(row.destination_id) }}</span>
        </template>
        <template #cell-exposure="{ row }">
          <span class="block text-xs">{{ captureLevelLabel(row.capture_level as 'metadata_only' | 'preview' | 'full_frame') }}</span>
          <span class="block text-xs text-muted-foreground">{{ redactionLabel(row.redaction) }}</span>
          <Badge v-if="row.raw_content_approved" variant="outline" class="mt-1">Raw approved</Badge>
          <Badge v-else-if="pendingRawApproval(row)" variant="destructive" class="mt-1" data-raw-pending>Pending raw approval</Badge>
        </template>
        <template #cell-attribution="{ row }">
          <span class="block text-xs">Created: {{ row.created_by }}</span>
          <span class="block text-xs text-muted-foreground">{{ formatTimestamp(row.created_at_ms) }}</span>
          <span class="block text-xs">Edited: {{ row.updated_by }}</span>
          <span class="block text-xs text-muted-foreground">{{ formatTimestamp(row.updated_at_ms) }}</span>
        </template>
        <template #cell-actions="{ row }">
          <div class="flex flex-wrap gap-2">
            <Button
              v-if="canApproveRaw(row)"
              variant="default"
              size="sm"
              :disabled="loading || unavailable || busyPolicy === row.id"
              @click="approvePolicy(row)"
            >Approve raw</Button>
            <Button
              v-if="canRevokeRaw(row)"
              variant="outline"
              size="sm"
              :disabled="loading || unavailable || busyPolicy === row.id"
              @click="revokePolicy(row)"
            >Revoke approval</Button>
            <Button variant="outline" size="sm" :disabled="loading || unavailable || busyPolicy === row.id" @click="openPolicy(row)">Edit</Button>
            <Button variant="destructive" size="sm" :disabled="loading || unavailable || busyPolicy === row.id" @click="deletePolicy(row)">Delete</Button>
          </div>
        </template>
      </DataTable>
      <p class="text-xs text-muted-foreground">
        “Pending raw approval” means the policy is stored but excluded from the applied snapshot until an operator approves raw exposure. It is a separate state from “pending apply”. Diagnostic counters are not published by this API; a mirror failure never changes the original service response.
      </p>
    </section>

    <section v-if="loaded" class="space-y-2" aria-labelledby="mirror-destinations-heading">
      <h2 id="mirror-destinations-heading" class="text-lg font-medium">Destinations</h2>
      <p class="text-sm text-muted-foreground">
        A policy references a destination resource. Collector identities and managed-archive UUIDs are entered as
        identities; Core validates them against the operator allowlist. No host, path, UID or secret is entered here.
      </p>
      <p v-if="!destinations.length" class="text-sm text-muted-foreground">No destinations are configured.</p>
      <DataTable v-else :columns="destinationColumns" :rows="destinations">
        <template #cell-name="{ row }"><span class="font-medium">{{ row.name }}</span></template>
        <template #cell-kind="{ row }">{{ row.kind === 'approved_collector' ? 'Approved collector' : 'Managed archive' }}</template>
        <template #cell-target="{ row }">
          <span class="break-all font-mono text-xs">{{ destinationTarget(row) }}</span>
          <span v-if="row.credential_configured" class="mt-1 block text-xs text-muted-foreground">Credential reference configured</span>
        </template>
        <template #cell-enabled="{ row }"><Badge :variant="row.enabled ? 'default' : 'outline'">{{ row.enabled ? 'Enabled' : 'Disabled' }}</Badge></template>
        <template #cell-attribution="{ row }">
          <span class="block text-xs">{{ row.owner }}</span>
          <span class="block text-xs text-muted-foreground">{{ formatTimestamp(row.created_at_ms) }}</span>
        </template>
        <template #cell-actions="{ row }">
          <div class="flex flex-wrap gap-2">
            <Button variant="outline" size="sm" :disabled="loading || unavailable || busyDestination === row.id" @click="openDestination(row)">Edit</Button>
            <Button variant="destructive" size="sm" :disabled="loading || unavailable || busyDestination === row.id" @click="deleteDestination(row)">Delete</Button>
          </div>
        </template>
      </DataTable>
    </section>

    <section v-if="loaded" class="space-y-2" aria-labelledby="mirror-history-heading">
      <h2 id="mirror-history-heading" class="text-lg font-medium">Apply history</h2>
      <p class="text-sm text-muted-foreground">Bounded results reported by the data plane. A pending revision is not an applied one.</p>
      <p v-if="!history.length" class="text-sm text-muted-foreground">No apply results have been reported yet.</p>
      <DataTable
        v-else
        :columns="[{ key: 'revision', label: 'Revision' }, { key: 'applied', label: 'Result' }, { key: 'error', label: 'Error' }, { key: 'at', label: 'At' }]"
        :rows="history"
      >
        <template #cell-revision="{ row }"><span class="font-mono text-xs">{{ row.revision }}</span></template>
        <template #cell-applied="{ row }"><Badge :variant="row.applied ? 'default' : 'secondary'">{{ row.applied ? 'Applied' : 'Rejected' }}</Badge></template>
        <template #cell-error="{ row }"><span class="break-words text-xs">{{ row.error_code }}{{ row.error_message ? ' · ' + row.error_message : '' }}</span></template>
        <template #cell-at="{ row }"><span class="text-xs text-muted-foreground">{{ formatTimestamp(row.at_ms) }}</span></template>
      </DataTable>
    </section>

    <p v-if="loaded" class="text-xs text-muted-foreground">
      {{ formatCount(policies.length) }} policies · {{ formatCount(destinations.length) }} destinations ·
      retention is bounded per policy (max {{ formatDuration(7 * 24 * 60 * 60 * 1000) }}).
    </p>

    <Dialog :open="policyOpen" @update:open="value => { if (!busyPolicy) policyOpen = value }">
      <DialogContent class="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{{ policyEditing ? 'Edit mirror policy' : 'New mirror policy' }}</DialogTitle>
          <DialogDescription>Diagnostic copies only. Enabling or disabling this policy does not change service or filter state.</DialogDescription>
        </DialogHeader>
        <MirrorPolicyForm
          v-if="policyOpen"
          :key="policyEditing?.id ?? 'new:' + desiredRevision"
          :policy="policyEditing"
          :destinations="destinations"
          :services="sourceServices"
          :busy="Boolean(busyPolicy)"
          @save="(input, ack) => savePolicy(input, ack)"
          @cancel="policyOpen = false"
        />
      </DialogContent>
    </Dialog>

    <Dialog :open="destinationOpen" @update:open="value => { if (!busyDestination) destinationOpen = value }">
      <DialogContent class="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>{{ destinationEditing ? 'Edit destination' : 'New destination' }}</DialogTitle>
          <DialogDescription>Choose an approved collector identity or a managed archive UUID. Credentials stay as opaque references.</DialogDescription>
        </DialogHeader>
        <MirrorDestinationForm
          v-if="destinationOpen"
          :key="destinationEditing?.id ?? 'new:' + desiredRevision"
          :destination="destinationEditing"
          :busy="Boolean(busyDestination)"
          @save="saveDestination"
          @cancel="destinationOpen = false"
        />
      </DialogContent>
    </Dialog>
  </section>
</template>
