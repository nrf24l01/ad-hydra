<script setup lang="ts">
import { computed, ref } from 'vue'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import {
  FULL_FRAME_BYTES,
  PREVIEW_BYTES,
  captureLevelDetail,
  captureLevelLabel,
  directionLabel,
  exposureChanged,
  needsRawApproval,
  policyDraft,
  policyToInput,
  validatePolicyInput,
  type CaptureLevel,
  type DestinationView,
  type MirrorDirection,
  type PolicyInput,
  type PolicyView,
  type TransportInput,
} from './contract'

const props = defineProps<{
  policy?: PolicyView
  destinations: DestinationView[]
  services: { id: string; name: string }[]
  busy: boolean
}>()
const emit = defineEmits<{ save: [input: PolicyInput, acknowledgeRaw: boolean]; cancel: [] }>()

const form = ref<PolicyInput>(
  props.policy
    ? policyToInput(props.policy, props.policy.desired_revision)
    : { ...policyDraft(), expected_revision: 0 },
)
const localPorts = ref((form.value.selection.local_ports ?? []).join(', '))
const remotePorts = ref((form.value.selection.remote_ports ?? []).join(', '))
const prefixBytes = ref(
  form.value.redaction.kind === 'captured_prefix' ? form.value.redaction.max_bytes : PREVIEW_BYTES,
)
const rawAcknowledged = ref(false)
const error = ref('')

/**
 * Core clears the stored approval whenever the exposure changes (redaction,
 * capture level, selection, destination). Consent is only needed when the
 * resulting spec needs approval and the stored approval does not already cover
 * exactly this exposure; a name-only edit keeps it.
 */
const needsApproval = computed(() => needsRawApproval(form.value))
const requiresConsent = computed(() => {
  if (!needsApproval.value) return false
  if (!props.policy?.raw_content_approved) return true
  return exposureChanged(form.value, props.policy)
})

const destinationChoices = computed(() => props.destinations)
function destinationEnabled(id: string): boolean {
  return props.destinations.find(destination => destination.id === id)?.enabled === true
}

const redactionChoices = computed(() => {
  const choices: { value: string; label: string }[] = [
    { value: 'metadata_only', label: 'Metadata only · no payload bytes' },
  ]
  if (form.value.capture_level !== 'metadata_only') {
    choices.push({ value: 'captured_prefix', label: 'Captured prefix · bounded verbatim bytes' })
  }
  if (form.value.capture_level === 'full_frame') {
    choices.push({ value: 'raw_captured', label: 'Raw captured · full bounded frame (needs approval)' })
  }
  return choices
})

function toggleDirection(direction: MirrorDirection, checked: boolean) {
  const set = new Set(form.value.selection.directions)
  if (checked) set.add(direction)
  else set.delete(direction)
  form.value.selection.directions = (['client_to_server', 'server_to_client'] as MirrorDirection[]).filter(item => set.has(item))
}

function toggleService(id: string, checked: boolean) {
  const set = new Set(form.value.selection.service_ids)
  if (checked) set.add(id)
  else set.delete(id)
  form.value.selection.service_ids = props.services.map(service => service.id).filter(item => set.has(item))
}

function chooseCaptureLevel(value: unknown) {
  if (value !== 'metadata_only' && value !== 'preview' && value !== 'full_frame') return
  form.value.capture_level = value as CaptureLevel
  if (value === 'metadata_only') {
    form.value.redaction = { kind: 'metadata_only' }
    return
  }
  // Keep the current redaction consistent with the new bound.
  if (form.value.redaction.kind === 'raw_captured' && value !== 'full_frame') {
    form.value.redaction = { kind: 'metadata_only' }
  }
  if (form.value.redaction.kind === 'captured_prefix') {
    const bound = value === 'full_frame' ? FULL_FRAME_BYTES : PREVIEW_BYTES
    if (form.value.redaction.max_bytes > bound) {
      prefixBytes.value = bound
      form.value.redaction = { kind: 'captured_prefix', max_bytes: bound }
    }
  }
}

function redactionChoice(): string {
  return form.value.redaction.kind
}

function chooseRedaction(value: unknown) {
  if (value === 'metadata_only') form.value.redaction = { kind: 'metadata_only' }
  else if (value === 'captured_prefix') {
    const bound = form.value.capture_level === 'full_frame' ? FULL_FRAME_BYTES : PREVIEW_BYTES
    form.value.redaction = { kind: 'captured_prefix', max_bytes: Math.min(prefixBytes.value || PREVIEW_BYTES, bound) }
  } else if (value === 'raw_captured' && form.value.capture_level === 'full_frame') {
    form.value.redaction = { kind: 'raw_captured' }
  }
}

function syncPrefix() {
  if (form.value.redaction.kind === 'captured_prefix') {
    form.value.redaction = { kind: 'captured_prefix', max_bytes: prefixBytes.value }
  }
}

function submit() {
  const ports = (value: string) => {
    const items = value.split(',').map(item => item.trim()).filter(item => item !== '')
    return items.map(Number)
  }
  form.value.selection.local_ports = ports(localPorts.value)
  form.value.selection.remote_ports = ports(remotePorts.value)
  form.value.name = form.value.name.trim()
  error.value = validatePolicyInput(form.value, {
    enabledDestinationIds: props.destinations.filter(destination => destination.enabled).map(destination => destination.id),
  })
  if (error.value) return
  // Saving is always allowed: the policy is stored pending. Only the separate
  // approval request needs explicit consent, so an unticked box is not an error.
  emit('save', {
    ...form.value,
    selection: {
      service_ids: [...form.value.selection.service_ids],
      directions: [...form.value.selection.directions],
      transport: form.value.selection.transport,
      local_ports: [...form.value.selection.local_ports],
      remote_ports: [...form.value.selection.remote_ports],
    },
    redaction: { ...form.value.redaction },
    limits: { ...form.value.limits },
  }, requiresConsent.value && rawAcknowledged.value)
}
</script>

<template>
  <form data-mirror-policy-form class="space-y-4" @submit.prevent="submit">
    <div class="space-y-2">
      <Label for="mirror-policy-name">Policy name</Label>
      <Input id="mirror-policy-name" v-model="form.name" maxlength="200" :disabled="busy" placeholder="e.g. Lab web diagnostics" />
    </div>

    <div class="flex items-center gap-2">
      <Checkbox id="mirror-policy-enabled" v-model="form.enabled" :disabled="busy" />
      <Label for="mirror-policy-enabled">Enable this mirror policy</Label>
    </div>
    <p class="text-sm text-muted-foreground">Mirroring is off by default. Enabling or disabling it never changes a service listener, a filter or the original response.</p>

    <fieldset class="space-y-2 rounded-md border p-3">
      <legend class="px-1 text-sm font-medium">Source services</legend>
      <p v-if="!services.length" class="text-sm text-muted-foreground">No services were returned by Core. Create a service first; free-text service IDs are not accepted.</p>
      <label v-for="service in services" :key="service.id" class="flex items-center gap-2 text-sm">
        <Checkbox
          :model-value="form.selection.service_ids.includes(service.id)"
          :disabled="busy"
          @update:model-value="value => toggleService(service.id, value === true)"
        />
        {{ service.name }} <span class="font-mono text-xs text-muted-foreground">{{ service.id }}</span>
      </label>
    </fieldset>

    <fieldset class="space-y-2 rounded-md border p-3">
      <legend class="px-1 text-sm font-medium">Directions</legend>
      <label v-for="direction in (['client_to_server', 'server_to_client'] as MirrorDirection[])" :key="direction" class="flex items-center gap-2 text-sm">
        <Checkbox
          :model-value="form.selection.directions.includes(direction)"
          :disabled="busy"
          @update:model-value="value => toggleDirection(direction, value === true)"
        />
        {{ directionLabel(direction) }}
      </label>
    </fieldset>

    <div class="space-y-2">
      <Label for="mirror-policy-transport">Transport filter</Label>
      <Select
        :model-value="form.selection.transport ?? 'any'"
        :disabled="busy"
        @update:model-value="value => { form.selection.transport = value === 'tcp' || value === 'udp' ? (value as TransportInput) : undefined }"
      >
        <SelectTrigger id="mirror-policy-transport"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem value="any">Any transport</SelectItem>
          <SelectItem value="tcp">TCP only</SelectItem>
          <SelectItem value="udp">UDP only</SelectItem>
        </SelectContent>
      </Select>
    </div>

    <div class="grid gap-3 sm:grid-cols-2">
      <div class="space-y-2">
        <Label for="mirror-policy-local-ports">Local port filters (optional)</Label>
        <Input id="mirror-policy-local-ports" v-model="localPorts" :disabled="busy" placeholder="e.g. 8000, 8443" aria-describedby="mirror-policy-local-ports-help" />
        <p id="mirror-policy-local-ports-help" class="text-xs text-muted-foreground">Comma separated ports from 1 to 65535. Empty matches any local port.</p>
      </div>
      <div class="space-y-2">
        <Label for="mirror-policy-remote-ports">Remote port filters (optional)</Label>
        <Input id="mirror-policy-remote-ports" v-model="remotePorts" :disabled="busy" placeholder="e.g. 80, 443" aria-describedby="mirror-policy-remote-ports-help" />
        <p id="mirror-policy-remote-ports-help" class="text-xs text-muted-foreground">Comma separated ports from 1 to 65535. Empty matches any remote port.</p>
      </div>
    </div>

    <div class="space-y-2">
      <Label for="mirror-policy-destination">Destination</Label>
      <Select v-model="form.destination_id" :disabled="busy">
        <SelectTrigger id="mirror-policy-destination"><SelectValue placeholder="Select a destination" /></SelectTrigger>
        <SelectContent>
          <SelectItem v-for="destination in destinationChoices" :key="destination.id" :value="destination.id">
            {{ destination.name }} · {{ destination.kind === 'approved_collector' ? 'collector' : 'archive' }}{{ destination.enabled ? '' : ' (disabled)' }}
          </SelectItem>
        </SelectContent>
      </Select>
      <p v-if="form.destination_id && !destinationEnabled(form.destination_id)" class="text-xs text-amber-400">
        This destination is disabled. Enable it or choose another; Core rejects a policy that targets a disabled destination.
      </p>
      <p v-if="!destinationChoices.length" class="text-xs text-muted-foreground">No destination exists yet. Create one below first. A policy references a destination resource, never a free-text host.</p>
    </div>

    <div class="space-y-2">
      <Label for="mirror-policy-capture">Capture level</Label>
      <Select :model-value="form.capture_level" :disabled="busy" @update:model-value="chooseCaptureLevel">
        <SelectTrigger id="mirror-policy-capture"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem value="metadata_only">{{ captureLevelLabel('metadata_only') }}</SelectItem>
          <SelectItem value="preview">{{ captureLevelLabel('preview') }}</SelectItem>
          <SelectItem value="full_frame">{{ captureLevelLabel('full_frame') }}</SelectItem>
        </SelectContent>
      </Select>
      <p class="text-xs text-muted-foreground">{{ captureLevelDetail(form.capture_level) }}</p>
    </div>

    <div class="space-y-2">
      <Label for="mirror-policy-redaction">Payload handling</Label>
      <Select :model-value="redactionChoice()" :disabled="busy || form.capture_level === 'metadata_only'" @update:model-value="chooseRedaction">
        <SelectTrigger id="mirror-policy-redaction"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem v-for="choice in redactionChoices" :key="choice.value" :value="choice.value">{{ choice.label }}</SelectItem>
        </SelectContent>
      </Select>
      <div v-if="form.redaction.kind === 'captured_prefix'" class="space-y-1">
        <Label for="mirror-policy-prefix">Captured prefix bytes</Label>
        <Input id="mirror-policy-prefix" v-model.number="prefixBytes" type="number" min="1" :max="form.capture_level === 'full_frame' ? FULL_FRAME_BYTES : PREVIEW_BYTES" step="1" :disabled="busy" @change="syncPrefix" />
      </div>
      <p class="text-xs text-muted-foreground">Payload handling is bounded exposure, not sanitisation. A copied prefix contains verbatim bytes; it is never labelled “redacted”. The subsystem cannot prove an arbitrary payload contains no flag or secret.</p>
    </div>

    <div v-if="needsApproval" class="space-y-2 rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-sm">
      <p class="font-medium">Raw-content approval is a separate, audited Core decision.</p>
      <p class="text-xs text-muted-foreground">
        A raw capture, or a captured prefix above 128 bytes at the full-frame level, needs Core's stored approval. Saving always stores the policy; while it is unapproved it stays <strong>pending</strong> and is not applied. The form never stores the approval; it only requests the dedicated raw-approval route, and Core records the audit. Any change to the exposure, selection or destination clears an existing approval.
      </p>
      <label v-if="requiresConsent" class="flex items-start gap-2">
        <Checkbox id="mirror-policy-raw" v-model="rawAcknowledged" :disabled="busy" />
        <span>I explicitly approve raw payload capture for this exposure now. Without this, the policy is saved but remains pending and is not applied.</span>
      </label>
      <p v-else class="text-xs text-muted-foreground">This exact exposure already has the stored audited approval, so saving keeps it approved.</p>
    </div>

    <fieldset class="space-y-2 rounded-md border p-3">
      <legend class="px-1 text-sm font-medium">Queue, retention and timeouts</legend>
      <div class="grid gap-3 sm:grid-cols-2">
        <div class="space-y-2"><Label for="mirror-policy-queue-bytes">Queue bytes</Label><Input id="mirror-policy-queue-bytes" v-model.number="form.limits.queue_bytes" type="number" min="65536" step="1" :disabled="busy" /></div>
        <div class="space-y-2"><Label for="mirror-policy-queue-records">Queue records</Label><Input id="mirror-policy-queue-records" v-model.number="form.limits.queue_records" type="number" min="16" step="1" :disabled="busy" /></div>
        <div class="space-y-2"><Label for="mirror-policy-retention-bytes">Retention bytes</Label><Input id="mirror-policy-retention-bytes" v-model.number="form.limits.retention_bytes" type="number" min="1048576" step="1" :disabled="busy" /></div>
        <div class="space-y-2"><Label for="mirror-policy-retention-records">Retention records</Label><Input id="mirror-policy-retention-records" v-model.number="form.limits.retention_records" type="number" min="1" step="1" :disabled="busy" /></div>
        <div class="space-y-2"><Label for="mirror-policy-retention-ms">Retention age (ms)</Label><Input id="mirror-policy-retention-ms" v-model.number="form.limits.retention_ms" type="number" min="1000" step="1" :disabled="busy" /></div>
        <div class="space-y-2"><Label for="mirror-policy-connect-timeout">Connect timeout (ms)</Label><Input id="mirror-policy-connect-timeout" v-model.number="form.limits.connect_timeout_ms" type="number" min="50" step="1" :disabled="busy" /></div>
        <div class="space-y-2"><Label for="mirror-policy-write-timeout">Write timeout (ms)</Label><Input id="mirror-policy-write-timeout" v-model.number="form.limits.write_timeout_ms" type="number" min="50" step="1" :disabled="busy" /></div>
        <div class="space-y-2"><Label for="mirror-policy-drain-timeout">Drain timeout (ms)</Label><Input id="mirror-policy-drain-timeout" v-model.number="form.limits.drain_timeout_ms" type="number" min="50" step="1" :disabled="busy" /></div>
      </div>
      <p class="text-xs text-muted-foreground">Queue, retention and timeouts are independent diagnostic budgets. A full or slow destination drops only mirror copies; it never backpressures the service.</p>
    </fieldset>

    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <div class="flex gap-2">
      <Button type="submit" :disabled="busy">{{ busy ? 'Saving…' : 'Save policy' }}</Button>
      <Button type="button" variant="outline" :disabled="busy" @click="emit('cancel')">Cancel</Button>
    </div>
  </form>
</template>
