<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref } from 'vue'
import type { RetryAccepted, RetryInput, ServiceInput } from '@/generated/contracts'
import { api, ApiError, errorMessage } from '@/shared/api/client'
import { guardModeOptions, guardStatusDetail, guardStatusLabel, type GuardCapability } from '@/shared/guard'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { backendPayload, guardDraft, validateGuardScope } from './guardBackend'

const props = defineProps<{ service?: Omit<ServiceInput, 'expected_revision'> & { id: string;name?:string }; revision: number;guardStatus?:GuardCapability }>()
const emit = defineEmits<{ saved: []; busy: [value: boolean] }>()
const initial = props.service
const form = reactive({
  name:initial?.name??initial?.id??'',
  transport: initial?.transport ?? 'tcp',
  protocol_id: initial?.protocol_id ?? 'raw',
  enabled: initial?.enabled ?? true,
  retain_history: initial?.retain_history ?? true,
})
const guard = reactive(guardDraft(initial?.backend))
const guardModeChoices = computed(() => guardModeOptions(props.guardStatus, initial?.backend?.kind === 'guard' ? initial.backend.inspection_mode : undefined))
const guardStatusText = computed(() => guardStatusLabel(props.guardStatus))
const guardStatusHelp = computed(() => guardStatusDetail(props.guardStatus))

const savedId=ref(initial?.id), savedRevision=ref(props.revision)
const savedEnabled=ref(initial?.enabled ?? false)
const saving = ref(false)
const error = ref('')
const showRetry = ref(false)
const retrying = ref(false)
const retryGeneration = ref(0)
let retryTimer: ReturnType<typeof setTimeout> | undefined
onBeforeUnmount(() => { retryGeneration.value++; if (retryTimer) clearTimeout(retryTimer) })
async function save() {
  if (saving.value) return
  const guardScope = validateGuardScope(guard, props.guardStatus, initial?.backend?.kind === 'guard' ? initial.backend.inspection_mode : undefined)
  error.value = !form.name.trim()||new TextEncoder().encode(form.name.trim()).length>256?'Enter a service name up to 256 UTF-8 bytes.':guardScope?.error ?? ''
  if (error.value) return
  saving.value = true
  emit('busy', true)
  try {
    const input: ServiceInput & {name?:string} = {
      name:form.name.trim(),
      transport: form.transport,
      protocol_id: form.protocol_id.trim(),
      enabled: form.enabled,
      retain_history: form.retain_history,
      backend: backendPayload(guard, guardScope?.value),
      expected_revision: savedRevision.value,
    }
    savedEnabled.value = input.enabled
    if (savedId.value) {
      await api(`/services/${encodeURIComponent(savedId.value)}`, 'PATCH', input)
      savedRevision.value = input.expected_revision + 1
    } else {
      const created = await api<{id?:string}>('/services', 'POST', input)
      if (typeof created.id === 'string') { savedId.value = created.id; savedRevision.value = input.expected_revision + 1 }
    }
    showRetry.value = false
    emit('saved')
  } catch (cause) {
    error.value = errorMessage(cause)
    showRetry.value = Boolean(savedId.value && savedEnabled.value && error.value.startsWith('Service saved;'))
  }
  finally { saving.value = false; emit('busy', false) }
}
function wait(ms: number) {
  return new Promise<void>(resolve => { retryTimer = setTimeout(() => { retryTimer = undefined; resolve() }, ms) })
}
async function retrySnapshot() {
  if (!savedId.value || !savedEnabled.value || retrying.value || saving.value) return
  retrying.value = true
  const generation = ++retryGeneration.value
  error.value = ''
  try {
    const payload: RetryInput = { expected_revision: savedRevision.value }
    const result = await api<RetryAccepted>(`/services/${encodeURIComponent(savedId.value)}/retry`, 'POST', payload)
    if (generation !== retryGeneration.value) return
    error.value = `Retry requested for revision ${result.revision}. Pending service and filter changes apply together.`
    for (let attempt = 0; attempt < 20 && generation === retryGeneration.value; attempt++) {
      await wait(750)
      if (generation !== retryGeneration.value) return
      const current = await api<{ revision: number; applied_revision: number; apply_status: string; apply_error?: string | null }>('/services')
      if (generation !== retryGeneration.value) return
      if (current.applied_revision >= result.revision && current.apply_status === 'applied') break
      if (current.apply_error) error.value = `${current.apply_error} Resolve the Guard-side failure, then retry.`
      if (attempt === 19) error.value = `${error.value} Retry remains pending; refresh Services to check again.`
    }
  } catch (cause) {
    if (generation !== retryGeneration.value) return
    if (cause instanceof ApiError && cause.status === 409) {
      try {
        const current = await api<{ revision: number }>('/services')
        if (generation !== retryGeneration.value) return
        savedRevision.value = current.revision
        error.value = `Service configuration changed. Refreshed to revision ${current.revision}; retry again. Your draft was not saved.`
      } catch { error.value = errorMessage(cause) }
    } else error.value = errorMessage(cause)
  } finally {
    if (generation === retryGeneration.value) retrying.value = false
  }
}
</script>

<template>
  <form id="service-form" class="space-y-4" @submit.prevent="save">
    <div class="space-y-2"><Label for="service-name">Name</Label><Input id="service-name" v-model="form.name" required maxlength="256" :disabled="saving" placeholder="e.g. Aquarius" /></div>
    <div class="space-y-2">
      <Label for="service-transport">Transport</Label>
      <Select v-model="form.transport" :disabled="saving">
        <SelectTrigger id="service-transport"><SelectValue /></SelectTrigger>
        <SelectContent><SelectItem value="tcp">TCP</SelectItem><SelectItem value="udp">UDP</SelectItem></SelectContent>
      </Select>
    </div>
    <div class="space-y-3 rounded-md border p-3" data-guard-scope>
      <p class="text-xs text-muted-foreground" data-guard-status>{{ guardStatusText }}</p>
      <p class="text-xs text-muted-foreground">{{ guardStatusHelp }}</p>
      <div class="space-y-2">
        <Label for="guard-interfaces">Observation interfaces</Label>
        <Input id="guard-interfaces" v-model="guard.interfaces" :disabled="saving" placeholder="e.g. lab0, eth1" aria-describedby="guard-interfaces-help" />
        <p id="guard-interfaces-help" class="text-xs text-muted-foreground">Up to 8 existing Linux interfaces. Wildcards and whole-machine attachment are not accepted.</p>
      </div>
      <div class="space-y-2">
        <Label for="guard-addresses">Local service addresses</Label>
        <Input id="guard-addresses" v-model="guard.local_addresses" :disabled="saving" placeholder="e.g. 192.0.2.10, 2001:db8::10" aria-describedby="guard-addresses-help" />
        <p id="guard-addresses-help" class="text-xs text-muted-foreground">Concrete unicast addresses the service listens on. No 0.0.0.0 or multicast scope.</p>
      </div>
      <div class="space-y-2">
        <Label for="guard-ports">Service ports</Label>
        <Input id="guard-ports" v-model="guard.service_ports" :disabled="saving" placeholder="e.g. 8000, 8443" aria-describedby="guard-ports-help" />
        <p id="guard-ports-help" class="text-xs text-muted-foreground">Up to 32 ports from 1 to 65535. Guard owns this in-place scope instead of a listener.</p>
      </div>
      <div class="space-y-2">
        <Label for="guard-mode">Inspection mode</Label>
        <Select v-model="guard.inspection_mode" :disabled="saving">
          <SelectTrigger id="guard-mode"><SelectValue /></SelectTrigger>
          <SelectContent><SelectItem v-for="option in guardModeChoices" :key="option.value" :value="option.value" :disabled="option.disabled">{{ option.label }}</SelectItem></SelectContent>
        </Select>
        <p v-for="option in guardModeChoices.filter(item => item.value === guard.inspection_mode)" :key="option.value" class="text-xs text-muted-foreground" data-guard-mode-detail>{{ option.reason }}</p>
      </div>
      <div class="space-y-2">
        <Label for="guard-unavailable">When Guard cannot inspect the service</Label>
        <Select v-model="guard.on_unavailable" :disabled="saving">
          <SelectTrigger id="guard-unavailable"><SelectValue /></SelectTrigger>
          <SelectContent><SelectItem value="allow">Allow · the service stays reachable</SelectItem><SelectItem value="deny">Deny · the service is refused without inspection</SelectItem></SelectContent>
        </Select>
      </div>
      <p class="text-xs text-muted-foreground">This policy is enforced by Core/Guard. The UI neither runs nor proves a kernel decision.</p>
    </div>
    <div class="space-y-2">
      <Label for="service-profile">Capture decoder</Label>
      <Select v-model="form.protocol_id" :disabled="saving">
        <SelectTrigger id="service-profile"><SelectValue /></SelectTrigger>
        <SelectContent><SelectItem value="raw">raw · framed bytes</SelectItem><SelectItem value="utf8">utf8 · text</SelectItem><SelectItem value="http">http</SelectItem></SelectContent>
      </Select>
      <p class="text-sm text-muted-foreground">Guard inspection uses the built-in raw, utf8 and http profiles.</p>
    </div>
    <div class="flex items-center gap-2">
      <Checkbox id="service-enabled" v-model="form.enabled" :disabled="saving" />
      <Label for="service-enabled">Enable Guard observation</Label>
    </div>
    <div class="space-y-1">
      <div class="flex items-center gap-2">
        <Checkbox id="service-retain-history" v-model="form.retain_history" :disabled="saving" />
        <Label for="service-retain-history">Retain completed stream history</Label>
      </div>
      <p class="text-sm text-muted-foreground">Keeps compressed history so finished streams remain inspectable.</p>
    </div>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <div v-if="showRetry && savedId && savedEnabled" class="space-y-2 rounded-md border p-3">
      <p class="text-sm text-muted-foreground">If the Guard rejected the snapshot, resolve the reported failure, then retry. The retry leaves this form draft unsaved.</p>
      <Button id="service-retry-listener" type="button" variant="outline" :disabled="saving || retrying" @click="retrySnapshot">{{ retrying ? 'Retrying…' : 'Retry snapshot' }}</Button>
    </div>
    <Button id="service-save" type="submit" :disabled="saving || retrying">{{ saving ? 'Saving…' : 'Save service' }}</Button>
  </form>
</template>
