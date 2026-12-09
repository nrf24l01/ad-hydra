<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, nextTick, reactive, ref } from 'vue'
import type { BackendInput, RetryAccepted, RetryInput, ServiceInput } from '@/generated/contracts'
import { api, ApiError, errorMessage } from '@/shared/api/client'
import { guardModeOptions, guardStatusDetail, guardStatusLabel, type GuardCapability } from '@/shared/guard'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import ForwardingForm from './ForwardingForm.vue'
import {forwardingDraft,validateForwarding} from './forwarding'
import ServiceProtectionForm from './ServiceProtectionForm.vue'
import { validateProtection, type ProtectionService, type ServiceProtection } from './protection'
import { tlsDraft, tlsPayload, validateTls } from './tls'
import { Textarea } from '@/components/ui/textarea'
import { validateEndpoints } from './endpoints'
import {decoderChoices,selectedDecoder,saveWithDecoder,type DecoderCatalog} from './decoders'
import { backendPayload, guardDraft, validateGuardScope } from './guardBackend'

const props = defineProps<{ service?: Omit<ServiceInput, 'expected_revision'> & { id: string;name?:string } & ProtectionService; revision: number;initialSection?:'general'|'forwarding'|'tls';guardStatus?:GuardCapability }>()
const emit = defineEmits<{ saved: []; busy: [value: boolean] }>()
const initial = props.service
const form = reactive({
  name:initial?.name??initial?.id??'',
  transport: initial?.transport ?? 'tcp',
  listen_address: initial?.listen_address ?? '0.0.0.0:9000',
  upstream_address: initial?.upstream_address ?? '127.0.0.1:19000',
  protocol_id: initial?.protocol_id ?? 'raw',
  enabled: initial?.enabled ?? true,
  retain_history: initial?.retain_history ?? true,
})
const backendKind = ref<'proxy'|'guard'>(initial ? (initial.backend?.kind === 'guard' ? 'guard' : 'proxy') : 'guard')
const guard = reactive(guardDraft(initial?.backend))
// Switching to Guard must not silently keep proxy-only state. The draft values are kept so an
// accidental click can be undone, but they are omitted from the submitted payload while guard is
// selected. A new service starts on proxy exactly as before.
const backendWasGuard = initial?.backend?.kind === 'guard'
function selectBackend(kind: 'proxy'|'guard') {
  if (kind === backendKind.value) return
  // A Guard service has no listener/upstream, so the placeholder proxy endpoints are not real
  // values. Clear them when converting to Proxy so validation forces an explicit choice instead
  // of saving a dummy 0.0.0.0:9000/127.0.0.1:19000 pair.
  if (kind === 'proxy' && backendWasGuard) {
    form.listen_address = ''
    form.upstream_address = ''
  }
  backendKind.value = kind
}
const guardModeChoices = computed(() => guardModeOptions(props.guardStatus, initial?.backend?.kind === 'guard' ? initial.backend.inspection_mode : undefined))
const guardStatusText = computed(() => guardStatusLabel(props.guardStatus))
const guardStatusHelp = computed(() => guardStatusDetail(props.guardStatus))

const forwarding=ref(forwardingDraft(initial?.forwarding))
const protection = ref<ServiceProtection | null>(initial?.protection ? { ...initial.protection } : null)
const tls = ref(tlsDraft((initial as { tls?: Parameters<typeof tlsDraft>[0] } | undefined)?.tls))
function toggleTls(enabled: boolean) {
  if (enabled) {
    tls.value = tls.value ?? { terminate: true, upstream: false, insecure: false, certificate_pem: '', private_key_pem: '', server_name: '', private_key_configured: false }
    return
  }
  tls.value = null
}
const catalog=ref<DecoderCatalog>({items:[],activations:[]})
const loadingDecoders=ref(true), decodersReady=ref(false)
const savedId=ref(initial?.id), savedRevision=ref(props.revision)
const savedEnabled=ref(initial?.enabled ?? false)
onMounted(async()=>{try{catalog.value=await api<DecoderCatalog>('/protocols');decodersReady.value=true;if(initial)form.protocol_id=selectedDecoder(initial,catalog.value)}catch(cause){error.value=errorMessage(cause)}finally{loadingDecoders.value=false}})
onMounted(async()=>{if(props.initialSection==='forwarding'){await nextTick();requestAnimationFrame(()=>{const panel=document.getElementById('service-forwarding-settings');panel?.scrollIntoView({block:'start'});panel?.focus({preventScroll:true})})}})
onMounted(async()=>{if(props.initialSection==='tls'){await nextTick();if(!tls.value)toggleTls(true);await nextTick();requestAnimationFrame(()=>{const panel=document.getElementById('service-tls');panel?.scrollIntoView({block:'start'});panel?.focus({preventScroll:true})})}})
const saving = ref(false)
const error = ref('')
const showRetry = ref(false)
const retrying = ref(false)
const retryGeneration = ref(0)
let retryTimer: ReturnType<typeof setTimeout> | undefined
onBeforeUnmount(() => { retryGeneration.value++; if (retryTimer) clearTimeout(retryTimer) })
async function save() {
  if (saving.value || !decodersReady.value) return
  const guardScope = backendKind.value === 'guard' ? validateGuardScope(guard, props.guardStatus, initial?.backend?.kind === 'guard' ? initial.backend.inspection_mode : undefined) : undefined
  error.value = !form.name.trim()||new TextEncoder().encode(form.name.trim()).length>256?'Enter a service name up to 256 UTF-8 bytes.':backendKind.value === 'guard' ? guardScope?.error ?? '' : validateEndpoints(form.listen_address, form.upstream_address) || validateProtection(protection.value) || validateForwarding(forwarding.value) || validateTls(tls.value)
  if (error.value) return
  saving.value = true
  emit('busy', true)
  try {
    // An explicit backend is required in both directions. Core preserves the stored backend when
    // the field is omitted, so a Guard->Proxy switch that sent nothing would silently stay Guard.
    const backend: BackendInput = backendPayload(backendKind.value, guard, guardScope?.value)
    const proxyFields = backendKind.value === 'proxy'
    const input: ServiceInput & ProtectionService & {name?:string} = {
      ...form,
      name:form.name.trim(),
      backend,
      forwarding: proxyFields ? forwarding.value : null,
      protection: proxyFields ? protection.value : null,
      tls: proxyFields && form.transport === 'tcp' ? tlsPayload(tls.value) : null,
      // A Guard service is observed in place: it has no listener or upstream.
      listen_address: proxyFields ? form.listen_address.trim() : null,
      upstream_address: proxyFields ? form.upstream_address.trim() : null,
      protocol_id: form.protocol_id.trim(),
      expected_revision: savedRevision.value,
    }

    savedEnabled.value = input.enabled
    // A Guard service observes packets; WASM decoder activation is a Proxy control. Built-in
    // decoders are still saved, but the Proxy activation step is skipped for Guard.
    await saveWithDecoder(input,savedId.value,input.protocol_id,catalog.value,(id,revision)=>{savedId.value=id;savedRevision.value=revision},{activate:backendKind.value === 'proxy'})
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
async function retryListener() {
  if (!savedId.value || !savedEnabled.value || retrying.value || saving.value) return
  retrying.value = true
  const generation = ++retryGeneration.value
  error.value = ''
  try {
    const payload: RetryInput = { expected_revision: savedRevision.value }
    const result = await api<RetryAccepted>(`/services/${encodeURIComponent(savedId.value)}/retry`, 'POST', payload)
    if (generation !== retryGeneration.value) return
    error.value = `Retry requested for revision ${result.revision}. Pending listener and filter changes apply together.`
    for (let attempt = 0; attempt < 20 && generation === retryGeneration.value; attempt++) {
      await wait(750)
      if (generation !== retryGeneration.value) return
      const current = await api<{ revision: number; applied_revision: number; apply_status: string; apply_error?: string | null }>('/services')
      if (generation !== retryGeneration.value) return
      if (current.applied_revision >= result.revision && current.apply_status === 'applied') {
        error.value = 'Listener snapshot applied. If decoder activation is still pending, save the service again to retry that step.'
        break
      }
      if (current.apply_error) error.value = `${current.apply_error} Free the listener address, then retry.`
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
    <div class="space-y-2">
      <Label for="service-backend-kind">Data plane</Label>
      <Select :model-value="backendKind" :disabled="saving" @update:model-value="value => selectBackend(value === 'guard' ? 'guard' : 'proxy')">
        <SelectTrigger id="service-backend-kind"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem value="proxy">Proxy · buffered relay</SelectItem>
          <SelectItem value="guard">Guard · in-place observation</SelectItem>
        </SelectContent>
      </Select>
      <p class="text-sm text-muted-foreground">This chooses the service's data plane. It does not convert other services; a legacy Proxy service keeps its backend until you change it.</p>
    </div>
    <div v-if="backendKind === 'guard'" class="space-y-3 rounded-md border p-3" data-guard-scope>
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
      <p class="text-xs text-muted-foreground">Guard does not terminate TLS, forward flags or apply Proxy relay budgets. Those Proxy-only controls are omitted for this service.</p>
    </div>
    <template v-if="backendKind === 'proxy'">
    <div class="space-y-2">
      <Label for="service-listener">Public listener · original service port</Label>
      <Input id="service-listener" v-model="form.listen_address" required :disabled="saving" placeholder="0.0.0.0:8000" aria-describedby="service-listener-help" />
      <p id="service-listener-help" class="text-sm text-muted-foreground">Hydra listens here. Keep the port clients already use; select the public interface or 0.0.0.0 for all IPv4 interfaces.</p>
    </div>
    <div class="space-y-2">
      <Label for="service-backend">Application backend · relocated private port</Label>
      <Input id="service-backend" v-model="form.upstream_address" required :disabled="saving" placeholder="127.0.0.1:18000" aria-describedby="service-backend-help" />
      <p id="service-backend-help" class="text-sm text-muted-foreground">Reconfigure the local application to listen on loopback at a different port, then enter that endpoint here.</p>
    </div>
    <p class="rounded-md border p-3 text-sm">Before enabling this listener, move and restart the application on its backend port to free the original port. Hydra saves proxy configuration; you manage the application separately.</p>
    </template>
    <div class="space-y-2">
      <Label for="service-profile">Capture decoder</Label>
      <Input id="service-profile" v-model="form.protocol_id" list="service-protocol-options" required :disabled="saving" placeholder="Search installed decoders" />
      <datalist id="service-protocol-options"><option v-for="choice in decoderChoices(catalog)" :key="choice.value" :value="choice.value">{{choice.label}}</option></datalist>
      <p v-if="backendKind === 'proxy'" class="text-sm text-muted-foreground">Upload a WASM module on Protocols, then select its version here. Saving applies the decoder to new connections; existing streams keep their decoder.</p>
      <p v-else class="text-sm text-muted-foreground">Guard inspection uses the shared parser/checker contract. WASM activation is a Proxy control, so a Guard service can select a built-in decoder but does not run Proxy decoder activation.</p>
    </div>
    <div class="flex items-center gap-2">
      <Checkbox id="service-enabled" v-model="form.enabled" :disabled="saving" />
      <Label for="service-enabled">{{ backendKind === 'guard' ? 'Enable Guard observation' : 'Enable proxy listener' }}</Label>
    </div>
    <template v-if="backendKind === 'proxy'">
    <div class="space-y-1">
      <div class="flex items-center gap-2">
        <Checkbox id="service-retain-history" v-model="form.retain_history" :disabled="saving" />
        <Label for="service-retain-history">Retain completed stream history</Label>
      </div>
      <p class="text-sm text-muted-foreground">Keeps a compressed tail (up to 64 KiB per direction) for 24 hours so finished TCP streams remain inspectable.</p>
    </div>
    <ForwardingForm v-model="forwarding" :disabled="saving" :transport="form.transport" :listen-address="form.listen_address" />
    <ServiceProtectionForm v-model="protection" :disabled="saving" :transport="form.transport" />
    <div v-if="form.transport === 'tcp'" id="service-tls" tabindex="-1" class="space-y-2 rounded-md border p-3">
      <div class="flex items-center gap-2">
        <Checkbox id="service-tls-enabled" :model-value="tls !== null" :disabled="saving" @update:model-value="value => toggleTls(value === true)" />
        <Label for="service-tls-enabled">TLS</Label>
      </div>
      <template v-if="tls">
        <div class="flex items-center gap-2">
          <Checkbox id="service-tls-terminate" v-model="tls.terminate" :disabled="saving" />
          <Label for="service-tls-terminate">Terminate client TLS on this listener</Label>
        </div>
        <div class="flex items-center gap-2">
          <Checkbox id="service-tls-upstream" v-model="tls.upstream" :disabled="saving" />
          <Label for="service-tls-upstream">Connect to the backend over TLS</Label>
        </div>
        <div v-if="tls.upstream" class="flex items-center gap-2">
          <Checkbox id="service-tls-insecure" v-model="tls.insecure" :disabled="saving" />
          <Label for="service-tls-insecure">Skip backend certificate verification</Label>
        </div>
        <template v-if="tls.terminate">
          <div class="space-y-2">
            <Label for="service-tls-certificate">Certificate chain (PEM)</Label>
            <Textarea id="service-tls-certificate" v-model="tls.certificate_pem" class="min-h-[120px] font-mono text-xs" :disabled="saving" placeholder="-----BEGIN CERTIFICATE-----" />
          </div>
          <div class="space-y-2">
            <Label for="service-tls-key">Private key (PEM)</Label>
            <Textarea id="service-tls-key" v-model="tls.private_key_pem" class="min-h-[120px] font-mono text-xs" :disabled="saving" :placeholder="tls.private_key_configured ? 'Stored key kept; paste a new one to replace it' : '-----BEGIN PRIVATE KEY-----'" />
            <p class="text-sm text-muted-foreground">The key is stored with the service and never returned by the API. Leave it empty to keep the stored key.</p>
          </div>
        </template>
        <div v-if="tls.upstream" class="space-y-2">
          <Label for="service-tls-server-name">Backend certificate name (optional)</Label>
          <Input id="service-tls-server-name" v-model="tls.server_name" :disabled="saving" placeholder="Defaults to the backend IP address" />
        </div>
        <p class="text-sm text-muted-foreground">The Proxy offers HTTP/1.1 over TLS. HTTP/2-only backends stay unparsed. Terminating TLS exposes plaintext to this Proxy and to anyone who can read its memory.</p>
      </template>
    </div>
    </template>
    <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    <div v-if="showRetry && savedId && savedEnabled" class="space-y-2 rounded-md border p-3">
      <p class="text-sm text-muted-foreground">If a listener bind failed, free the listener address, then retry. The retry leaves this form draft unsaved.</p>
      <p v-if="backendKind === 'guard'" class="text-sm text-muted-foreground">A Guard service is limited to observation/enforcement in place. Listener retry does not apply.</p>
      <Button id="service-retry-listener" type="button" variant="outline" :disabled="saving || retrying" @click="retryListener">{{ retrying ? 'Retrying…' : 'Retry listener' }}</Button>
    </div>
    <Button id="service-save" type="submit" :disabled="saving || retrying || !decodersReady">{{ saving ? 'Saving…' : 'Save service' }}</Button>
  </form>
</template>
