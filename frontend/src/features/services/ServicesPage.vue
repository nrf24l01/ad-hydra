<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import type { ListResponse, RetryAccepted, RetryInput, ServiceInput } from '@/generated/contracts'
import { api, ApiError, errorMessage } from '@/shared/api/client'
import { guardStatusLabel, parseGuardCapability, type GuardCapability } from '@/shared/guard'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import DataTable from '@/components/DataTable.vue'
import ServiceForm from './ServiceForm.vue'
import {backendLabel, unavailableLabel} from './backend'
import ServiceColorDialog from './ServiceColorDialog.vue'
import { resolveServiceColors } from './colors'
import { useRoute, useRouter } from 'vue-router'
import { api as apiClient } from '@/shared/api/client'
function scopeLabel(service: { transport: string; backend?: { kind?: string; interfaces?: string[]; local_addresses?: string[]; service_ports?: number[] } | null }): string {
  const backend = service.backend
  if (backend?.kind !== 'guard') return '—'
  const scope: string[] = []
  for (const item of backend.interfaces ?? []) scope.push(item)
  const address = backend.local_addresses?.[0]
  const port = backend.service_ports?.[0]
  if (address && port) scope.push(`${address}:${port}`)
  return scope.join(' · ') || '—'
}
const guardStatus=ref<GuardCapability>()
const guardStatusText=computed(()=>guardStatus.value?guardStatusLabel(guardStatus.value):'')
// INLINE packet counters as last reported by Guard; absent on older builds or
// when Guard has not reported, never fabricated zeros.
const guardCountersLine=computed(()=>{
  const counters=guardStatus.value?.inline_counters
  if (!counters) return ''
  return `INLINE packets: ${counters.dropped} dropped · ${counters.accepts} accepted · checker fail-open ${counters.checker_fail_allow} · fail-closed ${counters.checker_fail_deny} · kernel overflow ${counters.queue_overflow}`
})
async function loadGuardStatus(){
  try {
    // Distinguish "not published" (older Core) from a live report: both leave the form on OBSERVE
    // only, and neither fabricates a capture/enforcement capability.
    guardStatus.value=parseGuardCapability(await apiClient('/system/guard'))
  } catch {
    guardStatus.value=undefined
  }
}

type Service = Omit<ServiceInput, 'expected_revision'> & { id: string; name?:string; applied_enabled: boolean | null; color?: string | null }
type Services = Omit<ListResponse, 'items'> & { items: Service[] }
const data = ref<Services | null>(null)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const retrying = ref<Record<string, boolean>>({})
const retryTimers = new Map<string, ReturnType<typeof setTimeout>>()
let disposed = false
let retryGeneration = 0
const formOpen = ref(false)
const formBusy = ref(false)
const editing = ref<Service>()
const coloring = ref<Service>()
const colors = computed(() => resolveServiceColors(data.value?.items ?? []))
const formRevision = ref(0)
const formGeneration = ref(0)
const columns = [{key:'name',label:'Name'},{ key: 'color', label: 'Color' }, { key: 'transport', label: 'Transport' }, { key: 'scope', label: 'Guard scope' }, { key: 'protocol_id', label: 'Decoder' }, { key: 'actions', label: 'Buttons' }]
async function load(generation = retryGeneration) {
  busy.value = true
  error.value = ''
  try {
    const listeners=await api<Services>('/services')
    if (disposed || generation !== retryGeneration) return
    data.value=listeners
  } catch (cause) { if (!disposed && generation === retryGeneration) error.value = errorMessage(cause) }
  finally { if (!disposed && generation === retryGeneration) busy.value = false }
}
function stopRetry(id: string) {
  const timer = retryTimers.get(id)
  if (timer) clearTimeout(timer)
  retryTimers.delete(id)
  const next = { ...retrying.value }
  delete next[id]
  retrying.value = next
}
function pollRetry(id: string, revision: number, deadline: number) {
  const generation = retryGeneration
  const timer = setTimeout(async () => {
    retryTimers.delete(id)
    if (disposed || generation !== retryGeneration) return
    if (Date.now() >= deadline) {
      stopRetry(id)
      notice.value = 'The Guard has not applied the pending changes yet. Resolve the reported failure, then retry again.'
      return
    }
    await load(generation)
    if (disposed || generation !== retryGeneration) return
    if (data.value && data.value.applied_revision >= revision && data.value.apply_status === 'applied') {
      stopRetry(id)
      notice.value = `Pending service and filter changes were applied at revision ${data.value.applied_revision}.`
      return
    }
    pollRetry(id, revision, deadline)
  }, 1000)
  retryTimers.set(id, timer)
}
async function retryService(service: Service) {
  if (!data.value || busy.value || Object.values(retrying.value).some(Boolean)) return
  const revision = data.value.revision
  const generation = ++retryGeneration
  retrying.value = { ...retrying.value, [service.id]: true }
  error.value = ''; notice.value = ''
  try {
    const payload: RetryInput = { expected_revision: revision }
    const result = await api<RetryAccepted>(`/services/${encodeURIComponent(service.id)}/retry`, 'POST', payload)
    if (disposed || generation !== retryGeneration) return
    notice.value = `Retry requested for revision ${result.revision}. Pending service and filter changes apply together.`
    pollRetry(service.id, result.revision, Date.now() + 20_000)
  } catch (cause) {
    if (disposed || generation !== retryGeneration) return
    stopRetry(service.id)
    if (cause instanceof ApiError && cause.status === 409) {
      await load()
      if (disposed || generation !== retryGeneration) return
      error.value = 'Service configuration changed. The list was refreshed; retry again against the current revision.'
    } else error.value = errorMessage(cause)
  }
}
function edit(service?: Service) {
  if (!data.value) return
  editing.value = service
  formRevision.value = data.value.revision
  formGeneration.value++
  formOpen.value = true
}
async function saved() {
  formOpen.value = false
  await load()
}
async function remove(service: Service) {
  if (!window.confirm('Delete this service?')) return
  busy.value = true
  error.value = ''
  try {
    const current = await api<ListResponse>('/services')
    await api(`/services/${encodeURIComponent(service.id)}?expected_revision=${current.revision}`, 'DELETE')
    await load()
  } catch (cause) { error.value = errorMessage(cause) }
  finally { busy.value = false }
}
const route = useRoute(), router = useRouter()
// The traffic view links here when a TLS stream needs a certificate.
onMounted(async () => {
  await load()
  void loadGuardStatus()
  const target = typeof route.query.tls === 'string' ? route.query.tls : ''
  if (!target || disposed) return
  void router.replace({ path: '/services' })
  const service = data.value?.items.find(item => item.id === target)
  if (service) edit(service)
})
onBeforeUnmount(() => { disposed = true; retryGeneration++; for (const timer of retryTimers.values()) clearTimeout(timer); retryTimers.clear() })
</script>

<template>
  <section class="space-y-4">
    <ServiceColorDialog :service="coloring" :color="coloring ? colors[coloring.id] ?? '#4dabf7' : '#4dabf7'" @close="coloring=undefined" @saved="load" />
    <h1 class="text-2xl font-semibold">Services</h1>
    <p class="text-sm text-muted-foreground">Every service is observed in place by the Guard data plane.</p>
    <div class="flex flex-wrap items-center gap-3">
      <p v-if="data" class="text-sm text-muted-foreground">Revision {{ data.revision }} · {{ data.apply_status }} · applied {{ data.applied_revision }}</p>
      <Button :disabled="busy || !data" @click="edit()">Add service</Button>
      <Button variant="outline" :disabled="busy" @click="load()">Refresh</Button>
    </div>
    <p v-if="error || data?.apply_error" role="alert" class="text-sm text-destructive">{{ error || data?.apply_error }}</p>
    <p v-if="data?.apply_error" class="space-y-1 text-sm text-muted-foreground">
      <span class="block">If the Guard rejected the snapshot, resolve the reported failure, then retry.</span>
      <span class="block">Pending service and filter changes are applied together.</span>
    </p>
    <p v-if="notice" role="status" class="text-sm text-muted-foreground">{{ notice }}</p>
    <p v-if="guardStatusText" class="text-sm text-muted-foreground" data-services-guard-status>{{ guardStatusText }}</p>
    <p v-if="guardCountersLine" class="text-sm text-muted-foreground" data-services-guard-counters>{{ guardCountersLine }}</p>
    <p v-if="busy" role="status">Loading services…</p>
    <p v-else-if="data && !data.items.length" class="text-muted-foreground">No services configured. Add a service to observe it in place.</p>
    <DataTable v-if="data?.items.length" :columns="columns" :rows="data.items">
      <template #cell-name="{row}"><span class="font-medium">{{row.name||row.id}}</span><span class="mt-1 block text-xs" :class="row.applied_enabled===null?'text-amber-400':row.enabled?'text-green-400':'text-muted-foreground'">{{row.applied_enabled===null?'Pending application':row.enabled?'Enabled':'Disabled'}}</span></template>
      <template #cell-color="{row}"><Button variant="ghost" size="sm" class="size-8 p-2" :aria-label="'Set color for ' + (row.name||row.id)" @click="coloring=row"><span class="size-4 shrink-0 rounded-sm border border-white/10" :style="{backgroundColor:colors[row.id]}" aria-hidden="true"></span></Button></template>
      <template #cell-transport="{row}"><span class="uppercase">{{row.transport}}</span></template>
      <template #cell-scope="{row}"><span class="whitespace-nowrap font-mono text-xs">{{scopeLabel(row)}}</span><span class="block text-xs text-muted-foreground">{{backendLabel(row)}}</span><span v-if="unavailableLabel(row)" class="block text-xs text-muted-foreground">{{unavailableLabel(row)}}</span></template>
      <template #cell-protocol_id="{row}">{{row.protocol_id}}</template>
      <template #cell-actions="{ row }"><div class="flex flex-wrap gap-2"><Button v-if="data?.apply_error && row.enabled && row.applied_enabled === null" variant="outline" size="sm" :disabled="busy || Object.values(retrying).some(Boolean)" :aria-label="`Retry snapshot for ${row.name || row.id}`" @click="retryService(row)">{{ retrying[row.id] ? 'Retrying…' : 'Retry snapshot' }}</Button><Button variant="outline" size="sm" :disabled="busy || Object.values(retrying).some(Boolean)" @click="edit(row)">Edit</Button><Button variant="destructive" size="sm" :disabled="busy || Object.values(retrying).some(Boolean)" @click="remove(row)">Delete</Button></div></template>

    </DataTable>
    <Dialog :open="formOpen" @update:open="value => { if (!formBusy) formOpen = value }">
      <DialogContent class="max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{{ editing ? 'Edit service' : 'Create service' }}</DialogTitle>
          <DialogDescription>Every service is observed in place by the Guard data plane.</DialogDescription>
        </DialogHeader>
        <ServiceForm v-if="formOpen" :key="formGeneration" :service="editing" :revision="formRevision" :guard-status="guardStatus" @busy="value => formBusy = value" @saved="saved" />
      </DialogContent>
    </Dialog>
  </section>
</template>
