<script setup lang="ts">
import {username} from '@/shared/users/directory'
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import type { FilterInput, ListResponse } from '@/generated/contracts'
import { api, errorMessage } from '@/shared/api/client'
import { parseConsoleMode } from '@/app/consoleMode'
import { listServices } from '@/shared/api/services'
import { applyErrorBanner, applyErrorCode, splitErrorReference } from '@/shared/api/errors'
import { enforceSavedFilter } from './filterWorkflow'
import { saveDraft, type Draft } from './programState'
import FilterEditorDialog, { type FilterRecord } from './FilterEditorDialog.vue'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'
import FilterRow from './FilterRow.vue'
import { deleteWithFreshRevision } from '@/features/services/revisionDelete'
import { applyStatusLabel } from '@/shared/labels'
import { setFilterEnabled, type FilterRule } from './filterState'
import { actionSupported } from './filterRow'
import { createPendingReconciliation } from './pendingReconciliation'
import { hitsByService, visibleFilters } from './filterRow'
import { defaultServiceColor, resolveServiceColors } from '@/features/services/colors'
import { parseStreamSelection, type StreamSelection } from '@/features/traffic/streamSelection'
import { objectLink } from '@/features/traffic/objectLinks'
import { useRoute, useRouter } from 'vue-router'
import FilterTestDialog from './FilterTestDialog.vue'

type Filter = FilterRule
type Filters = Omit<ListResponse, 'items'> & { items: Filter[] }
const data = ref<Filters | null>(null)
const services = ref<Array<{ id: string; name: string; transport: string; protocol_id: string; color: string | null; backend?: { kind: 'guard'; inspection_mode?: string } }>>([])
const fromTraffic = ref<StreamSelection|null>(null)
const busy = ref(false)
const savingState = ref('')
const serviceColors = computed(() => resolveServiceColors(services.value))
const serviceNames = computed(() => Object.fromEntries(services.value.map(service => [service.id, service.name])))
const editorOpen = ref(false)
// Farm mode serves no live event stream: the editor's stream workspace must
// not connect (I4: a 404 retry loop every second).
const liveEvents = ref(false)
onMounted(async () => {
  try { liveEvents.value = parseConsoleMode(await api('/system/mode')) === 'full' } catch { liveEvents.value = true }
})
watch(editorOpen, open => { if (!open) fromTraffic.value = null })
const editing = ref<Filter | undefined>()
const testing = ref<Filter | null>(null)
const error = ref('')
const notice = ref('')
const query = ref('')
const serviceFilter = ref('')
const after = ref('')
const sort = ref('created_at')
const selected = ref<string[]>([])
const reconciliationError = ref('')
const route = useRoute()
const router = useRouter()
const linkError = ref('')
const linkNotice = ref('')
const testOpen = ref(false)
const streamPattern = computed(() => fromTraffic.value?.pattern ?? '')
function openTest(filter: Filter) {
  testing.value = filter
  testOpen.value = true
}
const applyBanner = computed(() => data.value?.apply_error ? applyErrorBanner(data.value.apply_error, data.value.revision) : '')
const applyErrorDetails = computed(() => data.value?.apply_error ? applyErrorCode(data.value.apply_error) : undefined)
const errorLine = computed(() => splitErrorReference(error.value || reconciliationError.value))
async function copyEditingLink() {
  if (!editing.value?.id) return
  try { await navigator.clipboard.writeText(objectLink('filters', editing.value.id)); linkNotice.value = 'Filter link copied to the clipboard.' }
  catch { linkNotice.value = 'Copying the filter link failed.' }
}
/**
 * Deep link `#/filters/:id`: open that exact filter through the existing
 * authenticated by-ID read (the loaded list first, then `GET /filters/{id}`).
 * A missing, expired or unknown ID never opens another filter's data.
 */
async function openDeepLinkFilter() {
  // Vue Router decodes path parameters, so the id is used as-is.
  const id = route.params.id
  if (typeof id !== 'string' || !id) { linkError.value = ''; return }
  if (editing.value?.id === id) return
  linkError.value = ''
  try {
    const local = (data.value?.items ?? []).find(item => item.id === id)
    if (local) { edit(local); return }
    const item = await api<Filter>(`/filters/${encodeURIComponent(id)}`)
    if (typeof item?.id === 'string') edit(item)
    else linkError.value = 'The linked filter is unavailable, expired or unknown.'
  } catch { linkError.value = 'The linked filter is unavailable, expired or unknown.' }
}
watch(() => route.params.id, () => { void openDeepLinkFilter() })
let loadedQuery = ''
const reconciliation = createPendingReconciliation({
  pending: () => data.value?.apply_status === 'pending',
  paused: () => busy.value || document.visibilityState === 'hidden',
  read: () => api<Filters>(`/filters?q=${encodeURIComponent(loadedQuery)}&after=${encodeURIComponent(after.value)}`),
  accept: filters => { data.value = filters; reconciliationError.value = '' },
  failed: cause => { reconciliationError.value = `Application status unavailable: ${errorMessage(cause)}` },
})
onBeforeUnmount(() => reconciliation.stop())
const sortOptions = [{ key: 'created_at', label: 'Creation date' }, { key: 'created_by', label: 'Author' }, { key: 'hit_count', label: 'Hits' }, { key: 'priority', label: 'Priority' }, { key: 'name', label: 'Name' }]
const serviceHits = computed(() => hitsByService(data.value?.items ?? []))
const serviceRows = computed(() => services.value.map(service => ({ ...service, hits: serviceHits.value[service.id] ?? 0, color: serviceColors.value[service.id] ?? defaultServiceColor(service.id) })))
const visible = computed(() => visibleFilters(data.value?.items ?? [], serviceFilter.value))
const rows = computed(() => [...visible.value].sort((a, b) => {
  switch (sort.value) {
    case 'priority': return b.priority - a.priority
    case 'hit_count': return b.hit_count - a.hit_count
    case 'created_by': return username(a.created_by).localeCompare(username(b.created_by))
    case 'name': return a.name.localeCompare(b.name)
    default: return a.created_at.localeCompare(b.created_at)
  }
}))
async function load(cursor = after.value) {
  reconciliation.invalidate()
  const filterQuery = query.value
  busy.value = true
  error.value = ''
  try {
    const [filters, serviceList] = await Promise.all([
      api<Filters>(`/filters?q=${encodeURIComponent(filterQuery)}&after=${encodeURIComponent(cursor)}`),
      listServices(api),
    ])
    data.value = filters
    loadedQuery = filterQuery
    reconciliationError.value = '' 
    services.value = serviceList.items.flatMap(item => {
      if (typeof item.id !== 'string') return []
      const backend = typeof item.backend === 'object' && item.backend !== null && !Array.isArray(item.backend) ? item.backend as Record<string, unknown> : {}
      return [{
        id: item.id,
        name: typeof item.name === 'string' ? item.name : item.id,
        transport: typeof item.transport === 'string' ? item.transport : 'tcp',
        protocol_id: typeof item.protocol_id === 'string' ? item.protocol_id : 'raw',
        color: typeof item.color === 'string' ? item.color : null,
        backend: backend.kind === 'guard'
          ? { kind: backend.kind, inspection_mode: typeof backend.inspection_mode === 'string' ? backend.inspection_mode : undefined }
          : undefined,
      }]
    })
    after.value = cursor
    selected.value = []
  } catch (cause) { error.value = errorMessage(cause) }
  finally { busy.value = false; reconciliation.resume() }
}
function edit(filter?: Filter) {
  error.value = ''
  editing.value = filter
  editorOpen.value = true
}
async function saveFilter(value: Omit<FilterInput, 'expected_revision'>, draft?: Draft) {
  if (busy.value) return
  reconciliation.invalidate()
  busy.value = true
  error.value = ''
  try {
    const current = await api<ListResponse>('/filters')
    await saveDraft(api, value, current.revision, editing.value?.id, draft)
    editorOpen.value = false
    notice.value = value.mode === 'enforce' ? 'Saved. Enforcement is requested; check the applied revision.' : 'Saved in Shadow (observe only).'
    await load('')
  } catch (cause) { error.value = errorMessage(cause) }
  finally { busy.value = false; reconciliation.resume() }
}
async function mutate(action: () => Promise<unknown>) {
  reconciliation.invalidate()
  busy.value = true
  error.value = ''
  try { await action(); await load() }
  catch (cause) { error.value = errorMessage(cause) }
  finally { busy.value = false; reconciliation.resume() }
}
function toggleSelection(id: string, checked: boolean | 'indeterminate') {
  selected.value = checked === true ? [...new Set([...selected.value, id])] : selected.value.filter(value => value !== id)
}
async function setState(filter: Filter, enabled: boolean) {
  if (busy.value || savingState.value || !data.value || enabled === filter.desired_enabled) return
  const revision = data.value.revision
  savingState.value = filter.id
  try {
    await mutate(() => setFilterEnabled(api, filter.id, enabled, revision))
  } finally { savingState.value = '' }
}
async function bulk(enabled: boolean) {
  if (!selected.value.length || !data.value) { error.value = 'Select filters first'; return }
  const payload = { ids: [...selected.value], enabled, expected_revision: data.value.revision }
  await mutate(() => api('/filters/state', 'PUT', payload))
}
async function remove(filter: Filter) {
  if (!window.confirm('Delete this filter?')) return
  await mutate(async () => {
    // Same contract as Services: delete against a fresh list revision and retry
    // once on a conflict, so a pending apply never reads as "unknown filter".
    await deleteWithFreshRevision({
      id: filter.id,
      list: () => api<ListResponse>('/filters'),
      remove: (id, revision) => api(`/filters/${encodeURIComponent(id)}?expected_revision=${revision}`, 'DELETE'),
    })
  })
}
async function enforce(filter: Filter) {
  await mutate(async () => {
    await enforceSavedFilter(api, filter.id)
    notice.value = 'Enforcement requested. Check the applied revision below.'
  })
}
/** Backend descriptions for every service a rule applies to. */
function backendsFor(filter: Filter) {
  return [filter.service_id, ...(filter.additional_service_ids ?? [])].map(id => services.value.find(service => service.id === id)?.backend)
}
/** Only show enforcement when all selected services support it. */
function enforceable(filter: Filter): boolean {
  const backends = backendsFor(filter)
  return backends.every(b => b?.inspection_mode === 'inline') && actionSupported(String(filter.action.type), backends)
}
onMounted(async () => {
  await load('')
  await openDeepLinkFilter()
  if (route.query.createFromTraffic === '1') {
    const serialized = sessionStorage.getItem('hydra.filter.stream-selection')
    sessionStorage.removeItem('hydra.filter.stream-selection')
    try { fromTraffic.value = parseStreamSelection(serialized ? JSON.parse(serialized) : null) }
    catch { fromTraffic.value = null }
    if (fromTraffic.value && services.value.some(service => service.id === fromTraffic.value?.service_id)) {
      serviceFilter.value = fromTraffic.value.service_id
      edit()
    } else {
      fromTraffic.value = null
      linkError.value = 'The selected stream or service is no longer available. (F12)'
    }
    void router.replace({ path: '/filters', query: { service: serviceFilter.value || undefined } })
    return
  }
  // Deep link `#/filters?service=<id>&create=1`: preselect the sidebar and open
  // a new filter for that service. An unknown ID reports itself instead of
  // silently opening another service's editor.
  const serviceId = route.query.service
  if (typeof serviceId === 'string' && serviceId) {
    if (services.value.some(service => service.id === serviceId)) {
      serviceFilter.value = serviceId
      if (route.query.create === '1') {
        edit()
        void router.replace({ path: '/filters', query: { service: serviceId } })
      }
    } else linkError.value = 'The linked service is unknown. (F12)'
  }
})
</script>

<template>
  <section class="space-y-4">
    <FilterEditorDialog v-model:open="editorOpen" :busy="busy" :error="error" :services="services" :filter="editing" :live-events="liveEvents" :initial-service-id="fromTraffic?.service_id" :initial-flow-ids="fromTraffic?.flow_ids" :initial-pattern="streamPattern" :sidebar-service-id="serviceFilter" @save="saveFilter" />
    <FilterTestDialog v-model:open="testOpen" :filter="testing" :service-name="testing ? serviceNames[testing.service_id] ?? testing.service_id : ''" />
    <h1 class="text-2xl font-semibold">Filters</h1>
    <p class="text-sm text-muted-foreground">Choose a service to add a filter. Test checks saved traffic without changing the service.</p>
    <div class="flex flex-wrap items-center gap-3">
      <Input v-model="query" :disabled="busy" class="max-w-xs" placeholder="Search filters" aria-label="Search filters" @change="load('')" />
      <p v-if="data" class="text-sm text-muted-foreground">{{ applyStatusLabel(data.apply_status) }}<template v-if="data.applied_revision"> · Guard is running change {{ data.applied_revision }}</template><template v-if="data.applied_revision!==data.revision"> (saved change {{ data.revision }} is not applied yet)</template></p>
      <Button :disabled="busy" @click="edit()">Add filter</Button><Button variant="outline" :disabled="busy" @click="load()">Refresh</Button>
      <Select v-model="sort"><SelectTrigger class="w-44" aria-label="Sort filters"><SelectValue /></SelectTrigger><SelectContent><SelectItem v-for="option in sortOptions" :key="option.key" :value="option.key">{{ option.label }}</SelectItem></SelectContent></Select>
      <Button variant="outline" :disabled="busy || !selected.length" @click="bulk(true)">Enable selected</Button><Button variant="outline" :disabled="busy || !selected.length" @click="bulk(false)">Disable selected</Button>
      <Button variant="outline" :disabled="busy || !data?.items.length" @click="selected = data?.items.map(item => item.id) ?? []">Select page</Button>
    </div>
    <div v-if="applyBanner" role="alert" class="text-sm text-destructive" data-apply-error-banner>{{ applyBanner }}<details v-if="applyErrorDetails" class="mt-1 text-xs text-muted-foreground"><summary class="cursor-pointer">Details</summary><code>{{ applyErrorDetails }}</code></details></div>
    <p v-if="errorLine.sentence" role="alert" class="text-sm text-destructive">{{ errorLine.sentence }}<details v-if="errorLine.reference" class="mt-1 text-xs text-muted-foreground"><summary class="cursor-pointer">Details</summary><code>Reference: {{ errorLine.reference }}</code></details></p>
    <p v-if="linkError" role="alert" class="text-sm text-destructive">{{ linkError }}</p>
    <p v-if="notice" role="status">{{ notice }}</p>
    <p v-if="linkNotice" role="status" class="text-sm text-muted-foreground">{{ linkNotice }}</p>
    <p v-if="busy" role="status">Loading filters…</p>
    <div class="flex items-start gap-3">
      <aside v-if="services.length" aria-label="Services" class="w-64 shrink-0 overflow-hidden rounded-md border">
        <button type="button" class="flex w-full items-center gap-2 border-b px-2 py-2 text-left text-sm" :class="serviceFilter === '' ? 'bg-secondary' : ''" @click="serviceFilter = ''">
          <span class="flex-1 truncate">All services</span><span class="text-xs tabular-nums text-muted-foreground">Filters: {{ (data?.items ?? []).length }}</span>
        </button>
        <button v-for="service in serviceRows" :key="service.id" type="button" class="flex w-full items-center gap-2 border-b px-2 py-2 text-left text-sm last:border-b-0" :class="serviceFilter === service.id ? 'bg-secondary' : ''" @click="serviceFilter = service.id">
          <span class="size-2 shrink-0 rounded-full" :style="{ background: service.color }" aria-hidden="true" />
          <span class="min-w-0 flex-1 break-words text-left">{{ service.name }}</span><span class="shrink-0 text-xs tabular-nums text-muted-foreground">Hits: {{ service.hits }}</span>
        </button>
      </aside>
      <div class="min-w-0 flex-1 space-y-3">
      <p v-if="data && !rows.length" class="text-muted-foreground">{{ serviceFilter ? 'No filters for this service.' : 'No filters yet.' }}</p>
      <div v-if="rows.length" aria-label="Filter rules" class="rounded-md border">
      <FilterRow v-for="row in rows" :key="row.id" :filter="row" :service-name="[row.service_id, ...(row.additional_service_ids ?? [])].map(id => serviceNames[id] ?? id).join(', ')" :service-color="serviceColors[row.service_id] ?? defaultServiceColor(row.service_id)" :selected="selected.includes(row.id)" :disabled="busy || Boolean(savingState)" :saving="savingState === row.id" :apply-status="reconciliationError ? 'error' : data?.apply_status ?? ''" :enforceable="enforceable(row)" @select="toggleSelection(row.id, $event)" @state="setState(row, $event)" @edit="edit(row)" @test="openTest(row)" @enforce="enforce(row)" @remove="remove(row)" />
      </div>
      </div>
    </div>
    <div class="flex gap-2"><Button v-if="after" variant="outline" :disabled="busy" @click="load('')">First page</Button><Button v-if="data?.next_cursor" variant="outline" :disabled="busy" @click="load(data.next_cursor)">Next page</Button></div>
    <Teleport to="body"><div v-if="editorOpen && editing?.id" class="fixed bottom-4 right-4 z-[60]"><Button variant="outline" size="sm" @click="copyEditingLink">Copy link</Button></div></Teleport>
  </section>
</template>
