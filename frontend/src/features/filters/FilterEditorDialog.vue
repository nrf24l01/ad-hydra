<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import type { FilterInput, Program } from '@/generated/contracts'
import { starter, programError, type Draft } from './programState'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Textarea } from '@/components/ui/textarea'
import RuleGroupEditor from './RuleGroupEditor.vue'
import { createGroup, fromExpression, toExpression, type Group } from './ruleBuilder'
import { defaultActionTypeFor, defaultModeFor, escapeRegex, expressionFromRow, rowFromExpression, type RowDirection } from './filterRow'
import {
  DEFAULT_INSPECTION,
  PACKET_ENFORCEMENT_BANNER,
  STREAM_WINDOW_MAX_BYTES,
  STREAM_WINDOW_MIN_BYTES,
  guardInspectionPayloadPart,
  supportsDropPacket,
  validateInspectionDraft,
  type InspectionDraft,
} from './inspection'
import CodeEditor from '@/components/CodeEditor.vue'
import { fieldsForService } from './fieldCatalog'
import type { RuleField } from './ruleBuilder'
import { api, ApiError, errorMessage } from '@/shared/api/client'
import FilterStreamWorkspace from './FilterStreamWorkspace.vue'
import { previewDraft, type StreamPreviewResult } from './previewApi'
import { createPreviewScheduler } from './previewScheduler'
import { serviceProtocol } from '@/features/traffic/traffic'

export interface FilterRecord extends Omit<FilterInput, 'expected_revision'> {
  id: string
  created_at: string
  created_by: string
  hit_count: number
}
interface ServiceOption { id: string; name: string; transport: string; protocol_id: string; backend?: { kind: 'guard'; inspection_mode?: string } }
const props = defineProps<{ open: boolean; busy: boolean; error: string; services: ServiceOption[]; filter?: FilterRecord; initialServiceId?: string; initialFlowIds?: string[]; initialPattern?: string; sidebarServiceId?: string; liveEvents?: boolean }>()
const emit = defineEmits<{ 'update:open': [value: boolean]; save: [value: Omit<FilterInput, 'expected_revision'>, draft?: Draft] }>()
const isOpen = computed({ get: () => props.open, set: value => { if (!props.busy) emit('update:open', value) } })
const hasSelectedStreams = computed(() => Boolean(props.initialFlowIds?.length))
const streamProtocol = computed(() => {
  const service = props.services.find(item => item.id === props.initialServiceId)
  return service ? serviceProtocol(service) : 'raw'
})
const selectedServices = computed(() => props.services.filter(service =>
  service.id === form.service_id || form.additional_service_ids.includes(service.id),
))
const selectedBackends = computed(() => selectedServices.value.map(service => service.backend))
const allGuardServices = computed(() =>
  selectedServices.value.length > 0 && selectedServices.value.every(service => service.backend?.kind === 'guard'),
)
const allGuardInline = computed(() => supportsDropPacket(selectedBackends.value))
const showInspectionControls = computed(() => allGuardServices.value)
const inspection = reactive<InspectionDraft>({ ...DEFAULT_INSPECTION })
const inspectionError = computed(() => validateInspectionDraft(
  inspection,
  selectedServices.value.map(service => service.transport === 'udp' ? 'udp' as const : 'tcp' as const),
  form.actionType === 'drop_packet' && !(isPythonRule.value && inspection.scope === 'datagram'),
))
const inspectionSection = computed(() => ({
  scopes: [
    { value: 'packet_payload', label: 'Packet payload (one packet)' },
    { value: 'datagram', label: 'Datagram (whole UDP datagram)' },
    { value: 'stream_window', label: 'Stream window (reconstructed direction)' },
  ].filter(option => !isPythonRule.value || option.value !== 'stream_window'),
  directions: [
    { value: 'both', label: 'Both directions' },
    { value: 'client_to_server', label: 'Client to server' },
    { value: 'server_to_client', label: 'Server to client' },
  ] as const,
  fallbacks: [
    { value: 'allow', label: 'Allow (fail open)' },
    { value: 'deny', label: 'Deny (fail closed)' },
  ] as const,
  showWindow: inspection.scope === 'stream_window',
  banner: inspection.scope === 'packet_payload' ? PACKET_ENFORCEMENT_BANNER : '',
}))
const tab = ref<'regex' | 'python'>('regex')
const isPythonRule = computed(() => tab.value === 'python')
const draft = ref<Draft>({ source: starter, expected_sha256: '' })
const loadingSource = ref(false)
const sourceError = ref('')
watch(() => [props.open, props.filter?.id] as const, async ([open, id], _, cleanup) => {
  let cancelled = false
  cleanup(() => { cancelled = true })
  sourceError.value = ''
  loadingSource.value = false
  draft.value = { source: starter, expected_sha256: '' }
  if (!open || !id || props.filter?.filter_type !== 'python') return
  loadingSource.value = true
  try {
    const saved = await api<Program>(`/filters/${encodeURIComponent(id)}/program`)
    if (!cancelled) draft.value = { source: saved.source, expected_sha256: saved.sha256 }
  } catch (cause) {
    if (!cancelled && !(cause instanceof ApiError && cause.status === 404)) sourceError.value = errorMessage(cause)
  } finally { if (!cancelled) loadingSource.value = false }
})
const availableFields = computed<RuleField[]>(() => {
  const catalogs = selectedServices.value.map(service => fieldsForService(service))
  const [first, ...rest] = catalogs
  return (first ?? []).filter(field => rest.every(catalog =>
    catalog.some(other => other.value === field.value && other.kind === field.kind && other.schemaType === field.schemaType),
  ))
})
const supportsTcp = computed(() => selectedServices.value.every(service => service.transport === 'tcp'))
const supportsUdp = computed(() => selectedServices.value.every(service => service.transport === 'udp'))
const supportsHttp = computed(() => selectedServices.value.length > 0 && selectedServices.value.every(service =>
  service.transport === 'tcp' && serviceProtocol(service) === 'http',
))
const supportsChosenAction = computed(() => {
  switch (form.actionType) {
    // Guard services cannot honor HTTP status blocks, TCP close or UDP drop.
    case 'block': return !allGuardServices.value && supportsHttp.value
    case 'drop_connection': return !allGuardServices.value && supportsTcp.value
    case 'drop_datagram': return !allGuardServices.value && supportsUdp.value
    case 'drop_packet': return allGuardInline.value
    default: return true
  }
})
function changeService(id: string, selected: boolean) {
  const ids = form.additional_service_ids.filter(other => other !== id)
  form.additional_service_ids = selected ? [...ids, id] : ids
}
function selectAllServices() {
  form.additional_service_ids = props.services.filter(service => service.id !== form.service_id).map(service => service.id)
}
const defaultField = computed(() => availableFields.value.find(field => !['body.size','transfer.bytes','packet.size','body.size_scope','network.src_ip','network.src_port','network.dst_ip','network.dst_port','transport.kind','direction'].includes(field.value))?.value ?? availableFields.value[0]?.value ?? 'http.path')
const ruleError = ref('')
const expressionEditable = ref(true)
const preservedAction = ref<Record<string, unknown> | null>(null)
const form = reactive({
  service_id: '', additional_service_ids: [] as string[], name: '', description: '', enabled: true, mode: 'enforce', priority: 10,
  actionType: 'block', httpStatus: 403, tag: '', expires: '', rules: createGroup(),
})
function chooseType(type: 'regex' | 'python') {
  if (props.filter || draft.value.filterId || props.busy || type === tab.value) return
  tab.value = type
  ruleError.value = ''
  form.actionType = allGuardInline.value ? 'drop_packet' : 'alert'
  if (type === 'python') {
    inspection.scope = 'packet_payload'
    inspection.window_bytes = null
    if (!allGuardInline.value) form.mode = 'shadow'
  }
  schedulePreview()
}
const patternMode = ref(true)
const row = reactive({ pattern: '', direction: 'both' as RowDirection })
const directionOptions: Array<{ value: RowDirection; label: string }> = [
  { value: 'both', label: 'Both directions' },
  { value: 'client_to_server', label: 'Client to server' },
  { value: 'server_to_client', label: 'Server to client' },
]
function currentExpression(): Record<string, unknown> {
  if (!patternMode.value) return toExpression(form.rules, availableFields.value)
  if (!row.pattern) throw new Error('Enter a pattern')
  // Core validates Rust regex syntax; JS RegExp has different syntax and would
  // reject valid Rust patterns such as `(?i)` and `\z` before they reach it.
  return expressionFromRow({ pattern: row.pattern, direction: row.direction })
}
const previewRows = ref<StreamPreviewResult[]>([])
const previewBusy = ref(false)
const previewError = ref('')
const previewScheduler = createPreviewScheduler(async generation => {
  try {
    if (form.additional_service_ids.length) {
      if (patternMode.value) ensureSharedPattern()
      else ensureSharedFields(form.rules)
    }
    const expression = currentExpression()
    const action: Record<string, unknown> = form.actionType === '__preserve__' && preservedAction.value ? preservedAction.value : form.actionType === 'block'
      ? { type: 'block', http_status: form.httpStatus }
      : form.actionType === 'tag' ? { type: 'tag', tag: form.tag } : { type: form.actionType }
    const payload = buildPayload({ expression, action })
    const response = await previewDraft(api, payload, props.initialFlowIds ?? [])
    if (previewScheduler.isCurrent(generation)) previewRows.value = response.results
  } catch (cause) {
    // An empty simple pattern is a draft state, not an error: stay neutral
    // until the operator types something to preview.
    if (!(cause instanceof Error && cause.message === 'Enter a pattern') && previewScheduler.isCurrent(generation)) {
      previewError.value = errorMessage(cause)
    }
  } finally {
    if (previewScheduler.isCurrent(generation)) previewBusy.value = false
  }
})
function schedulePreview() {
  previewScheduler.dispose()
  previewRows.value = []
  previewError.value = ''
  if (!props.open || isPythonRule.value || !props.initialFlowIds?.length || !form.service_id || (patternMode.value && !row.pattern)) { previewBusy.value = false; return }
  previewBusy.value = true
  previewScheduler.schedule()
}
watch(() => [props.open, form, row, patternMode.value, tab.value, inspection, props.initialFlowIds] as const, schedulePreview, { deep: true })
onBeforeUnmount(() => { previewScheduler.dispose() })
watch(() => [props.open, props.filter, props.services] as const, ([open]) => {
  if (!open) return
  const filter = props.filter
  const action = filter?.action ?? { type: 'alert' }
  const supportedActions = ['block', 'alert', 'log', 'allow', 'drop_connection', 'drop_datagram', 'drop_packet', 'tag']
  const actionType = typeof action.type === 'string' && supportedActions.includes(action.type) ? action.type : filter ? '__preserve__' : 'alert'
  preservedAction.value = actionType === '__preserve__' ? structuredClone(action) : null
  ruleError.value = ''
  expressionEditable.value = true
  const sidebarService = props.sidebarServiceId && props.services.some(service => service.id === props.sidebarServiceId) ? props.sidebarServiceId : undefined
  form.service_id = filter?.service_id ?? props.initialServiceId ?? sidebarService ?? props.services[0]?.id ?? ''
  form.additional_service_ids = [...(filter?.additional_service_ids ?? [])]
  form.name = filter?.name ?? ''
  form.description = filter?.description ?? ''
  form.enabled = filter?.enabled ?? true
  form.priority = filter?.priority ?? 10
  const chosen = props.services.find(service => service.id === form.service_id)
  form.mode = filter?.mode ?? defaultModeFor(chosen ?? { protocol_id: 'raw', transport: 'tcp' })
  form.actionType = filter ? actionType : defaultActionTypeFor(chosen ?? { protocol_id: 'raw', transport: 'tcp' })
  form.httpStatus = typeof action.http_status === 'number' ? action.http_status : 403
  form.tag = typeof action.tag === 'string' ? action.tag : ''
  const localExpiration = filter?.expires_at_ms ? new Date(filter.expires_at_ms - new Date().getTimezoneOffset() * 60_000) : null
  form.expires = localExpiration ? localExpiration.toISOString().slice(0, 16) : ''
  tab.value = filter?.filter_type === 'python' ? 'python' : 'regex'
  const savedRow = filter ? rowFromExpression(filter.expression) : null
  patternMode.value = filter ? Boolean(savedRow) : true
  row.pattern = savedRow?.pattern ?? (filter ? '' : escapeRegex(props.initialPattern ?? ''))
  row.direction = savedRow?.direction ?? 'both'
  // Guard content-inspection parameters from a saved rule; defaults otherwise.
  const savedInspection = filter?.inspection
  inspection.scope = typeof savedInspection?.scope === 'string' && ['packet_payload', 'datagram', 'stream_window'].includes(savedInspection.scope)
    ? savedInspection.scope as InspectionDraft['scope'] : DEFAULT_INSPECTION.scope
  inspection.direction = typeof savedInspection?.direction === 'string' && ['both', 'client_to_server', 'server_to_client'].includes(savedInspection.direction)
    ? savedInspection.direction as InspectionDraft['direction'] : DEFAULT_INSPECTION.direction
  inspection.on_incomplete = savedInspection?.on_incomplete === 'deny' ? 'deny' : 'allow'
  inspection.on_error = savedInspection?.on_error === 'deny' ? 'deny' : 'allow'
  inspection.window_bytes = typeof savedInspection?.window_bytes === 'number' ? savedInspection.window_bytes : null
  if (isPythonRule.value) return
  try { form.rules = filter ? fromExpression(filter.expression) : createGroup('all', defaultField.value, availableFields.value) }
  catch {
    form.rules = createGroup()
    expressionEditable.value = false
    ruleError.value = 'This saved expression is outside the visual builder format; saving is disabled to preserve it.'
  }
})
function ensureSharedFields(node: import('./ruleBuilder').RuleNode) {
  if (node.kind === 'group') {
    for (const child of node.children) ensureSharedFields(child)
    return
  }
  if (!availableFields.value.some(field => field.value === node.field)) {
    throw new Error(`Field ${node.field} is not available on every selected service.`)
  }
}
function ensureSharedPattern() {
  if (!availableFields.value.some(field => field.value === 'stream.text')) {
    throw new Error('Raw stream text is not available on every selected service.')
  }
}

function save() {

  if (!expressionEditable.value || loadingSource.value || sourceError.value || props.busy) return
  if (isPythonRule.value) {
    ruleError.value = programError(draft.value.source)
    if (!allGuardServices.value) ruleError.value = 'Select a Guard service.'
    if (inspection.scope === 'stream_window') ruleError.value = 'Python requires a packet or datagram scope.'
    if (form.mode === 'enforce' && !allGuardInline.value) ruleError.value = 'Choose Shadow or select only INLINE services.'
    if (ruleError.value) return
  }
  if (!supportsChosenAction.value) {
    ruleError.value = 'Choose an action supported by every selected service.'
    return
  }
  if (showInspectionControls.value) {
    const inspectionProblem = inspectionError.value
    if (inspectionProblem) { ruleError.value = inspectionProblem; return }
  }
  let expression: Record<string, unknown>
  try {
    if (!isPythonRule.value && form.additional_service_ids.length) {
      if (patternMode.value) ensureSharedPattern()
      else ensureSharedFields(form.rules)
    }
    // The wire rule requires an expression. Python verdicts bypass this field.
    expression = isPythonRule.value ? props.filter?.expression ?? { field: 'direction', op: 'eq', value: { type: 'string', value: 'client_to_server' } } : currentExpression()
    ruleError.value = ''
  }
  catch (cause) { ruleError.value = cause instanceof Error ? cause.message : 'Invalid rules'; return }
  const action: Record<string, unknown> = form.actionType === '__preserve__' && preservedAction.value ? preservedAction.value : form.actionType === 'block'
    ? { type: 'block', http_status: form.httpStatus }
    : form.actionType === 'tag' ? { type: 'tag', tag: form.tag }
      : { type: form.actionType }
  emit('save', buildPayload({ expression, action }), isPythonRule.value ? draft.value : undefined)
}
watch(allGuardInline, inline => {
  if (isPythonRule.value && !props.filter) {
    form.actionType = inline ? 'drop_packet' : 'alert'
    if (!inline) form.mode = 'shadow'
  }
})
watch(() => form.service_id, id => {
  if (form.additional_service_ids.includes(id)) changeService(id, false)
  if (isPythonRule.value) return
  if (!props.filter && availableFields.value.length) form.rules = createGroup('all', defaultField.value, availableFields.value)
  const chosen = props.services.find(service => service.id === id)
  if (!props.filter && chosen && ['drop_connection', 'drop_datagram', 'drop_packet', 'block'].includes(form.actionType)) {
    form.actionType = defaultActionTypeFor(chosen)
    form.mode = defaultModeFor(chosen)
  }
})
function buildPayload(overrides: Record<string, unknown>): Omit<FilterInput, 'expected_revision'> {
  const expires = form.expires ? new Date(form.expires).getTime() : null
  // Guard content rules declare their byte source explicitly; legacy rows keep
  // the legacy shape (no filter_type, no inspection) unchanged. An existing
  // python rule keeps its checker-decided type instead of being rewritten.
  const guardInspection = guardInspectionPayloadPart(tab.value, showInspectionControls.value, inspection)
  return {
    service_id: form.service_id, additional_service_ids: form.additional_service_ids, name: form.name, description: form.description,
    enabled: form.enabled, mode: form.mode, priority: form.priority,
    expression: overrides.expression as Record<string, unknown> ?? toExpression(form.rules, availableFields.value),
    action: overrides.action as Record<string, unknown> ?? { type: 'block', http_status: form.httpStatus },
    backend: 'userspace', expires_at_ms: Number.isFinite(expires) ? expires : null,
    ...guardInspection,
  }
}
</script>

<template>
  <Dialog v-model:open="isOpen">
    <DialogContent :class="hasSelectedStreams ? 'flex h-[94dvh] w-[96vw] max-w-[1800px] flex-col overflow-hidden' : 'max-h-[90vh] max-w-4xl overflow-y-auto'">
      <DialogHeader>
        <DialogTitle>{{ filter ? 'Edit filter' : 'New filter' }}</DialogTitle>
        <DialogDescription>{{ form.mode === 'shadow' ? 'Record matches without blocking traffic.' : 'Enabled filters take effect once applied.' }}</DialogDescription>
      </DialogHeader>
      <div :class="hasSelectedStreams ? 'grid min-h-0 flex-1 gap-4 overflow-y-auto lg:grid-cols-2 lg:overflow-hidden' : ''">
      <form id="filter-editor-form" class="min-w-0 space-y-5" :class="hasSelectedStreams ? 'lg:overflow-y-auto lg:pr-3' : ''" @submit.prevent="save">
        <div class="flex gap-1" role="group" aria-label="Filter type">
          <Button v-for="kind in (['regex', 'python'] as const)" :key="kind" type="button" size="sm"
            :aria-pressed="tab === kind" :variant="tab === kind ? 'secondary' : 'ghost'"
            :disabled="busy || (tab !== kind && !!(filter || draft.filterId))" @click="chooseType(kind)">
            {{ kind === 'python' ? 'Python' : 'Regex' }}
          </Button>
        </div>

        <div class="grid gap-4 md:grid-cols-2">
          <div class="space-y-2"><Label for="filter-name">Name</Label><Input id="filter-name" v-model="form.name" :required="isPythonRule || !patternMode" :placeholder="patternMode && !isPythonRule ? 'Optional name' : ''" maxlength="256" /></div>
          <div class="space-y-2"><Label>Service</Label><Select v-model="form.service_id" :disabled="hasSelectedStreams"><SelectTrigger aria-label="Filter service"><SelectValue placeholder="Choose service" /></SelectTrigger><SelectContent><SelectItem v-for="service in services" :key="service.id" :value="service.id">{{ service.name }}</SelectItem></SelectContent></Select></div>
          <fieldset v-if="services.length > 1" class="space-y-2 md:col-span-2">
            <legend class="text-sm font-medium">Also apply to</legend>
            <div class="flex gap-2">
              <Button type="button" variant="outline" size="sm" @click="selectAllServices">Select all services</Button>
              <Button v-if="form.additional_service_ids.length" type="button" variant="ghost" size="sm" @click="form.additional_service_ids = []">Clear additional services</Button>
            </div>
            <div class="max-h-36 space-y-2 overflow-y-auto">
              <template v-for="service in services" :key="service.id">
                <label v-if="service.id !== form.service_id" class="flex items-center gap-2 text-sm">
                  <Checkbox :model-value="form.additional_service_ids.includes(service.id)" @update:model-value="changeService(service.id, $event === true)" />
                  {{ service.name }}
                </label>
              </template>
            </div>
            <p class="text-xs text-muted-foreground">The rule editor shows fields available on every selected service.</p>
          </fieldset>
          <div v-if="!allGuardServices || allGuardInline || filter?.mode==='enforce'" class="space-y-2"><Label for="filter-mode">Mode</Label><Select v-model="form.mode"><SelectTrigger id="filter-mode"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="shadow">Shadow (observe only)</SelectItem><SelectItem value="enforce">Enforce</SelectItem></SelectContent></Select></div>
          <div v-if="isPythonRule || !patternMode" class="space-y-2"><Label for="filter-priority">Priority</Label><Input id="filter-priority" v-model.number="form.priority" type="number" min="0" max="1000000" /></div>
          <div v-if="!patternMode" class="space-y-2 md:col-span-2"><Label for="filter-description">Description</Label><Textarea id="filter-description" v-model="form.description" maxlength="4096" rows="2" /></div>
        </div>

        <section v-if="tab === 'regex' && patternMode" class="grid gap-4 md:grid-cols-2">
          <div class="space-y-2 md:col-span-2"><Label for="filter-pattern">Pattern</Label><Input id="filter-pattern" v-model="row.pattern" class="font-mono" placeholder="\.\./" maxlength="1024" /></div>
          <div class="space-y-2"><Label>Direction</Label><Select v-model="row.direction"><SelectTrigger aria-label="Pattern direction"><SelectValue /></SelectTrigger><SelectContent><SelectItem v-for="option in directionOptions" :key="option.value" :value="option.value">{{ option.label }}</SelectItem></SelectContent></Select></div>
          <div class="md:col-span-2"><Button type="button" variant="outline" size="sm" @click="patternMode = false">Advanced expression</Button></div>
        </section>
        <section v-else-if="tab === 'regex'" class="space-y-2" :aria-disabled="!expressionEditable">
          <div><h3 class="font-medium">Match conditions</h3><p class="text-sm text-muted-foreground">Groups add parentheses. Choose whether all or any conditions inside a group must match. Each condition has its own direction.</p></div>
          <RuleGroupEditor :group="form.rules" :fields="availableFields" />
          <p v-if="allGuardInline" class="text-sm text-muted-foreground">For exact bytes, choose Raw bytes (hex) → contains bytes → Drop packet.</p>
          <Button type="button" variant="outline" size="sm" @click="patternMode = true">Simple pattern</Button>
        </section>

        <section v-else class="script-editor min-w-0 space-y-2">
          <Label for="python-filter">Python program</Label>
          <p v-if="loadingSource" role="status">Loading program…</p>
          <p v-else-if="sourceError" role="alert" class="text-sm text-destructive">{{ sourceError }}</p>
          <template v-else>
            <p v-if="filter && !draft.expected_sha256" role="note" class="text-sm">No program installed. Until you save, Guard uses the inspection error policy.</p>
            <CodeEditor id="python-filter" v-model="draft.source" aria-label="Python filter source" language="python" :disabled="busy" />
            <p class="text-xs text-muted-foreground">Up to 64 KiB. <code>DROP</code> matches the rule; <code>ACCEPT</code> continues to the next rule.</p>
            <details class="text-sm">
              <summary class="cursor-pointer">hydra_filters reference</summary>
              <p class="mt-2"><code>raw_filter(packet: RawPacket)</code> receives <code>data</code> (bytes), <code>transport</code> (tcp or udp), <code>direction</code>, <code>is_input</code> (true for client → server) and <code>truncated</code>.</p>
              <p>Only raw_filter runs. The later http_filter and history_filter handlers are reserved.</p>
            </details>
          </template>
          <p v-if="draft.filterId" role="status" class="text-sm">A disabled draft was created. Save again to finish.</p>
          <div class="flex flex-wrap items-center gap-4">
            <Label for="python-action">On match</Label>
            <Select v-model="form.actionType"><SelectTrigger id="python-action" class="w-56"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem v-if="allGuardInline" value="drop_packet">Drop packet (INLINE)</SelectItem>
                <SelectItem value="alert">Alert</SelectItem>
                <SelectItem v-if="!['alert', 'drop_packet'].includes(form.actionType)" :value="form.actionType">Keep existing action</SelectItem>
              </SelectContent>
            </Select>
            <label class="flex items-center gap-2 text-sm"><Checkbox v-model="form.enabled" />Enabled</label>
          </div>
        </section>
        <div v-if="tab === 'regex'" class="grid gap-4 md:grid-cols-2">
          <div class="space-y-2"><Label>Action</Label><Select v-model="form.actionType"><SelectTrigger aria-label="Filter action"><SelectValue /></SelectTrigger><SelectContent><SelectItem v-if="!supportsChosenAction && form.actionType !== '__preserve__'" :value="form.actionType" disabled>Action unavailable for selected services</SelectItem><SelectItem v-if="form.actionType === '__preserve__'" value="__preserve__">Keep existing advanced action</SelectItem><SelectItem v-if="!allGuardServices && supportsHttp" value="block">Block HTTP request</SelectItem><SelectItem value="alert">Alert</SelectItem><SelectItem value="log">Log</SelectItem><SelectItem value="allow">Allow</SelectItem><SelectItem v-if="!allGuardServices && supportsTcp" value="drop_connection">Block transfer (close TCP connection)</SelectItem><SelectItem v-if="!allGuardServices && supportsUdp" value="drop_datagram">Block transfer (drop UDP datagram)</SelectItem><SelectItem v-if="allGuardInline" value="drop_packet">Drop packet (before delivery)</SelectItem><SelectItem value="tag">Tag</SelectItem></SelectContent></Select></div>
          <p v-if="allGuardInline && form.actionType === 'drop_packet' && inspection.scope === 'packet_payload'" class="text-sm text-muted-foreground md:col-span-2">
            With a single IPv4 Inline service, eBPF can check the top rule if it’s set to Enforce with no expiry. Fixed patterns like <code>deny[0-9]{3}</code> must fit in 1–32 bytes and match within the first 256 incoming payload bytes. Inline checks the full packet on a miss and handles other regexes.
          </p>
          <div v-if="form.actionType === 'block'" class="space-y-2"><Label for="filter-status">HTTP block status</Label><Input id="filter-status" v-model.number="form.httpStatus" type="number" min="400" max="599" /></div>
          <div v-else-if="form.actionType === 'tag'" class="space-y-2"><Label for="filter-tag">Tag</Label><Input id="filter-tag" v-model="form.tag" required maxlength="128" /></div>
          <div v-if="!patternMode" class="space-y-2"><Label for="filter-expires">Expires (optional)</Label><Input id="filter-expires" v-model="form.expires" type="datetime-local" /></div>
          <label class="flex items-center gap-2 self-end pb-2"><Checkbox :model-value="form.enabled" @update:model-value="value => form.enabled = value === true" /><span class="text-sm">Enabled</span></label>
        </div>
        <details v-if="showInspectionControls" :open="!!filter || !!inspectionError" class="space-y-3 rounded-sm border p-3" data-guard-inspection>
          <summary class="cursor-pointer text-sm font-medium">Advanced inspection settings</summary>
          <div class="grid gap-4 md:grid-cols-2">
            <div class="space-y-2"><Label>Scope</Label><Select v-model="inspection.scope"><SelectTrigger aria-label="Inspection scope"><SelectValue /></SelectTrigger><SelectContent><SelectItem v-for="option in inspectionSection.scopes" :key="option.value" :value="option.value">{{ option.label }}</SelectItem></SelectContent></Select></div>
            <div class="space-y-2"><Label>Inspection direction</Label><Select v-model="inspection.direction"><SelectTrigger aria-label="Inspection direction"><SelectValue /></SelectTrigger><SelectContent><SelectItem v-for="option in inspectionSection.directions" :key="option.value" :value="option.value">{{ option.label }}</SelectItem></SelectContent></Select></div>
            <div v-if="inspectionSection.showWindow" class="space-y-2"><Label for="inspection-window">Window size (bytes)</Label><Input id="inspection-window" :model-value="inspection.window_bytes ?? ''" @update:model-value="value => inspection.window_bytes = value === '' || value === null ? null : Number(value)" type="number" :min="STREAM_WINDOW_MIN_BYTES" :max="STREAM_WINDOW_MAX_BYTES" :placeholder="`Empty for the Guard default (${STREAM_WINDOW_MIN_BYTES}–${STREAM_WINDOW_MAX_BYTES} allowed)`" /></div>
            <div class="space-y-2"><Label>On incomplete capture</Label><Select v-model="inspection.on_incomplete"><SelectTrigger aria-label="On incomplete capture"><SelectValue /></SelectTrigger><SelectContent><SelectItem v-for="option in inspectionSection.fallbacks" :key="option.value" :value="option.value">{{ option.label }}</SelectItem></SelectContent></Select></div>
            <div class="space-y-2"><Label>On inspection error</Label><Select v-model="inspection.on_error"><SelectTrigger aria-label="On inspection error"><SelectValue /></SelectTrigger><SelectContent><SelectItem v-for="option in inspectionSection.fallbacks" :key="option.value" :value="option.value">{{ option.label }}</SelectItem></SelectContent></Select></div>
          </div>
          <p v-if="isPythonRule" role="note" class="text-xs text-sky-400">
            On an INLINE inspection error or timeout, Allow releases the packet and Deny drops it. Shadow only records matches.
          </p>
          <p v-if="inspectionSection.banner" role="note" class="text-xs text-amber-400">{{ inspectionSection.banner }}</p>
          <p v-if="inspectionError" role="alert" class="text-xs text-destructive">{{ inspectionError }}</p>
        </details>
        <p v-if="ruleError || error" role="alert" class="text-sm text-destructive">{{ ruleError || error }}</p>
        <DialogFooter><Button type="button" variant="outline" :disabled="busy" @click="isOpen = false">Cancel</Button><Button type="submit" :disabled="busy || loadingSource || !!sourceError || !form.service_id || !expressionEditable">{{ busy ? 'Saving…' : 'Save filter' }}</Button></DialogFooter>
      </form>
      <FilterStreamWorkspace v-if="open && initialFlowIds?.length" :live-events="liveEvents !== false" :flow-ids="initialFlowIds" :protocol-id="streamProtocol" :service-name="selectedServices.find(s => s.id === form.service_id)?.name" :results="previewRows" :busy="previewBusy" :error="previewError" :enabled="form.enabled" :mode="form.mode" :python="isPythonRule" @closed="schedulePreview" />
      </div>
    </DialogContent>
  </Dialog>
</template>

<style scoped>
/* The shared editor is sized for short snippets; a filter script needs room. */
.script-editor :deep(.cm-scroller) { min-height: 22rem; max-height: 30rem; }
.script-editor :deep(.cm-content) { min-height: 22rem; }
</style>
