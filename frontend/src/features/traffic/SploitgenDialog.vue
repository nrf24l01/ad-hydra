<script setup lang="ts">
/**
 * The exploit editor: four tabs from one stream, the values and steps with
 * their edits, a seed and shuffle, and the script as text the operator can
 * change before it leaves Hydra.
 *
 * Editing an edit, the seed, shuffle or the tab regenerates and overwrites
 * the editor; Copy and Download take the editor as it stands.
 */
import { computed, ref, watch, onBeforeUnmount } from 'vue'
import { api } from '@/shared/api/client'
import type { Backend, Edit, ExploitView, ValueView } from '@/generated/contracts'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { ApiError } from '@/shared/api/client'
import { Latest, addFarmService, addToFarm, farmRuns, farmServiceOf, finished, generateExploit, runAgainstAllTeams, type FarmRun } from './exploitApi'

const props = defineProps<{ open: boolean; flowId: string }>()
const emit = defineEmits<{ close: []; saved: [value: { exploit_id: string; version: string }] }>()

const TABS: { id: Backend; label: string }[] = [
  { id: 'requests', label: 'requests' },
  { id: 'pwntools', label: 'pwntools' },
  { id: 'adkit', label: 'adkit' },
  { id: 'raw', label: 'raw' },
]
/** The label of a kind, as the operator reads it. */
const KIND_LABELS: Record<string, string> = {
  nick: 'A fresh account name',
  password: 'A fresh password',
  email: 'A fresh e-mail address',
  own_flag: 'Our own flag',
  session: 'The session the service sets',
  extracted: 'Read from an earlier answer',
  derived: 'Computed from another value',
  time: 'The current time',
  random: 'A random value of the same shape',
  custom: 'A value the operator sets',
  literal: 'Sent as captured',
  payload: 'Part of the attack: never changed',
}

const tab = ref<Backend>('requests')
const name = ref('')
const seed = ref('')
const shuffle = ref(false)
const edits = ref<Edit[]>([])
const view = ref<ExploitView | null>(null)
const text = ref('')
const error = ref('')
const loading = ref(false)
const saving = ref(false)
const saved = ref('')
const copied = ref('')
/** One per regeneration: only the newest answer is applied. */
const latest = new Latest()

/** The editor differs from what was generated. */
const edited = computed(() => view.value !== null && text.value !== view.value.script)
const needsAdkit = computed(() => tab.value !== 'raw')
const flowName = computed(() => (name.value.trim() ? `${name.value.trim()}` : 'exploit'))

/** Regenerate on every choice; the text follows unless the operator edited it. */
watch([tab, seed, shuffle, edits, () => props.open, () => props.flowId], regenerate, { deep: true })

async function regenerate() {
  if (!props.open || !props.flowId) return
  const isCurrent = latest.begin()
  loading.value = true
  error.value = ''
  try {
    const request: { backend: Backend; edits: Edit[]; shuffle: boolean; seed?: number } = {
      backend: tab.value,
      edits: edits.value,
      shuffle: shuffle.value,
    }
    if (seed.value.trim() && Number.isSafeInteger(Number(seed.value))) request.seed = Number(seed.value)
    const next = await generateExploit(props.flowId, request)
    // A newer choice was made while this answer was on its way: drop it.
    if (!isCurrent()) return
    view.value = next
    text.value = next.script
    // The exploit in Farm is the one before this change: it keeps its id and
    // revision, so the next save becomes a new version of it.
    if (savedId.value) {
      savedChanged.value = true
      saved.value = ''
    }
    if (!name.value) name.value = suggestedName()
  } catch (cause) {
    if (isCurrent()) error.value = cause instanceof Error ? cause.message : 'The exploit could not be generated.'
  } finally {
    if (isCurrent()) loading.value = false
  }
}

/** The request a raw line belongs to; an older Core sends none. */
function rawRequestOf(line: { hex: string }): string {
  return (line as { request?: string }).request ?? ''
}

function suggestedName(): string {
  const step = view.value?.steps.find(item => !item.excluded)
  const target = step?.summary.split(' ')[1] ?? 'exploit'
  const word = target.split('/').filter(Boolean)[0] ?? 'exploit'
  return `${word}-${tab.value}`.replace(/[^A-Za-z0-9_-]/g, '-').slice(0, 64)
}

// ---- edits ------------------------------------------------------------------

function editFor(path: string): Edit | undefined {
  return edits.value.find(edit => 'path' in edit && edit.path === path)
}

function kindOf(value: ValueView): string {
  const edit = editFor(value.path)
  if (edit?.action === 'payload') return 'payload'
  if (edit?.action === 'kind') return edit.kind
  if (edit?.action === 'custom') return 'custom'
  return value.kind
}

function customOf(value: ValueView): string {
  const edit = editFor(value.path)
  return edit?.action === 'custom' ? edit.value : ''
}

/** Every kind a value can take: its own, the choices Core offers, and the two edits. */
function choicesFor(value: ValueView): string[] {
  const set = new Set([value.kind, ...value.choices, 'payload', 'custom'])
  return [...set]
}

function setKind(value: ValueView, kind: string) {
  drop(value.path)
  if (kind === 'payload') edits.value = [...edits.value, { action: 'payload', path: value.path }]
  else if (kind === 'custom') edits.value = [...edits.value, { action: 'custom', path: value.path, value: value.original }]
  else edits.value = [...edits.value, { action: 'kind', path: value.path, kind }]
}

function setCustom(value: ValueView, text: string) {
  drop(value.path)
  edits.value = [...edits.value, { action: 'custom', path: value.path, value: text }]
}

function drop(path: string) {
  edits.value = edits.value.filter(edit => !('path' in edit && edit.path === path))
}

function stepExcluded(index: number): boolean {
  return edits.value.some(edit => edit.action === 'exclude' && edit.step === index)
}

function toggleStep(index: number, excluded: boolean) {
  edits.value = [
    ...edits.value.filter(edit => !(edit.action === 'exclude' && edit.step === index)),
    ...(excluded ? [{ action: 'exclude' as const, step: index }] : []),
  ]
}

// ---- files ------------------------------------------------------------------

function save(fileName: string, content: string) {
  const url = URL.createObjectURL(new Blob([content], { type: 'text/x-python' }))
  const link = document.createElement('a')
  link.href = url
  link.download = fileName
  link.click()
  URL.revokeObjectURL(url)
}

function download() {
  save(`${flowName.value}.py`, text.value)
  if (view.value?.adkit && needsAdkit.value) save('adkit.py', view.value.adkit)
}

async function copy() {
  try {
    await navigator.clipboard.writeText(text.value)
    copied.value = 'Script copied to the clipboard.'
  } catch {
    copied.value = 'Copying failed. Select the text and copy it.'
  }
}

// ---- Farm -------------------------------------------------------------------

async function addFarm(silent = false): Promise<{ exploit_id: string } | undefined> {
  if (!props.flowId || saving.value) return undefined
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(name.value.trim())) {
    error.value = 'The name must be 1 to 64 letters, digits, - or _.'
    return
  }
  saving.value = true
  error.value = ''
  try {
    const request: { backend: Backend; edits: Edit[]; shuffle: boolean; name: string; seed?: number; revision?: number } = {
      backend: tab.value,
      edits: edits.value,
      shuffle: shuffle.value,
      name: name.value.trim(),
    }
    // Saved before and changed since: a new version of the same exploit.
    if (savedRevision.value) request.revision = savedRevision.value
    if (seed.value.trim() && Number.isSafeInteger(Number(seed.value))) request.seed = Number(seed.value)
    const result = await addToFarm(props.flowId, request)
    serviceMissing.value = ''
    savedId.value = result.exploit_id
    savedRevision.value = result.revision
    savedChanged.value = false
    if (!silent) saved.value = `Saved to Farm as ${result.exploit_id}, version ${result.version}.`
    emit('saved', result)
    return result
  } catch (cause) {
    if (cause instanceof ApiError && cause.code === 'exploitgen_service_not_in_farm') {
      serviceMissing.value = cause.message
      error.value = ''
    } else {
      error.value = cause instanceof Error ? cause.message : 'The exploit could not be saved to Farm.'
    }
    return undefined
  } finally {
    saving.value = false
  }
}

// ---- Test against all teams ---------------------------------------------------

interface TeamRow {
  team: string
  host: string
  flags: string
  result: string
  error: string
  output: string
}

const testing = ref(false)
const testError = ref('')
const rows = ref<TeamRow[]>([])
const testSummary = ref('')
let poll: ReturnType<typeof setInterval> | undefined
let teams: { id: string; name: string; host: string }[] = []

function stopPolling() {
  if (poll) clearInterval(poll)
  poll = undefined
}

/** Save the tab if needed, then run it once against every enabled team. */
async function testAll() {
  if (!props.flowId || testing.value) return
  testing.value = true
  testError.value = ''
  rows.value = []
  testSummary.value = ''
  try {
    // Already saved and unchanged: run that exploit. Otherwise save it first.
    const exploitId =
      savedId.value && !savedChanged.value ? savedId.value : (await addFarm(true))?.exploit_id
    if (!exploitId) return
    teams = await loadTeams()
    await runAgainstAllTeams(exploitId, savedRevision.value)
    await waitForRuns(exploitId)
  } catch (cause) {
    testError.value = cause instanceof Error ? cause.message : 'The test could not be run.'
  } finally {
    testing.value = false
    stopPolling()
  }
}

const savedId = ref('')
/** Farm's revision of the saved exploit; a run and a new version need it. */
const savedRevision = ref(0)
/** The script changed since the exploit was saved: Test saves a new version first. */
const savedChanged = ref(false)
/** Set when the stream's service is not in Farm: offers to add it. */
const serviceMissing = ref('')

async function loadTeams(): Promise<{ id: string; name: string; host: string }[]> {
  const page = (await api<{ items: { id: string; name?: string; host?: string; enabled?: boolean }[] }>('/farm/teams?limit=100')) as { items: { id: string; name?: string; host?: string; enabled?: boolean }[] }
  return (page.items ?? []).filter(team => team.enabled !== false).map(team => ({ id: team.id, name: team.name ?? team.id, host: team.host ?? '' }))
}

/** Poll until the runs of this exploit are all finished, then lay them out per team. */
async function waitForRuns(exploitId: string) {
  const deadline = Date.now() + 120_000
  await new Promise<void>((resolve, reject) => {
    poll = setInterval(async () => {
      if (Date.now() > deadline) {
        stopPolling()
        reject(new Error('The runs did not finish in time.'))
        return
      }
      const runs = await farmRuns(exploitId)
      if (runs.length && runs.every(finished)) {
        stopPolling()
        show(runs)
        resolve()
      }
    }, 1500)
  })
}

function show(runs: FarmRun[]) {
  const out: TeamRow[] = []
  for (const run of runs) {
    // One row per team the run went to; teams without a flag count as zero.
    const counted = new Map((run.flag_counts ?? []).map(entry => [entry.target_id, entry]))
    const teamIds = run.target_ids?.length ? run.target_ids : [...counted.keys()]
    const perTeam = teamIds.length
      ? teamIds.map(id => {
          const count = counted.get(id)
          return { target_id: id, new_flags: count?.new_flags ?? 0, existing_flags: count?.existing_flags ?? 0 }
        })
      : [{ target_id: run.target_id, new_flags: run.new_flags ?? 0, existing_flags: run.existing_flags ?? 0 }]
    for (const entry of perTeam) {
      const team = teams.find(item => item.id === entry.target_id)
      const failed = run.status !== 'succeeded'
      out.push({
        team: team?.name ?? entry.target_id,
        host: team?.host ?? '',
        flags: entry.new_flags + entry.existing_flags ? `${entry.new_flags + entry.existing_flags} flag${entry.new_flags + entry.existing_flags === 1 ? '' : 's'} (${entry.new_flags} new, ${entry.existing_flags} duplicate)` : '—',
        result: failed ? 'error' : 'ok',
        error: failed ? firstError(run) : '',
        output: run.stdout,
      })
    }
  }
  rows.value = out
  const flags = out.reduce((sum, row) => sum + Number(row.flags.split(' ')[0]) || 0, 0)
  const errors = out.filter(row => row.result === 'error').length
  testSummary.value = `${flags} flag${flags === 1 ? '' : 's'} found · ${errors} error${errors === 1 ? '' : 's'}`
}

function firstError(run: FarmRun): string {
  const line = run.stderr.split('\n').find(text => text.trim() && !text.startsWith('[target')) ?? run.stderr.trim()
  return line.replace(/^\s*\w*Error:\s*/, 'error: ').trim().slice(0, 160) || `status: ${run.status}`
}

onBeforeUnmount(stopPolling)

/** Put the stream's service into Farm's catalog, then save the exploit. */
async function addServiceAndFarm() {
  if (saving.value) return
  saving.value = true
  error.value = ''
  try {
    addFarmService(await farmServiceOf(props.flowId))
    serviceMissing.value = ''
  } catch (cause) {
    error.value = cause instanceof Error ? cause.message : 'The service could not be added to Farm.'
  } finally {
    saving.value = false
  }
  await addFarm()
}

function close() {
  // An answer still on its way must not refill a closed window.
  latest.begin()
  copied.value = ''
  saved.value = ''
  savedId.value = ''
  savedRevision.value = 0
  savedChanged.value = false
  serviceMissing.value = ''
  stopPolling()
  emit('close')
}

</script>

<template>
  <Dialog :open="props.open" @update:open="value => { if (!value) close() }">
    <DialogContent class="max-h-[94dvh] max-w-5xl overflow-y-auto" data-testid="sploitgen">
      <DialogHeader>
        <DialogTitle>Sploitgen</DialogTitle>
        <DialogDescription>
          An exploit built from this stream, in the form you choose. Check it, change it, then add it to Farm or run it with
          <code>python3 exploit.py &lt;host&gt; &lt;port&gt;</code>.
        </DialogDescription>
      </DialogHeader>

      <div class="flex flex-wrap items-center gap-2">
        <Label for="sploitgen-name" class="sr-only">Name</Label>
        <Input id="sploitgen-name" v-model="name" maxlength="64" placeholder="name" class="min-w-64 flex-1" data-testid="sploitgen-name" />
        <Button variant="outline" :disabled="loading || saving" data-testid="sploitgen-farm" @click="addFarm()">Add to Farm</Button>
        <Button variant="outline" :disabled="loading || !text" data-testid="sploitgen-download" @click="download">Download</Button>
      </div>

      <div role="tablist" aria-label="Exploit form" class="flex border-b">
        <Button
          v-for="item in TABS"
          :key="item.id"
          role="tab"
          :aria-selected="tab === item.id"
          :variant="tab === item.id ? 'secondary' : 'ghost'"
          class="rounded-none border-b-2 border-transparent data-[selected=true]:border-primary"
          :data-testid="`sploitgen-tab-${item.id}`"
          @click="tab = item.id"
        >{{ item.label }}</Button>
      </div>

      <p v-if="loading" role="status" class="text-sm text-muted-foreground">Generating…</p>
      <p v-else-if="error" role="alert" class="text-sm text-destructive" data-testid="sploitgen-error">{{ error }}</p>

      <template v-if="view && !loading">
        <div class="grid grid-cols-[3rem_1fr] overflow-hidden rounded-md border bg-muted/40">
          <div aria-hidden="true" class="select-none py-3 pl-3 text-right font-mono text-xs leading-6 text-muted-foreground">
            <div v-for="n in text.split('\n').length" :key="n">{{ n }}</div>
          </div>
          <textarea
            v-model="text"
            spellcheck="false"
            aria-label="Exploit script"
            class="min-h-[18rem] resize-y bg-transparent py-3 pr-3 font-mono text-xs leading-6 outline-none"
            data-testid="sploitgen-script"
          />
        </div>
        <p v-if="edited" class="text-xs text-muted-foreground" data-testid="sploitgen-edited">
          You changed the script by hand. A new choice regenerates it and replaces your changes.
        </p>
        <p v-if="view.syntax_ok === false" role="alert" class="text-sm text-destructive">
          The script does not compile as Python. Do not run it; report this stream.
        </p>
        <p v-if="needsAdkit" role="note" class="rounded-md border p-3 text-sm" data-testid="exploit-adkit-note">
          The script imports <code>adkit.py</code>. <strong>Download</strong> saves both files into one folder; keep them together.
        </p>

        <details v-if="view.raw_view?.length" class="rounded-md border p-3" open data-testid="sploitgen-raw">
          <summary class="cursor-pointer text-sm font-medium">Request bodies, as the script sends them</summary>
          <div class="mt-2 overflow-x-auto font-mono text-xs">
            <table class="w-full border-collapse">
              <thead><tr class="text-muted-foreground"><th class="pr-4 text-left font-normal">offset</th><th class="pr-4 text-left font-normal">hex</th><th class="text-left font-normal">text</th></tr></thead>
              <tbody>
                <template v-for="(line, index) in view.raw_view" :key="`${rawRequestOf(line)}-${line.offset}`">
                <tr v-if="index === 0 || rawRequestOf(view.raw_view[index - 1]!) !== rawRequestOf(line)" class="border-t">
                  <td colspan="3" class="pt-3 font-mono text-muted-foreground">Request {{ rawRequestOf(line) }} · body</td>
                </tr>
                <tr class="align-top">
                  <td class="pr-4 text-muted-foreground">{{ line.offset.toString(16).padStart(4, '0') }}</td>
                  <td class="whitespace-pre pr-4">
                    <template v-for="(byte, i) in line.hex.split(' ')" :key="i">
                      <mark v-if="line.replaced.some(r => line.offset + i >= r.start && line.offset + i < r.end)" class="rounded-sm bg-amber-500/25 text-amber-200">{{ byte }}</mark>
                      <template v-else>{{ byte }}</template>
                    </template>
                  </td>
                  <td class="whitespace-pre">
                    <template v-for="(char, i) in line.text" :key="i">
                      <mark v-if="line.replaced.some(r => line.offset + i >= r.start && line.offset + i < r.end)" class="rounded-sm bg-amber-500/25 text-amber-200">{{ char }}</mark>
                      <template v-else>{{ char }}</template>
                    </template>
                  </td>
                </tr>
                </template>
              </tbody>
            </table>
          </div>
        </details>

        <div class="grid gap-3 lg:grid-cols-2">
          <details class="rounded-md border p-3" open data-testid="sploitgen-values">
            <summary class="cursor-pointer text-sm font-medium">Values ({{ view.values.length }})</summary>
            <div class="mt-2 space-y-2">
              <div v-for="value in view.values" :key="value.path" class="grid grid-cols-[1fr_1fr] items-center gap-2 text-xs">
                <div class="min-w-0">
                  <p class="truncate font-mono" :title="value.path">{{ value.path }}</p>
                  <p class="truncate text-muted-foreground" :title="value.original">as captured: {{ value.original }}</p>
                </div>
                <div class="space-y-1">
                  <select
                    class="w-full rounded-md border bg-background px-2 py-1 text-xs"
                    :aria-label="`What the script does with ${value.path}`"
                    @change="setKind(value, ($event.target as HTMLSelectElement).value)"
                  >
                    <option v-for="kind in choicesFor(value)" :key="kind" :value="kind" :selected="kindOf(value) === kind">{{ KIND_LABELS[kind] ?? kind }}</option>
                  </select>
                  <Input
                    v-if="kindOf(value) === 'custom'"
                    :model-value="customOf(value)"
                    maxlength="4096"
                    aria-label="The value to send"
                    class="h-7 font-mono text-xs"
                    @update:model-value="setCustom(value, String($event))"
                  />
                </div>
              </div>
              <p v-if="!view.values.length" class="text-xs text-muted-foreground">No value is changed.</p>
            </div>
          </details>

          <div class="space-y-3">
            <details class="rounded-md border p-3" open data-testid="sploitgen-steps">
              <summary class="cursor-pointer text-sm font-medium">Steps ({{ view.steps.length }})</summary>
              <ul class="mt-2 space-y-1 text-xs">
                <li v-for="step in view.steps" :key="step.index" class="flex items-center gap-2">
                  <Checkbox :id="`sploitgen-step-${step.index}`" :model-value="!stepExcluded(step.index)" @update:model-value="toggleStep(step.index, !$event)" />
                  <Label :for="`sploitgen-step-${step.index}`" class="font-mono">{{ step.index }} {{ step.summary }}</Label>
                </li>
              </ul>
            </details>
            <div class="grid grid-cols-[1fr_auto] items-end gap-3 rounded-md border p-3">
              <div class="space-y-1">
                <Label for="sploitgen-seed" class="text-xs">Seed</Label>
                <Input id="sploitgen-seed" v-model="seed" inputmode="numeric" placeholder="random" class="h-8 font-mono text-xs" data-testid="sploitgen-seed" />
              </div>
              <div class="flex items-center gap-2 pb-1">
                <Checkbox id="sploitgen-shuffle" v-model="shuffle" />
                <Label for="sploitgen-shuffle" class="text-xs">Shuffle</Label>
              </div>
            </div>
            <details v-if="view.notes.length" class="rounded-md border p-3" data-testid="sploitgen-notes">
              <summary class="cursor-pointer text-sm font-medium">Notes ({{ view.notes.length }})</summary>
              <ul class="mt-2 list-disc space-y-1 pl-5 text-xs text-muted-foreground"><li v-for="note in view.notes" :key="note">{{ note }}</li></ul>
            </details>
            <details v-if="view.report.length" class="rounded-md border p-3" data-testid="sploitgen-report">
              <summary class="cursor-pointer text-sm font-medium">What changes ({{ view.report.length }})</summary>
              <ul class="mt-2 space-y-1 text-xs">
                <li v-for="change in view.report" :key="`${change.step}:${change.path}`" class="grid grid-cols-[1fr_1fr] gap-2">
                  <span class="font-mono">{{ change.path }}: {{ change.original }} → {{ change.replacement }}</span>
                  <span class="text-muted-foreground">{{ change.reason }}</span>
                </li>
              </ul>
            </details>
          </div>
        </div>
      </template>

      <section v-if="view" class="space-y-2 rounded-md border p-3" data-testid="sploitgen-test">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div>
            <p class="text-sm font-medium">Test against all teams</p>
            <p class="text-xs text-muted-foreground">Runs this tab against every enabled enemy team, one run each.</p>
          </div>
          <Button :disabled="testing" data-testid="sploitgen-test-run" @click="testAll">{{ testing ? 'Testing…' : 'Test' }}</Button>
        </div>
        <p v-if="testError" role="alert" class="text-xs text-destructive">{{ testError }}</p>
        <template v-if="rows.length">
          <p class="text-xs text-muted-foreground" data-testid="sploitgen-test-summary">Test finished · {{ testSummary }}</p>
          <table class="w-full text-left text-xs">
            <thead><tr class="text-muted-foreground"><th class="py-1 pr-3 font-normal">Team</th><th class="py-1 pr-3 font-normal">Host</th><th class="py-1 pr-3 font-normal">Flags</th><th class="py-1 font-normal">Result</th></tr></thead>
            <tbody>
              <tr v-for="row in rows" :key="row.team" class="border-t">
                <td class="py-2 pr-3">{{ row.team }}</td>
                <td class="py-2 pr-3 font-mono">{{ row.host }}</td>
                <td class="py-2 pr-3" :class="row.flags.startsWith('—') ? 'text-muted-foreground' : 'text-green-500'">{{ row.flags }}</td>
                <td class="py-2">
                  <details v-if="row.output"><summary class="cursor-pointer" :class="row.result === 'error' ? 'text-destructive' : ''">{{ row.result === 'error' ? row.error : 'ok' }} · Output</summary><pre class="mt-1 max-h-40 overflow-auto whitespace-pre-wrap rounded bg-muted p-2 font-mono text-[11px]">{{ row.output }}</pre></details>
                  <span v-else :class="row.result === 'error' ? 'text-destructive' : ''">{{ row.result === 'error' ? row.error : 'ok' }}</span>
                </td>
              </tr>
            </tbody>
          </table>
        </template>
      </section>

      <p v-if="serviceMissing" role="alert" class="flex flex-wrap items-center gap-2 text-sm text-destructive" data-testid="sploitgen-service-missing">
        <span>{{ serviceMissing }}</span>
        <Button variant="outline" size="sm" :disabled="saving" data-testid="sploitgen-add-service" @click="addServiceAndFarm">Add service to Farm</Button>
      </p>

      <p v-if="saved" role="status" class="text-sm text-muted-foreground" data-testid="sploitgen-saved">{{ saved }}</p>
      <p v-if="copied" role="status" class="text-xs text-muted-foreground">{{ copied }}</p>

      <DialogFooter>
        <Button variant="outline" :disabled="loading" data-testid="sploitgen-regenerate" @click="regenerate">Regenerate</Button>
        <Button variant="outline" :disabled="!text || loading" data-testid="sploitgen-copy" @click="copy">Copy</Button>
        <Button variant="secondary" @click="close">Close</Button>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
