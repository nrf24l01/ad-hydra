<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { Button } from '@/components/ui/button'
import { events, type LiveState } from '@/shared/api/client'
import { parseEventFrame } from '@/shared/api/sse'
import FlowConversation from '@/features/traffic/FlowConversation.vue'
import { streamLabel } from '@/features/traffic/traffic'
import { trafficEvent } from '@/features/traffic/live'
import { previewVerdict, type StreamPreviewResult } from './previewApi'

export type { StreamPreviewResult }

const props = defineProps<{
  flowIds: string[]
  protocolId: string
  serviceName?: string
  python: boolean
  results: StreamPreviewResult[]
  busy: boolean
  error: string
  enabled: boolean
  mode: string
  /** False in farm mode: no /traffic/events/stream exists to connect to. */
  liveEvents: boolean
}>()
const emit = defineEmits<{ closed: [] }>()
const selected = ref('')
const labels = ref(new Map<string, string>())
const conversation = ref<InstanceType<typeof FlowConversation>>()
const liveState = ref<LiveState>('connecting')
const resultsById = computed(() => new Map(props.results.map(result => [result.flow_id, result])))
const controller = new AbortController()
watch(() => props.flowIds, ids => {
  if (!ids.includes(selected.value)) selected.value = ids[0] ?? ''
}, { immediate: true })
function status(id: string): string {
  if (props.python) return 'Python filters need a live checker. Stored previews are unavailable.'
  if (!props.enabled) return 'Filter disabled'
  if (props.busy) return 'Updating preview…'
  const result = resultsById.value.get(id)
  if (!result) return props.error ? 'Preview unavailable' : 'Enter a pattern to preview matches.'
  if (result.state === 'active') return 'Waiting for this stream to close.'
  return previewVerdict(result, props.mode)
}
onMounted(() => {
  if (!props.liveEvents) return
  void events(frame => {
    try {
      if (parseEventFrame(frame)?.event === 'loss') { conversation.value?.resync(); return }
      const event = trafficEvent(frame)
      if (event?.kind === 'flow_closed' && props.flowIds.includes(event.flow_id)) emit('closed')
      if (event?.kind === 'event_loss') conversation.value?.resync()
      else if (event?.flow_id === selected.value) conversation.value?.receive(event)
    } catch { conversation.value?.resync() }
  }, controller.signal, state => {
    liveState.value = state
    if (state === 'live') conversation.value?.resync()
  })
})
onUnmounted(() => controller.abort())
</script>

<template>
  <section id="filter-stream-workspace" aria-label="Selected streams" class="flex min-h-[480px] min-w-0 flex-col overflow-hidden rounded-md border lg:min-h-0">
    <header class="shrink-0 space-y-2 border-b p-3">
      <div class="flex items-center justify-between gap-2"><h3 class="font-medium">Selected streams ({{ flowIds.length }})</h3><span class="text-xs text-muted-foreground">{{ liveState === 'live' ? 'Live' : 'Connecting…' }}</span></div>
      <p class="text-xs text-muted-foreground">Click a stream to inspect it while editing the filter.</p>
      <div class="max-h-40 space-y-1 overflow-y-auto">
        <Button v-for="(id,index) in flowIds" :key="id" type="button" variant="ghost" :data-preview-flow-id="id" :aria-pressed="selected === id" :title="id" class="h-auto w-full justify-start whitespace-normal px-2 py-2 text-left" :class="selected === id ? 'bg-accent' : ''" @click="selected = id">
          <span class="min-w-0">
            <span class="block truncate text-xs">{{ labels.get(id) || `Stream ${index+1} · ${id.slice(0,8)}` }}</span>
            <span role="status" class="block text-sm font-medium" :class="resultsById.get(id)?.would_block ? 'text-destructive' : resultsById.get(id)?.matched ? 'text-green-400' : 'text-foreground'">{{ status(id) }}</span>
          </span>
        </Button>
      </div>
      <p v-if="error" role="alert" class="text-sm text-destructive">{{ error }}</p>
    </header>
    <FlowConversation v-if="selected" :key="selected + ':' + protocolId" ref="conversation" class="min-h-0 flex-1" :flow-id="selected" :service-name="serviceName" :protocol-id="protocolId" :show-blocked="true" @loaded="flow => labels.set(flow.flow_id, streamLabel(flow))" />
  </section>
</template>
