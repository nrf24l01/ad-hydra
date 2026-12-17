<script setup lang="ts">
import { computed,ref,onMounted,onUnmounted,watch } from 'vue'
import { useRoute,useRouter } from 'vue-router'
import { Button } from '@/components/ui/button'
import {loadUserDirectory,clearUserDirectory} from '@/shared/users/directory'
import { api,events,errorMessage } from '@/shared/api/client'
import { isTransientGuardTimeout } from '@/shared/api/errors'
import { FARM_MODE_HEADER, liveEventsAllowed, visibleSections, type ConsoleMode } from '@/app/consoleMode'
const props = defineProps<{ mode?: ConsoleMode; modeKnown?: boolean }>()
const emit = defineEmits<{status:[value:string,connected:boolean]}>()
const route = useRoute(), router = useRouter(), notice = ref('')
const sections = computed(()=>visibleSections(props.mode ?? 'full'))
const farmOnly = computed(()=>props.mode === 'farm')
// The mode is read after sign-in. Until it is known, start nothing that depends on it.
const settled = computed(()=>props.modeKnown !== false)
const abort = new AbortController()
let mounted=true
let interval: ReturnType<typeof setInterval> | undefined
async function status() {
  if(farmOnly.value){
    // No Guard connection exists in farm mode; report the mode, never a red warning.
    if(mounted) emit('status',FARM_MODE_HEADER,true)
    return
  }
  try {
    const s = await api<{installed:boolean;connected:boolean;active_flows:number;dropped_telemetry_events:number;desired_revision:number;applied_revision:number;applied_rules_revision:number;last_error?:string|null}>('/system/guard')
    if(!mounted)return
    const installed = s.installed && s.connected
    const dropped = Number(s.dropped_telemetry_events) || 0
    const lost = dropped > 0 ? ` · ${dropped} diagnostic events lost` : ''
    if (isTransientGuardTimeout(s.last_error)) {
     emit('status',`Guard status delayed · checking again automatically (S04)${lost}`,installed)
     return
    }
    const degraded = s.last_error ? ` · last error: ${s.last_error}` : ''
    emit('status',`Guard ${installed?'connected':'not connected'} · watching ${s.active_flows} live streams · changes applied ${s.applied_revision}/${s.applied_rules_revision}${lost}${degraded}`,installed)
  } catch (e) { if(mounted){notice.value = errorMessage(e);emit('status','Guard connection unavailable',false)} }
}
onMounted(() => {
  void loadUserDirectory().catch(e=>{notice.value=errorMessage(e)})
  // The header must show the live Guard state: one immediate poll, then the
  // interval (5 s) keeps it current. Guard falling over is visible in the
  // header within one period, not only after a navigation.
  void status()
  interval = setInterval(() => { void status() }, 5000)
})
onUnmounted(() => { mounted=false;clearUserDirectory();abort.abort(); clearInterval(interval) })
</script>
<template>
  <section id="console">
  <nav id="nav" aria-label="Console" class="mb-7 flex flex-wrap gap-2"><Button v-for="section in sections" :key="section.path" :variant="route.path===section.path?'secondary':'ghost'" :aria-current="String(route.path===section.path)" @click="router.push(section.path)">{{section.name}}</Button></nav>
  <p v-if="notice" role="status" class="mb-4 text-sm text-muted-foreground">{{notice}} <Button variant="ghost" size="sm" @click="notice=''">Dismiss</Button></p>
  <div id="page"><RouterView/></div>
  </section>
</template>