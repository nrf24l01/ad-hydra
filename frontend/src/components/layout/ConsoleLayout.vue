<script setup lang="ts">
import { ref,onMounted,onUnmounted } from 'vue'
import { useRoute,useRouter } from 'vue-router'
import { Button } from '@/components/ui/button'
import {loadUserDirectory,clearUserDirectory} from '@/shared/users/directory'
import { api,events,errorMessage } from '@/shared/api/client'
const emit = defineEmits<{status:[value:string,connected:boolean]}>()
const route = useRoute(), router = useRouter(), notice = ref('')
const sections = [{name:'Services',path:'/services'},{name:'Filters',path:'/filters'},{name:'Traffic',path:'/traffic'},{name:'Mirroring',path:'/mirroring'},{name:'Farm',path:'/farm'},{name:'Flags',path:'/flags'},{name:'Users / audit',path:'/users'},{name:'Settings',path:'/settings'}]
const abort = new AbortController()
let mounted=true
let interval: ReturnType<typeof setInterval> | undefined
async function status() {
 try {
  const s = await api<{installed:boolean;connected:boolean;active_flows:number;dropped_telemetry_events:number;desired_revision:number;applied_revision:number;applied_rules_revision:number;last_error?:string|null}>('/system/guard')
  if(!mounted)return
  const installed = s.installed && s.connected
  const degraded = s.last_error ? ` · last error: ${s.last_error}` : ''
  emit('status',`Guard ${installed?'connected':'not connected'} · ${s.active_flows} flows · ${s.dropped_telemetry_events} telemetry lost · revision ${s.applied_revision}/${s.applied_rules_revision}${degraded}`,installed)
 } catch (e) { if(mounted){notice.value = errorMessage(e);emit('status','Guard connection unavailable',false)} }
}
onMounted(() => {
 void loadUserDirectory().catch(e=>{notice.value=errorMessage(e)})
 void status(); interval = setInterval(() => void status(),5000)
 void events(frame => {
  if (frame.startsWith('event: loss')) notice.value = 'Live events were dropped. Refresh traffic.'
  const line = frame.split('\n').find(x => x.startsWith('data:'))
  if (line) try {
   const data: unknown = JSON.parse(line.slice(5))
   if (data && typeof data === 'object' && 'kind' in data && data.kind === 'event_loss') notice.value = 'Inspection reported lost events. Refresh traffic for details.'
  } catch { /* Invalid metadata never enters the DOM. */ }
 },abort.signal)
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
