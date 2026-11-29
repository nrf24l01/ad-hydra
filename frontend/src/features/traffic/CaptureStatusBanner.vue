<script setup lang="ts">
import { onMounted,onUnmounted,ref } from 'vue'
import { Alert,AlertDescription,AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { api } from '@/shared/api/client'
import { captureHaltView,type CaptureHaltView,type CaptureStatus } from './captureStatus'
/**
 * Proxy-wide capture halt banner.
 *
 * Polls the same status endpoint the console shell already uses. Only an
 * explicit `spool_halted: true` renders; a healthy spool, an old Proxy without
 * the additive fields, or a failed status request stays silent. A failed poll
 * keeps the last known halt instead of implying the spool recovered.
 */
const view=ref<CaptureHaltView>()
let timer:ReturnType<typeof setInterval>|undefined,disposed=false,busy=false
async function poll(){
 if(disposed||busy||document.hidden)return
 busy=true
 try{
  const status=await api<{capture?:CaptureStatus|null}>('/system/proxy')
  if(!disposed)view.value=captureHaltView(status.capture)
 }catch{/* Unknown status is never reported as measured health. */}
 finally{busy=false}
}
function visibility(){if(!document.hidden)void poll()}
onMounted(()=>{void poll();timer=setInterval(()=>void poll(),5000);document.addEventListener('visibilitychange',visibility)})
onUnmounted(()=>{disposed=true;if(timer!==undefined)clearInterval(timer);document.removeEventListener('visibilitychange',visibility)})
</script>
<template>
  <Alert v-if="view" variant="destructive" data-capture-halted="true">
    <AlertTitle>{{view.title}}</AlertTitle>
    <AlertDescription>
      <p>{{view.summary}}</p>
      <div v-if="view.rejections||view.haltedFor" class="mt-1 flex flex-wrap items-center gap-2 text-xs">
        <Badge v-if="view.rejections" variant="destructive">{{view.rejections}}</Badge>
        <span v-if="view.haltedFor">Total time halted, all episodes: {{view.haltedFor}}</span>
      </div>
    </AlertDescription>
  </Alert>
</template>
