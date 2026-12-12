<script setup lang="ts">
import { computed,defineAsyncComponent,nextTick,onMounted,onUnmounted,ref,watch } from 'vue'
import type { ListResponse,Page } from '@/generated/contracts'
import { api,errorMessage } from '@/shared/api/client'
import { openEditor } from '@/shared/editor'
import DataTable from '@/components/DataTable.vue'
import { Button } from '@/components/ui/button'
import { Alert,AlertDescription } from '@/components/ui/alert'
import { Select,SelectContent,SelectItem,SelectTrigger,SelectValue } from '@/components/ui/select'
import HttpMessage from './HttpMessage.vue'
import CaptureBytes from './CaptureBytes.vue'
import {captureBytesProps,captureCounters,captureView} from './capture'
import {isHttpMessage} from './http'
import {terminalMessages} from './terminal'
const TerminalStream=defineAsyncComponent(()=>import('./TerminalStream.vue'))
import { eventMessage,mergeMessages,type TrafficEvent } from './live'
import { closureReasonText,decoderWarningText,differences,direction,fields,flowByteTotals,flowRows,initialStreamMode,messageDisplayText,messageRows,onlyRawSummaryMessages,record,timestamp,type Flow,type Message } from './traffic'
import { segments } from './highlight'
import { provenanceBadges } from './provenance'
import { hasInspectionHit, inspectionBadge, messageInspection } from './inspection'
import { PACKET_ENFORCEMENT_BANNER } from '@/features/filters/inspection'
import type { WorkspaceStreamSource } from './liveSocket'
const props=defineProps<{flowId:string;flow?:Flow;protocolId?:string;showBlocked?:boolean;flagPattern?:string;wsSource?:WorkspaceStreamSource}>()
const emit=defineEmits<{'configure-tls':[]}>()
const detail=ref<Flow|undefined>(props.wsSource?.flow??props.flow),messages=ref<Message[]>([]),cursor=ref<number|null>()
const usingWs=computed(()=>props.wsSource!==undefined)
const wsLoading=computed(()=>usingWs.value&&props.wsSource?.status==='loading')
const inspect=ref<Message>(),selected=ref<Message>(),comparison=ref<ReturnType<typeof differences>>([]),comparisonTitle=ref('')
const streamBody=ref<HTMLElement>()
const udp=computed(()=>detail.value?.transport===2)
const closureReason=computed(()=>closureReasonText(record(detail.value?.closed).reason))
const rawSummariesOnly=computed(()=>onlyRawSummaryMessages(messages.value))
const rawSummaryMessages=computed(()=>rawSummariesOnly.value?visible.value:[])
const decodedMessages=computed(()=>visible.value)
const mode=ref(initialStreamMode(props.protocolId??'raw')),side=ref<'both'|'1'|'2'>('both'),loading=ref(false),error=ref(''),notice=ref('')
const decoderWarning=computed(()=>decoderWarningText(record(detail.value).decoder_warnings))
const forwardedTotals=computed(()=>flowByteTotals(detail.value))
const visible=computed(()=>messages.value.filter(m=>(props.showBlocked||m.blocked!==true)&&(side.value==='both'||String(m.direction)===side.value)))
const streamCountLabel=computed(()=>rawSummariesOnly.value?`${messages.value.length} raw metadata records`:captureCounters(visible.value).label)
const openCapture=ref<Record<string,boolean>>({})
function capture(message:Message){return captureView(message)}
function provenance(message:Message){return provenanceBadges(message)}
function inspection(message:Message){return messageInspection(message)}
function guardPacketEnforced(message:Message):boolean{
 return provenance(message).source==='Source: Guard'&&hasInspectionHit(inspection(message))
}
function toggleCapture(messageId:string){openCapture.value={...openCapture.value,[messageId]:!openCapture.value[messageId]}}
const terminalTranscript=computed(()=>terminalMessages(visible.value,side.value))
const path=`/traffic/flows/${encodeURIComponent(props.flowId)}`
function applyWsSource(source:WorkspaceStreamSource|undefined) {
 if(!source)return
 if(source.flow)detail.value=source.flow
 messages.value=source.messages
 cursor.value=source.messageCursor??null
}
function refresh(){if(usingWs.value){props.wsSource?.onRefresh?.();return}void load()}
function moreMessages(){if(usingWs.value){props.wsSource?.onMore?.();return}void load(true)}
function messageSegments(message:Message){return segments(messageDisplayText(message),message.flag_spans)}
watch(()=>props.wsSource,applyWsSource,{immediate:true})
let disposed=false,request=0,dirty=false
function receive(event:TrafficEvent) {
 if(event.flow_id!==props.flowId)return
 const message=eventMessage(event)
 const body=streamBody.value,follow=!body||body.scrollHeight-body.scrollTop-body.clientHeight<64
 if(message){messages.value=mergeMessages(messages.value,[message]);if(follow)void nextTick(()=>{if(streamBody.value)streamBody.value.scrollTop=streamBody.value.scrollHeight})}
 if(event.kind==='flow_closed'&&detail.value){detail.value={...detail.value,closed:event,state:'Closed',bytesUp:String(event.bytes_client_to_server??''),bytesDown:String(event.bytes_server_to_client??'')}}
}
function resync(){if(usingWs.value){props.wsSource?.onRefresh?.();return}if(loading.value){dirty=true;return}void load()}
defineExpose({receive,resync})
async function load(more=false) {
 if(usingWs.value)return
 const current=++request;loading.value=true;error.value=''
 try {
  if(more&&messages.value.length>=500)return
  const flow=await api<Record<string,unknown>>(path)
  if(disposed)return
  const received=flowRows({items:[flow],next_cursor:null})[0]
  if(!detail.value?.closed||received?.closed)detail.value=received
  const page=await api<Page>(`${path}/messages?limit=100&include_blocked=${props.showBlocked===true}&newest_first=true${more&&cursor.value?'&after='+cursor.value:''}`)
  if(disposed||current!==request)return
  const initial=!messages.value.length
  messages.value=mergeMessages(messages.value,messageRows(page));cursor.value=page.next_cursor
  if(initial)void nextTick(()=>{if(streamBody.value)streamBody.value.scrollTop=streamBody.value.scrollHeight})
 }catch(e){if(!disposed&&current===request)error.value=errorMessage(e)}
 finally{if(current===request){loading.value=false;if(dirty&&!disposed){dirty=false;void load()}}}
}
function compare(message:Message) {
 if(!selected.value){selected.value=message;comparison.value=[];comparisonTitle.value='';return}
 comparisonTitle.value=`${selected.value.message_id} ↔ ${message.message_id}`
 comparison.value=differences(selected.value,message);selected.value=undefined
}
function createFilter(message:Message,field:string) {
 openEditor('Create filter from saved field',{message_id:message.message_id,field,name:'Saved '+field,action:{type:'alert'}},async value=>{
  const filters=await api<ListResponse>('/filters')
  await api('/filters/from-message','POST',{...value,expected_revision:filters.revision})
  notice.value='Filter saved in Enforce mode. Check the applied revision in Filters.'
 })
}
onMounted(()=>{if(!usingWs.value)void load()})
onUnmounted(()=>{disposed=true;request++})
</script>
<template>
 <section id="traffic-stream" aria-label="Session stream" class="@container flex min-h-0 min-w-0 flex-col">
  <header class="space-y-3 border-b p-4">
   <div class="flex items-start justify-between gap-3"><div class="min-w-0"><h2 class="!m-0 text-base">{{udp?'Follow UDP conversation':'Follow TCP stream'}}</h2><p class="truncate font-mono text-xs text-muted-foreground">{{detail?.client}} ↔ {{detail?.destination}}</p></div><div class="flex flex-wrap justify-end gap-1"><Button variant="ghost" size="sm" :disabled="loading" @click="refresh">Refresh</Button></div></div>
   <p v-if="closureReason" role="status" class="text-xs text-muted-foreground">Connection ended: {{closureReason}}</p>
   <p v-if="decoderWarning" role="status" class="text-xs text-muted-foreground">{{decoderWarning}} <Button size="sm" variant="link" class="h-auto p-0" @click="mode='decoded'">Decoded conversation</Button></p>
   <div class="flex flex-wrap items-center gap-2 text-xs text-muted-foreground"><span>{{detail?.service_id}}</span><span v-if="flow?.has_flag||detail?.has_flag" class="rounded border border-amber-500/60 bg-amber-500/10 px-2 py-1 font-medium text-amber-500">Flag detected</span><span v-if="flow?.blocked||detail?.blocked" class="text-destructive">Blocked</span><span>· {{detail?.state??'Loading'}}</span><span v-if="forwardedTotals">· {{forwardedTotals.bytesUp}} B sent / {{forwardedTotals.bytesDown}} B received</span><span>· {{streamCountLabel}}</span></div>
   <div class="flex flex-wrap gap-2"><Select v-model="mode"><SelectTrigger aria-label="Stream view" class="w-48"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="decoded">Decoded conversation</SelectItem><SelectItem value="terminal">Stream · terminal</SelectItem></SelectContent></Select><Select v-model="side"><SelectTrigger aria-label="Stream direction" class="w-48"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="both">Both directions</SelectItem><SelectItem value="1">Client → server</SelectItem><SelectItem value="2">Server → client</SelectItem></SelectContent></Select></div>
   <p class="truncate text-[10px] text-muted-foreground" :title="flowId">Session {{flowId}} · {{detail?.started}}</p>
  </header>
  <div ref="streamBody" class="min-h-0 flex-1" :class="mode==='terminal'?'flex flex-col gap-3 overflow-hidden p-3':'space-y-3 overflow-auto p-4'">
   <Alert v-if="error" variant="destructive"><AlertDescription>{{error}}</AlertDescription></Alert>
   <Alert v-if="notice"><AlertDescription>{{notice}}</AlertDescription></Alert>
   <template v-if="mode==='terminal'">
    <p v-if="(loading||wsLoading)&&!terminalTranscript.chunks.length" role="status">Loading terminal stream…</p>
    <p v-else-if="!loading&&!wsLoading&&!terminalTranscript.chunks.length" class="text-sm text-muted-foreground">{{protocolId==='utf8'?'Waiting for captured UTF-8 text from either direction…':'Live terminal playback requires the UTF-8 decoder.'}}</p>
    <TerminalStream :chunks="terminalTranscript.chunks" :truncated="terminalTranscript.truncated" :flag-pattern="flagPattern" />
   </template>
   <template v-if="mode==='decoded'">
    <p v-if="messages.length>=500" class="text-xs text-muted-foreground">Showing the latest 500 captured messages in this session.</p>
    <p class="text-xs text-muted-foreground">Captured messages in session order. Parsed fields are supplemental; raw bytes are the primary record. Client traffic is red; server traffic is blue.</p>
    <p v-if="(loading||wsLoading)&&!messages.length" role="status">Loading conversation…</p>
    <details v-if="rawSummariesOnly&&rawSummaryMessages.length" class="rounded-sm border p-3">
     <summary class="cursor-pointer text-xs font-medium">Raw metadata · {{rawSummaryMessages.length}} read summaries</summary>
     <article v-for="message in rawSummaryMessages" :key="message.message_id" class="mt-3 space-y-1">
      <div class="text-[11px] text-muted-foreground">{{direction(message.direction)}} · {{timestamp(message.occurred_ms)}}</div>
      <DataTable :columns="[{key:'key',label:'Field'},{key:'type',label:'Type'},{key:'value',label:'Value'}]" :rows="fields(message)" />
     </article>
    </details>
    <p v-else-if="!loading&&!wsLoading&&!messages.length" class="py-8 text-sm text-muted-foreground">No captured messages were retained for this session. Unknown and encrypted protocols still have session metadata.</p>
    <article v-for="message in decodedMessages" :key="message.message_id" :data-message-id="message.message_id" :data-direction="message.direction" class="rounded-sm border-l-2 p-3 @3xl:w-[78%]" :class="message.direction===1?'border-red-400/60 bg-red-500/5 @3xl:mr-auto':message.direction===2?'border-blue-400/60 bg-blue-500/5 @3xl:ml-auto':'border-border'">
     <div v-if="guardPacketEnforced(message)" data-packet-enforcement-banner role="note" class="mb-1 rounded-sm border border-amber-500/40 bg-amber-500/5 px-2 py-1 text-[11px] text-amber-400">{{PACKET_ENFORCEMENT_BANNER}}</div>
     <div class="mb-1 flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground"><span :class="message.direction===1?'text-red-300':message.direction===2?'text-blue-300':''">{{direction(message.direction)}}</span><span>{{timestamp(message.occurred_ms)}}</span><span>{{message.message_type||message.protocol_id}}</span><span v-if="message.truncated">Truncated</span><span v-if="capture(message).showBytes" data-capture-state>{{capture(message).stateLabel}}</span><span v-if="capture(message).showBytes&&capture(message).bytesLabel">· {{capture(message).bytesLabel}}</span><span v-if="capture(message).showBytes">· Body: {{capture(message).bodyState}}</span><span v-if="provenance(message).source !== 'Source: not reported' || provenance(message).coverage !== 'Unknown'" data-capture-provenance class="flex flex-wrap items-center gap-1" :title="provenance(message).detail"><span>{{provenance(message).source}}</span><span aria-hidden="true">·</span><span>{{provenance(message).coverage}}</span><span v-if="provenance(message).coverage !== 'Complete for scope' && provenance(message).coverage !== 'Unknown'" class="text-amber-400">· not a full-payload verdict source</span></span><template v-if="inspection(message)"><span v-for="hitRecord in inspection(message)!.hits" :key="hitRecord.rule_id" data-inspection-hit class="rounded-sm px-1 font-medium" :class="hitRecord.outcome==='hit'?'bg-amber-500/25 text-amber-300':'bg-muted text-muted-foreground'" :title="hitRecord.reason||hitRecord.action">{{inspectionBadge(hitRecord)}}</span><span v-if="inspection(message)!.hitsTruncated" class="text-amber-400">· more inspection records were dropped</span></template></div>
     <HttpMessage v-if="isHttpMessage(message)" :message="message" @bytes="mode='decoded'" />
     <pre v-else class="!max-h-none !rounded-none !border-0 !bg-transparent !p-0 font-mono !text-[13px] !leading-6"><template v-for="(part,index) in messageSegments(message)" :key="index"><mark v-if="part.flag" class="rounded-sm bg-amber-500/25 px-0.5 text-inherit">{{part.text}}</mark><template v-else>{{part.text}}</template></template></pre>
     <div v-if="!isHttpMessage(message)&&capture(message).hasCapture" class="mt-2 space-y-1 rounded-sm border p-2">
      <div class="flex flex-wrap items-center gap-2 text-xs"><span class="font-medium">Raw message bytes</span><span class="text-muted-foreground">Parsed fields above are supplemental.</span><Button size="sm" variant="outline" :aria-expanded="openCapture[message.message_id]===true" :disabled="!capture(message).showBytes" @click="toggleCapture(message.message_id)">{{openCapture[message.message_id]?'Hide bytes':'Show bytes'}}</Button></div>
      <p v-if="capture(message).reasonText" class="text-xs text-muted-foreground">{{capture(message).reasonText}}</p>
      <p v-if="capture(message).emptyMessage" role="status" class="text-xs text-muted-foreground">{{capture(message).emptyMessage}}</p>
      <CaptureBytes v-if="openCapture[message.message_id]" v-bind="captureBytesProps(message)" />
     </div>
     <div class="flex gap-2"><Button size="sm" variant="ghost" @click="inspect=inspect?.message_id===message.message_id?undefined:message">{{inspect?.message_id===message.message_id?'Hide fields':'Inspect fields'}}</Button><Button size="sm" variant="ghost" @click="compare(message)">Compare</Button></div>
     <DataTable v-if="inspect?.message_id===message.message_id" :columns="[{key:'key',label:'Field'},{key:'type',label:'Type'},{key:'value',label:'Value'},{key:'filter',label:'Filter'}]" :rows="fields(message)"><template #cell-filter="{row}"><Button size="sm" variant="outline" @click="createFilter(message,row.key)">Create filter</Button></template></DataTable>
    </article>
    <p v-if="selected" class="text-xs text-muted-foreground">Choose another message to compare with {{selected.message_id}}.</p>
    <section v-if="comparisonTitle"><h3 class="text-xs">{{comparisonTitle}}</h3><DataTable :columns="[{key:'key',label:'Field'},{key:'left',label:'Selected'},{key:'right',label:'Current'},{key:'change',label:'Difference'}]" :rows="comparison" /></section>
    <Button v-if="cursor" variant="outline" :disabled="loading||messages.length>=500" @click="moreMessages">More messages</Button>
    <p v-if="messages.length>=500" class="text-xs text-muted-foreground">500-message preview limit reached.</p>
   </template>
  </div>
 </section>
</template>
