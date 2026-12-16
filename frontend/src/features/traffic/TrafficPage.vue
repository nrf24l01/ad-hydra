<script setup lang="ts">
import { computed,nextTick,onMounted,onUnmounted,provide,ref,watch } from 'vue'
import { compileFlagPattern, trafficFlagPattern } from './flagPattern'
import { listServices } from '@/shared/api/services'
import { api,errorMessage } from '@/shared/api/client'
import { Button } from '@/components/ui/button'
import { Alert,AlertDescription } from '@/components/ui/alert'
import TrafficWorkspace from './TrafficWorkspace.vue'
import { useScrollLock } from '@vueuse/core'
import TrafficQuery from './TrafficQuery.vue'
import FlowConversation from './FlowConversation.vue'
import SessionList from './SessionList.vue'
import GlobalSearch from './GlobalSearch.vue'
import CaptureStatusBanner from './CaptureStatusBanner.vue'
import ExploitDialog from './ExploitDialog.vue'
import type { ExploitView } from '@/generated/contracts'
import { generateExploit } from './exploitApi'
import { flowRows,mergeFlows,messageRows,visibleFlows,text,type Flow } from './traffic'
import { loadedTrafficSummary,nextSelection,pinSelectedFlow } from './workspaceState'
import { eventMessage,liveEvent,mergeMessages,receiveMessageUpdate,updateFlows } from './live'
import { openLive,type LiveQuery,type LiveSocket,type LiveState,type SearchQuery,type SearchItem,type ServerFrame,type WorkspaceStreamSource } from './liveSocket'
import { listQuery, useConversationHistory, useStreamPages, type HistoryMove, type HistoryRead } from './history'
import { useTrafficSearch } from './useTrafficSearch'
import { useRouter,useRoute } from 'vue-router'
import { toggleStream, type StreamSelection } from './streamSelection'
import { objectLink } from './objectLinks'
const rows=ref<Flow[]>([]),services=ref<{id:string;name:string;protocol_id:string;color?:string|null;tls?:boolean}[]>([]),service=ref('all'),selected=ref<Flow>()
const cursor=ref<number|null>(null),query=ref(''),loading=ref(true),error=ref(''),serviceError=ref(''),advanced=ref(false)
const flagPattern=ref(''),liveState=ref<LiveState>('connecting'),liveNotice=ref(''),counters=ref('')
provide(trafficFlagPattern,computed(()=>compileFlagPattern(flagPattern.value)))
const router=useRouter(),filterSelection=ref<StreamSelection|null>(null),route=useRoute()
const linkNotice=ref(''),deepLinkResolving=ref(false)
const history=useConversationHistory(), pages=useStreamPages()
const { messages: wsMessages, focusHit }=history
const { paused, after: listAfter }=pages
const wsSelectionStatus=ref<WorkspaceStreamSource['status']>('idle')
const lookup=useTrafficSearch()
const {result:searchResult,loading:searchLoading,error:searchError,canBack}=lookup
const searchOpen=ref(false),searchFlowId=ref<string>()
const selectedResult=ref<SearchItem>()
const selectedLiteral=ref<string>()
const servicesLoaded=ref(false)
const pendingSelect=ref<{flow_id:string}>(),selectionError=ref('')
const selectedProtocol=computed(()=>services.value.find(s=>s.id===selected.value?.service_id)?.protocol_id??'raw')
const selectedServiceName=computed(()=>services.value.find(s=>s.id===selected.value?.service_id)?.name??selected.value?.service_id??'')
const selectedServiceTls=computed(()=>services.value.find(s=>s.id===selected.value?.service_id)?.tls===true)
function configureTls(){const id=selected.value?.service_id;if(id)void router.push({path:'/services',query:{tls:id}})}
const expanded=ref(false)
const scrollLocked=useScrollLock(document.body)
watch(expanded,value=>{scrollLocked.value=value})
function escapeExpanded(event:KeyboardEvent){if(event.key==='Escape'&&!event.defaultPrevented&&!document.querySelector('[role=dialog],[role=listbox]'))expanded.value=false}
const showBlocked=ref(false)
const favoritesOnly=ref(false)
const visible=computed(()=>visibleFlows(rows.value,showBlocked.value))
// The card list is the single loaded scope: SessionList renders exactly these
// rows, so the header count and the list can never disagree. A selection that
// contradicts a known service/blocked/favourite filter is not pinned.
const cards=computed(()=>pinSelectedFlow(visible.value,selected.value,500,{serviceId:service.value==='all'?null:service.value,showBlocked:showBlocked.value,favoritesOnly:favoritesOnly.value}))
const loaded=computed(()=>loadedTrafficSummary(cards.value,wsMessages.value,selected.value?.flow_id))
const loadedLabel=computed(()=>`${loaded.value.loadedSessions} streams loaded`)
const selectionMessageLabel=computed(()=>`${loaded.value.selectedMessages} messages loaded`)
const loadedScopeTitle=computed(()=>`Loaded stream cards: ${loaded.value.loadedOpen} open of ${loaded.value.loadedSessions} shown, including a pinned selected stream when it is outside the list window. Not a global total.`)
const countersScopeTitle=computed(()=>counters.value
 ?`Live session window: ${counters.value}. Events counted by this connection since it subscribed; not retained or global totals.`
 :'Live session-window counters have not arrived yet. They count events since this connection subscribed; not retained or global totals.')
const liveStateText=computed(()=>liveState.value==='live'?(paused.value?'Display paused':listAfter.value?'Browsing history':'Live'):liveState.value==='retrying'?'Reconnecting live traffic…':'Connecting live traffic…')
// Accessible description for the status line: the raw session-window counters
// live here (not in the primary text) and their scope is stated explicitly.
const statusScopeDescription=computed(()=>[
 counters.value?`Live stream window: ${counters.value}.`:'Live stream-window counters have not arrived yet.',
 'Those events are counted by this live connection since it subscribed; they are not retained or global totals.',
 `The stream count describes the ${loaded.value.loadedSessions} stream cards currently shown in the list window, including a pinned selected stream when it lies outside that window.`,
 selected.value?'The decoded-message count covers only the messages loaded for the selected stream.':'No stream is selected, so no decoded-message count is shown.',
].join(' '))
let live:LiveSocket|undefined,disposed=false
let selectionTimer:ReturnType<typeof setTimeout>|undefined
const wsSource=computed<WorkspaceStreamSource|undefined>(()=>selected.value?{
 flow:selected.value, messages:wsMessages.value, status:wsSelectionStatus.value,
 older:history.older.value, newer:history.newer.value, following:history.following.value,
 focusHit:focusHit.value, historyNotice:history.notice.value, onMove:moveHistory,
 onFind:()=>openSearch(selected.value?.flow_id), onRefresh:reopenSelected,
}:undefined)
function liveQuery():LiveQuery {
  return {
   ...listQuery(query.value),
   service_id:service.value==='all'?null:service.value,
   favorite:favoritesOnly.value?true:null,
   include_blocked:showBlocked.value,
 }
}
function clearSelectionTimer(){if(selectionTimer!==undefined){clearTimeout(selectionTimer);selectionTimer=undefined}}
function startSelectionTimer(flowId:string){
 clearSelectionTimer()
 selectionTimer=setTimeout(()=>{
  if(pendingSelect.value?.flow_id!==flowId)return
  selectionError.value='Stream details did not arrive over the live connection. The result may have expired or the connection may be recovering.'
  liveNotice.value=selectionError.value
  wsSelectionStatus.value='unavailable'
 },6000)
}
// The scope that produced the current subscription. It is seeded by the
// onMounted subscription, so the first Refresh is not mistaken for a change.
const appliedScope=ref('')
function scopeKey(){return JSON.stringify([service.value,favoritesOnly.value,showBlocked.value,query.value])}
function clearWorkspaceSelection(){
 clearSelectionTimer();pendingSelect.value=undefined;selectionError.value='';
 // Explicit scope changes must deselect server-side too: Core keeps
 // `session.selected` across a subscribe snapshot and would otherwise keep
 // streaming a flow this page no longer shows.
 live?.select(null)
  selected.value=undefined;history.reset();selectedResult.value=undefined;wsSelectionStatus.value='idle'
}
/** Explicit query/service/blocked/favourite scope change: reset the workspace. */
function subscribe(){
  pages.reset()
 clearWorkspaceSelection();counters.value='';rows.value=[];cursor.value=null;loading.value=true
 appliedScope.value=scopeKey();live?.subscribe(liveQuery())
}
/**
 * Refresh with the same scope. Core's `subscribe` snapshot does not clear its
 * server-side selection (only `select` with a null flow does), so the chosen
 * session, its decoded messages and its captured history survive; the select
 * frame is re-sent to keep the UI and the server pinned to the same flow.
 */
function refresh(){
  if(!live)return
  if(listAfter.value!==undefined){loading.value=true;live.page(listAfter.value);return}
 if(appliedScope.value!==scopeKey()){subscribe();return}
 clearSelectionTimer();selectionError.value='';
 cursor.value=null;loading.value=true
 const flow=selected.value
 live?.subscribe(liveQuery())
 if(flow){live.select(flow.flow_id);if(history.following.value)readHistory(flow.flow_id,history.open())}
}
function loadMore(){
 if(cursor.value===null||loading.value)return
 pages.older(cursor.value)
 refresh()
}
function newerStreams(){pages.newer();refresh()}
function newestStreams(){pages.reset();refresh()}
function togglePause(){
 paused.value=!paused.value
 if(!paused.value)newestStreams()
}
function readHistory(id:string,read:HistoryRead){
 wsSelectionStatus.value='loading'
 live?.messages(id,read.after,read.limit,{newest_first:read.newest_first,include_blocked:showBlocked.value||Boolean(selectedResult.value)})
}
function moveHistory(direction: HistoryMove){
 if(!selected.value)return
 readHistory(selected.value.flow_id,history.move(direction))
}
function selectFlow(flow:Flow, hit?:SearchItem){
 clearSelectionTimer();pendingSelect.value=undefined;selectionError.value='';
 selected.value=flow;selectedResult.value=hit
 live?.select(flow.flow_id);readHistory(flow.flow_id,history.open(hit,Boolean(flow.closed)))
}
function reopenSelected(){if(selected.value)selectFlow(selected.value,selectedResult.value)}
function selectVisible() {
 // A replaced list window (snapshot/resync/page merge) must not drop a real
 // selection: keep its metadata and only adopt a fresher matching row.
 // While a deep link or search selection is pending, never auto-select a row:
 // a missing link target must not surface another object's data or payload.
 const next=nextSelection(visible.value,selected.value,pendingSelect.value!==undefined||deepLinkResolving.value)
 if(!next)return
 if(!selected.value){selectFlow(next);return}
 if(next!==selected.value&&next.flow_id===selected.value.flow_id)selected.value=next
}
function applySelectedFlow(item:Record<string,unknown>){
 const flow=flowRows({items:[item],next_cursor:null})[0];if(!flow)return
 rows.value=rows.value.map(row=>row.flow_id===flow.flow_id?{...row,...flow}:row)
 if(pendingSelect.value?.flow_id===flow.flow_id){clearSelectionTimer();pendingSelect.value=undefined;selectionError.value='';selected.value=flow;return}
 if(selected.value?.flow_id===flow.flow_id)selected.value={...selected.value,...flow}
}
function readEvent(raw:Record<string,unknown>):ReturnType<typeof liveEvent>{
 try{return liveEvent(raw)}catch{liveNotice.value='A live event could not be read.';return undefined}
}
function applyFlowEvent(raw:Record<string,unknown>){
 const event=readEvent(raw);if(!event)return
 if(service.value!=='all'&&event.service_id!==service.value)return
 rows.value=updateFlows(rows.value,event).filter(flow=>!favoritesOnly.value||flow.favorite)
 if(event.kind==='flow_opened')cursor.value=pages.liveCursor(rows.value,cursor.value)
 // The selected session keeps receiving metadata even when its row is outside the loaded window.
 const current=selected.value
 if(current&&event.flow_id===current.flow_id){const fresh=updateFlows([current],event)[0];if(fresh)selected.value=fresh}
 selectVisible()
}
function onFrame(frame:ServerFrame){
 switch(frame.type){
  case 'snapshot':
   if(listAfter.value!==undefined){if(loading.value)live?.page(listAfter.value);break}
   if(paused.value&&!loading.value)break
   rows.value=mergeFlows([],flowRows({items:frame.items,next_cursor:null}))
   cursor.value=frame.next_cursor??null;loading.value=false;selectVisible();break
  case 'flows_page':
   if(listAfter.value===undefined)break
   rows.value=flowRows({items:frame.items,next_cursor:null})
   cursor.value=frame.next_cursor??null;loading.value=false;selectVisible();break
  case 'flow':
   if(frame.flow&&!Object.keys(frame.event).length)applySelectedFlow(frame.flow)
   else if(!pages.frozen.value)applyFlowEvent(frame.event)
   break
  case 'message':{
   if(paused.value||!history.following.value)break
   if(frame.flow_id&&frame.flow_id!==selected.value?.flow_id&&frame.flow_id!==pendingSelect.value?.flow_id)break
   const event=readEvent(frame.event)
   if(!event)break
   const message=eventMessage(event)
   if(message){
    if(frame.display_text!==undefined)message.display_text=frame.display_text
    if(frame.flag_spans!==undefined)message.flag_spans=frame.flag_spans
    if(wsMessages.value.length>=500)history.older.value=true
    wsMessages.value=mergeMessages(wsMessages.value,[message])
   }
   break
  }
  case 'messages_page':{
   if(frame.flow_id&&frame.flow_id!==selected.value?.flow_id&&frame.flow_id!==pendingSelect.value?.flow_id)break
   if(paused.value&&wsSelectionStatus.value!=='loading')break
   const next=history.receive(messageRows({items:frame.items,next_cursor:null}),frame.next_cursor??null)
   if(next&&frame.flow_id)readHistory(frame.flow_id,next)
   else wsSelectionStatus.value='ready'
   break
  }
  case 'message_update':
   if(paused.value||!history.following.value)break
   // Capture milestone for the selected (or still-resolving) flow: merged by
   // message_id + revision, never appended as a new conversation row.
   wsMessages.value=receiveMessageUpdate(wsMessages.value,frame,selected.value?.flow_id,pendingSelect.value?.flow_id);break
  case 'selected':{
   const flow=frame.flow
   const target=frame.flow_id??(flow?text(flow.flow_id):'')
   if(pendingSelect.value&&target&&pendingSelect.value.flow_id!==target)break
   if(!pendingSelect.value&&selected.value&&target&&selected.value.flow_id!==target)break
   if(flow&&Object.keys(flow).length)applySelectedFlow(flow)
   break
  }
  case 'search_page':
   sendSearch(lookup.receive(frame))
   break
  case 'counters':counters.value=`session window: ${frame.flows_open??0} open · ${frame.flows_seen??0} seen · ${frame.messages_seen??0} messages`;break
  case 'loss':liveNotice.value='Some live events were lost. Resyncing retained traffic.';break
  case 'error':{
   // Every Core error frame carries the same generic `message`, so the `code`
   // names the phase. Terminal history codes end the selection as unavailable;
   // the flow record, its metadata and loaded decoded messages stay valid.
   const message=frame.message||'Live traffic request failed.'
   const request=frame.request_id?` (request ${frame.request_id})`:''
   if(frame.code==='flow_unavailable'){clearSelectionTimer();selectionError.value=`Stream details are unavailable; the result may have expired or the live connection may be recovering${request}.`;wsSelectionStatus.value='unavailable';liveNotice.value=selectionError.value;break}
   if(frame.requestKind==='search_page'||frame.code?.startsWith('search')){
    if(searchLoading.value)lookup.fail(message+(frame.code?` (${frame.code})`:''))
    break
   }
   if(frame.requestKind==='snapshot'||frame.requestKind==='flows_page'||(!frame.requestKind&&loading.value)){
    loading.value=false
    liveNotice.value=message
    break
   }
   if(selected.value||pendingSelect.value){clearSelectionTimer();selectionError.value=message;wsSelectionStatus.value='unavailable';liveNotice.value=message;break}
   liveNotice.value=message
   break
  }
 }
}
function onState(state:LiveState){
 liveState.value=state
 if(state==='live')liveNotice.value=''
 else if(searchLoading.value)lookup.fail('Search interrupted. Retry after reconnecting.')
}
async function coreHealth(){try{await api('/system/settings');return true}catch{return false}}
function openSearch(flowId?:string){
 searchFlowId.value=flowId
 searchOpen.value=true
 advanced.value=false
 void nextTick(()=>document.getElementById('traffic-global-search')?.focus())
}
function sendSearch(value?:SearchQuery){
 if(!value)return
 if(liveState.value!=='live'){lookup.fail('The live search connection is not ready yet.');return}
 live?.search(value)
}
function startPendingSelection(flowId:string){
 // Do not fabricate transport/endpoint/state for an out-of-page hit; wait for Core's `selected` metadata.
 pendingSelect.value={flow_id:flowId};selectionError.value='';selected.value=undefined
 live?.select(flowId);readHistory(flowId,history.open(selectedResult.value))
 startSelectionTimer(flowId)
}
function openSearchResult(item:SearchItem){
 selectedLiteral.value=lookup.literal()
 const existing=rows.value.find(flow=>flow.flow_id===item.flow_id)
 if(existing){selectFlow(existing,item);return}
 selectedResult.value=item
 startPendingSelection(item.flow_id)
}
/**
 * Deep link `#/traffic/:id`: resolve the exact flow through the existing
 * authenticated by-ID read, then select it. A missing, expired or unknown ID
 * leaves an explicit unavailable state and never selects another object.
 */
async function openDeepLink(){
 const raw=route.params.id
 if(typeof raw!=='string'||!raw){deepLinkResolving.value=false;return}
 if(selected.value?.flow_id===raw||pendingSelect.value?.flow_id===raw)return
 // Pending selection blocks the list's auto-selection while the link resolves.
 deepLinkResolving.value=true
 pendingSelect.value={flow_id:raw};selectionError.value='';selected.value=undefined;history.reset();selectedResult.value=undefined;wsSelectionStatus.value='loading'
 try{
  const item=await api<Record<string,unknown>>(`/traffic/flows/${encodeURIComponent(raw)}`)
  if(pendingSelect.value?.flow_id!==raw)return
  const flow=flowRows({items:[item],next_cursor:null})[0]
  if(!flow){selectionError.value='The linked stream is unavailable, expired or unknown.';return}
  pendingSelect.value=undefined
  rows.value=mergeFlows(rows.value,[flow])
  selectFlow(flow)
 }catch{
  if(pendingSelect.value?.flow_id===raw)selectionError.value='The linked stream is unavailable, expired or unknown.'
 }finally{
  deepLinkResolving.value=false
 }
}
async function copySelectedLink(){
 if(!selected.value)return
 try{await navigator.clipboard.writeText(objectLink('traffic',selected.value.flow_id));linkNotice.value='Stream link copied to the clipboard.'}
 catch{linkNotice.value='Copying the stream link failed.'}
}
const exploitOpen=ref(false),exploitView=ref<ExploitView|null>(null),exploitError=ref(''),exploitLoading=ref(false)
async function generateExploitForSelected(){
  const flow=selected.value
  if(!flow||exploitLoading.value)return
  exploitOpen.value=true;exploitLoading.value=true;exploitError.value='';exploitView.value=null
  try{exploitView.value=await generateExploit(flow.flow_id)}
  catch(e){exploitError.value=errorMessage(e)}
  finally{exploitLoading.value=false}
}
function retryPending(){if(pendingSelect.value)startPendingSelection(pendingSelect.value.flow_id)}
function search(value:string){
 advanced.value=false
 // Re-submitting the identical query is a refresh, not a scope change.
 if(value===query.value&&appliedScope.value===scopeKey()){refresh();return}
 query.value=value;selected.value=undefined;subscribe()
}
function toggleFilter(flow:Flow,checked:boolean){filterSelection.value=toggleStream(filterSelection.value,flow,checked)}
function createFilterFromStreams(){
 const flow=selected.value
 const selection=filterSelection.value ?? (flow && {
  service_id:flow.service_id, flow_ids:[flow.flow_id],
  pattern:selectedResult.value?.flow_id===flow.flow_id?selectedLiteral.value:undefined,
 })
 if(!selection)return
 sessionStorage.setItem('hydra.filter.stream-selection',JSON.stringify(selection))
 void router.push('/filters?createFromTraffic=1')
}
watch(showBlocked,()=>{subscribe()})
watch(favoritesOnly,()=>{subscribe()})
watch(service,()=>{filterSelection.value=null;subscribe()})
function visibility(){if(document.hidden)live?.pause();else live?.resume()}
onMounted(async()=>{
 document.addEventListener('keydown',escapeExpanded);document.addEventListener('visibilitychange',visibility)
 try {
  const page=await listServices(api)
  if(disposed)return
  services.value=page.items.map(s=>({id:text(s.id),name:text(s.name)||text(s.id),protocol_id:text(s.protocol_id)||'raw',color:typeof s.color==='string'?s.color:null,tls:Boolean(s.tls)}))
  servicesLoaded.value=true
  const id=route.query.service
  if(typeof id==='string' && id){
   if(services.value.some(item=>item.id===id))service.value=id
   else serviceError.value='The linked service is unavailable. Showing all services. (S01)'
  }
 }catch(e){serviceError.value=errorMessage(e)}
 if(disposed)return
 try {
  const settings=await api<{flag_pattern?:string|null}>('/system/settings')
  if(!disposed&&typeof settings.flag_pattern==='string')flagPattern.value=settings.flag_pattern
 }catch(e){serviceError.value=errorMessage(e)}
 if(disposed)return
 const initialQuery=liveQuery()
 appliedScope.value=scopeKey()
 live=openLive({query:initialQuery,onFrame,onState,health:coreHealth,onNotice:notice=>{liveNotice.value=notice}})
 void openDeepLink()
})
watch(()=>route.params.id,()=>{void openDeepLink()})
onUnmounted(()=>{scrollLocked.value=false;clearSelectionTimer();document.removeEventListener('keydown',escapeExpanded);document.removeEventListener('visibilitychange',visibility);disposed=true;live?.close()})
</script>
<template>
 <section id="traffic-workspace" :class="expanded?'fixed inset-0 z-40 flex flex-col gap-3 bg-background p-3':'space-y-3'">
  <div class="flex flex-wrap items-center justify-between gap-2">
   <div>
    <h1 class="!mb-0">Traffic</h1>
    <p id="traffic-live-status" role="status" class="text-xs text-muted-foreground" :title="countersScopeTitle" aria-describedby="traffic-live-scope">
     {{liveStateText}}<span id="traffic-loaded-count" :title="loadedScopeTitle"> · {{loadedLabel}}</span>
     <span v-if="selected" id="traffic-selection-message-count" title="Messages currently loaded for the selected stream only."> · {{selectionMessageLabel}}</span>
     <span id="traffic-live-scope" class="sr-only">{{statusScopeDescription}}</span>
    </p>
   </div>
   <div class="flex flex-wrap gap-2">
    <Button size="sm" :variant="searchOpen?'secondary':'default'" :aria-pressed="searchOpen" @click="searchOpen&&!searchFlowId?searchOpen=false:openSearch()">{{searchOpen&&!searchFlowId?'Back to streams':'Search all traffic'}}</Button>
    <Button size="sm" variant="outline" :aria-pressed="paused" title="Pause updates in this view. Capture continues." @click="togglePause">{{paused?'Resume live':'Pause live'}}</Button>
    <Button variant="outline" size="sm" :aria-expanded="advanced" @click="advanced=!advanced;searchOpen=false" data-traffic-more-filters>{{advanced?'Hide filters':query?'Filters active':'More filters'}}</Button>
    <Button v-if="selected" variant="outline" size="sm" @click="copySelectedLink">Copy link</Button>
    <Button v-if="selected" id="traffic-generate-exploit" variant="outline" size="sm" title="Create a Python exploit from this stream's requests" @click="generateExploitForSelected">Generate exploit</Button>
    <Button id="traffic-expand" variant="outline" size="sm" :aria-pressed="expanded" @click="expanded=!expanded">{{expanded?'Exit expanded view':'Expand traffic'}}</Button>
    <Button v-if="filterSelection" variant="outline" size="sm" @click="filterSelection=null">Clear {{filterSelection.flow_ids.length }} selected</Button>
    <Button v-if="filterSelection || selected" size="sm" @click="createFilterFromStreams">{{filterSelection && filterSelection.flow_ids.length>1 ? `Create filter from ${filterSelection.flow_ids.length} streams` : 'Create filter from stream'}}</Button>
   </div>
  </div>
  <CaptureStatusBanner />
  <p v-if="liveNotice" role="status" class="text-xs text-muted-foreground">{{liveNotice}}</p>
  <p v-if="linkNotice" role="status" class="text-xs text-muted-foreground">{{linkNotice}}</p>
  <TrafficQuery v-show="advanced" class="max-h-[40dvh] overflow-auto" @search="search" />
  <Alert v-if="error||serviceError" variant="destructive"><AlertDescription>{{error||serviceError}}</AlertDescription></Alert>
  <div class="overflow-hidden rounded-md border bg-card" :class="expanded?'min-h-0 flex-1':'h-[calc(100dvh-230px)] min-h-[640px] md:min-h-[480px]'"><TrafficWorkspace><template #sessions>
   <GlobalSearch v-show="searchOpen" :result="searchResult" :loading="searchLoading" :error="searchError" :services="services"
    :can-back="canBack" :flow-id="searchFlowId" :selected="selectedResult" :service-id="service"
    @search="sendSearch(lookup.start($event))" @more="sendSearch(lookup.next())" @back="sendSearch(lookup.back())"
    @retry="sendSearch(lookup.retry())" @select="openSearchResult" @clear="lookup.clear" @close="searchOpen=false" @all="openSearch()" />
   <SessionList v-show="!searchOpen" :rows="cards" :show-blocked="showBlocked" :favorites-only="favoritesOnly" @favorites-only="favoritesOnly=$event" @error="error=$event" @show-blocked="showBlocked=$event" :services="services" :service="service" :selected="selected?.flow_id??''" :loading="loading" :more="cursor!==null" :filter-selection="filterSelection?.flow_ids??[]" :filter-selection-service="filterSelection?.service_id??''" @service="service=$event" @select="selectFlow" @toggle-filter="toggleFilter" @refresh="refresh" @more="loadMore"
    :historical="listAfter!==undefined" @newer="newerStreams" @newest="newestStreams" />
   </template><FlowConversation class="flex-1" v-if="selected" :key="selected.flow_id+':'+selectedProtocol" :flow-id="selected.flow_id" :flow="selected" :protocol-id="selectedProtocol" :service-name="selectedServiceName" :show-blocked="showBlocked||Boolean(selectedResult)" :flag-pattern="flagPattern" :service-tls="selectedServiceTls" :ws-source="wsSource" @configure-tls="configureTls" />
   <section v-else-if="pendingSelect" id="traffic-stream" role="status" class="flex min-h-80 items-center justify-center p-8 text-center"><div><h2 class="!mt-0">{{selectionError?'Selected stream unavailable':'Loading selected stream…'}}</h2><p class="text-sm text-muted-foreground">{{selectionError||'Resolving this search result over the live connection.'}}</p><Button v-if="selectionError" class="mt-2" size="sm" variant="outline" @click="retryPending">Retry</Button></div></section>
   <section v-else-if="servicesLoaded && !services.length" id="traffic-stream" class="flex min-h-80 items-center justify-center p-8 text-center">
    <div><h2 class="!mt-0">Add your first service</h2><p class="mb-4 text-sm text-muted-foreground">Choose where to watch traffic. New requests will appear here.</p>
    <Button @click="router.push('/services?create=1')">Add service</Button></div>
   </section>
   <section v-else id="traffic-stream" class="flex min-h-80 items-center justify-center p-8 text-center"><div><h2 class="!mt-0">Read a conversation</h2><p class="text-sm text-muted-foreground">Select a stream on the left to see requests and responses.</p></div></section>
  </TrafficWorkspace></div>
  <ExploitDialog :open="exploitOpen" :view="exploitView" :error="exploitError" :loading="exploitLoading" @close="exploitOpen=false" />
 </section>
</template>
