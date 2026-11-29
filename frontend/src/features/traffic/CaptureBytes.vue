<script setup lang="ts">
import { computed,onMounted,onUnmounted,ref,watch } from 'vue'
import { Button } from '@/components/ui/button'
import { Alert,AlertDescription } from '@/components/ui/alert'
import { Select,SelectContent,SelectItem,SelectTrigger,SelectValue } from '@/components/ui/select'
import { ApiError } from '@/shared/api/client'
import { fetchCaptureBody } from './captureClient'
import {
 bodyFetchFailure,
 captureErrorCode,
 captureText,
 captureView,
 captureBytesViewInput,
 hexDumpWindow,
 nextCaptureOffset,
 retentionStateText,
 CAPTURE_PAGE_BYTES,
 CAPTURE_RENDER_ROWS,
 CAPTURE_TEXT_RENDER_BYTES,
 type CaptureBytesMode,
 type CaptureBytesProps,
 type BodyFailureState,
} from './capture'

const props=defineProps<CaptureBytesProps>()
const mode=ref<CaptureBytesMode>('hex'),bytes=ref<Uint8Array>(new Uint8Array()),offset=ref(0)
const totalLen=ref<number|undefined>(props.wireBytes),eof=ref(false),loading=ref(false),loaded=ref(false)
const error=ref(''),requestReference=ref(''),failure=ref<BodyFailureState|undefined>(),fetchedAvailability=ref<'available'|undefined>(),rowStart=ref(0)
const view=computed(()=>captureView(captureBytesViewInput(props)))
const pageEnd=computed(()=>offset.value+bytes.value.length)
const effectiveTotal=computed(()=>totalLen.value??props.wireBytes??props.prefixLen)
const hex=computed(()=>hexDumpWindow(bytes.value,rowStart.value,CAPTURE_RENDER_ROWS,offset.value))
const text=computed(()=>captureText(bytes.value,mode.value==='ascii'?'ascii':'utf8'))
const bodyState=computed(()=>{
 if(failure.value==='evicted')return 'Evicted'
 if(failure.value==='expired')return 'Expired'
 if(failure.value==='pending')return 'Pending'
 if(failure.value==='notfound'||failure.value==='error'||failure.value==='unavailable')return 'Unavailable'
 if(fetchedAvailability.value==='available')return 'Available'
 return view.value.bodyState
})
const stateMessage=computed(()=>{
 if(error.value)return error.value
 if(loading.value&&!loaded.value)return 'Loading captured bytes…'
 if(loaded.value&&bytes.value.length===0)return 'No bytes were returned for this capture.'
 return view.value.emptyMessage
})
const pageLabel=computed(()=>{
 if(effectiveTotal.value===undefined)return `${offset.value.toLocaleString('en-US')}–${pageEnd.value.toLocaleString('en-US')} bytes`
 return `${offset.value.toLocaleString('en-US')}–${pageEnd.value.toLocaleString('en-US')} of ${effectiveTotal.value.toLocaleString('en-US')} bytes`
})
let request=0,controller:AbortController|undefined
async function load(at:number) {
 const current=++request
 controller?.abort()
 controller=new AbortController()
 loading.value=true;error.value='';requestReference.value='';failure.value=undefined;fetchedAvailability.value=undefined
 const requestedGeneration=props.generation
 try {
  const response=await fetchCaptureBody({messageId:props.messageId,generation:requestedGeneration,offset:at,limit:CAPTURE_PAGE_BYTES,totalLen:effectiveTotal.value,signal:controller.signal})
  if(current!==request)return
  if(requestedGeneration!==undefined&&response.generation!==undefined&&response.generation!==requestedGeneration){
   failure.value='unavailable'
   error.value='The capture changed since this view opened. Reload the session to fetch its current generation.'
   loaded.value=false
   return
  }
  failure.value=undefined
  fetchedAvailability.value='available'
  bytes.value=response.data
  offset.value=response.offset
  rowStart.value=0
  loaded.value=true
  totalLen.value=response.totalLen??totalLen.value
  eof.value=response.eof
  requestReference.value=response.requestId??''
 } catch(e) {
  if(current!==request||controller.signal.aborted)return
  const status=e instanceof ApiError?e.status:0
  const code=e instanceof ApiError?captureErrorCode(e.message):undefined
  const mapped=bodyFetchFailure(status,code,props.retentionState??'',props.bodyAvailability??'')
  failure.value=mapped.state
  error.value=mapped.text
  requestReference.value=e instanceof ApiError?e.requestId??'':''
  loaded.value=false
 } finally {
  if(current===request)loading.value=false
 }
}
function retry(){void load(offset.value)}
function previousPage(){if(offset.value>0)void load(Math.max(0,offset.value-CAPTURE_PAGE_BYTES))}
function nextPage(){if(!eof.value)void load(nextCaptureOffset(offset.value,bytes.value.length,effectiveTotal.value))}
function previousRows(){rowStart.value=Math.max(0,rowStart.value-CAPTURE_RENDER_ROWS)}
function nextRows(){rowStart.value=Math.min(Math.max(0,hex.value.totalRows-1),rowStart.value+CAPTURE_RENDER_ROWS)}
onMounted(()=>{if(props.messageId&&view.value.showBytes)void load(0)})
watch(()=>[props.messageId,props.generation],()=>{totalLen.value=props.wireBytes;if(props.messageId&&view.value.showBytes)void load(0)})
onUnmounted(()=>{request++;controller?.abort()})
</script>
<template>
 <section data-capture-bytes class="space-y-2 rounded-sm border p-3">
  <div class="flex flex-wrap items-center gap-2 text-xs">
   <span class="font-medium" data-capture-state>{{view.stateLabel}}</span>
   <span v-if="view.bytesLabel" data-capture-bytes-label>{{view.bytesLabel}}</span>
   <span>Body: <span data-capture-body-state>{{bodyState}}</span></span>
   <span v-if="view.retentionState">Retention: {{retentionStateText(view.retentionState)}}</span>
   <span v-if="view.entireParse===false">Parsed prefix only</span>
   <span v-if="view.captureIncomplete" class="text-amber-500">Capture incomplete</span>
   <span v-if="view.captureGap" class="text-amber-500">Capture gap</span>
  </div>
  <p v-if="view.reasonText" class="text-xs text-muted-foreground" data-capture-reason>{{view.reasonText}}</p>
  <p v-if="view.entireParseSupported===false" class="text-xs text-muted-foreground">This decoder cannot reparse the entire message; parsed fields are a bounded supplement.</p>
  <dl class="grid grid-cols-2 gap-x-4 gap-y-1 text-[11px] text-muted-foreground sm:grid-cols-4">
   <template v-if="view.wireBytes!==undefined"><dt>Wire bytes</dt><dd class="font-mono">{{view.wireBytes.toLocaleString('en-US')}}</dd></template>
   <template v-if="view.prefixLen!==undefined"><dt>Captured prefix</dt><dd class="font-mono">{{view.prefixLen.toLocaleString('en-US')}}</dd></template>
   <template v-if="view.durablePrefix!==undefined"><dt>Durable prefix</dt><dd class="font-mono">{{view.durablePrefix.toLocaleString('en-US')}}</dd></template>
   <template v-if="view.generation!==undefined"><dt>Generation</dt><dd class="font-mono">{{view.generation.toLocaleString('en-US')}}</dd></template>
   <template v-if="view.opaqueOffset!==undefined"><dt>Opaque from byte</dt><dd class="font-mono">{{view.opaqueOffset.toLocaleString('en-US')}}</dd></template>
   <template v-if="view.bodyBytesSeen!==undefined"><dt>Body bytes seen</dt><dd class="font-mono">{{view.bodyBytesSeen.toLocaleString('en-US')}}</dd></template>
   <template v-if="view.hasBodyLength===true"><dt>Declared body</dt><dd class="font-mono">{{view.bodyLength!==undefined?view.bodyLength.toLocaleString('en-US'):'Unknown'}}</dd></template>
   <template v-if="view.entityBytes!==undefined"><dt>Entity bytes</dt><dd class="font-mono">{{view.entityBytes.toLocaleString('en-US')}}</dd></template>
   <template v-if="view.parsedThrough!==undefined"><dt>Parsed through</dt><dd class="font-mono">{{view.parsedThrough.toLocaleString('en-US')}}</dd></template>
   <template v-if="view.reparseCount!==undefined"><dt>Reparse passes</dt><dd class="font-mono">{{view.reparseCount.toLocaleString('en-US')}}</dd></template>
   <template v-if="view.bytesReparsed!==undefined"><dt>Reparsed bytes</dt><dd class="font-mono">{{view.bytesReparsed.toLocaleString('en-US')}}</dd></template>
   <template v-if="view.contentDecoded===true"><dt>Content decoded</dt><dd>Yes</dd></template>
   <template v-if="view.parsedFieldCount"><dt>Parsed fields</dt><dd>{{view.parsedFieldCount.toLocaleString('en-US')}} (supplemental)</dd></template>
  </dl>
  <div class="flex flex-wrap items-center gap-2">
   <Select v-model="mode"><SelectTrigger aria-label="Captured byte format" class="w-36"><SelectValue /></SelectTrigger><SelectContent><SelectItem value="hex">Hex dump</SelectItem><SelectItem value="utf8">UTF-8</SelectItem><SelectItem value="ascii">ASCII</SelectItem></SelectContent></Select>
   <Button size="sm" variant="outline" :disabled="loading||!view.showBytes||offset===0" @click="previousPage">Previous {{Math.round(CAPTURE_PAGE_BYTES/1024)}} KiB</Button>
   <Button size="sm" variant="outline" :disabled="loading||!view.showBytes||eof" @click="nextPage">Next {{Math.round(CAPTURE_PAGE_BYTES/1024)}} KiB</Button>
   <template v-if="mode==='hex'"><Button size="sm" variant="ghost" :disabled="!hex.hasPrev" @click="previousRows">Previous rows</Button><Button size="sm" variant="ghost" :disabled="!hex.hasNext" @click="nextRows">Next rows</Button></template>
   <Button size="sm" variant="ghost" :disabled="loading||!view.showBytes" @click="retry">Reload</Button>
  </div>
  <Alert v-if="error" :variant="failure==='unavailable'||failure==='error'?'destructive':'default'"><AlertDescription>{{error}}<span v-if="requestReference"> Reference: {{requestReference}}</span></AlertDescription></Alert>
  <p v-else-if="stateMessage" role="status" class="text-xs text-muted-foreground">{{stateMessage}}</p>
  <template v-if="loaded&&bytes.length">
   <p class="text-[11px] text-muted-foreground" data-capture-page>{{pageLabel}}<span v-if="!eof"> · more available</span><span v-else> · end of capture</span></p>
   <pre v-if="mode==='hex'" data-capture-hex class="max-h-[32rem] overflow-auto whitespace-pre rounded-sm bg-muted/40 p-2 font-mono text-[12px] leading-5">{{hex.lines.join('\n')}}</pre>
   <pre v-else data-capture-text class="max-h-[32rem] overflow-auto whitespace-pre-wrap break-words rounded-sm bg-muted/40 p-2 font-mono text-[12px] leading-5">{{text.text||'(no printable text)'}}</pre>
   <p v-if="mode!=='hex'&&text.truncated" class="text-[11px] text-muted-foreground">Showing the first {{Math.round(CAPTURE_TEXT_RENDER_BYTES/1024)}} KiB of this page. Use paging to inspect the rest.</p>
   <p v-if="mode==='hex'&&hex.totalRows>CAPTURE_RENDER_ROWS" class="text-[11px] text-muted-foreground">Showing rows {{hex.startRow+1}}–{{hex.endRow}} of {{hex.totalRows}} in this page. Offsets are absolute.</p>
   <p v-if="mode!=='hex'" class="text-[11px] text-muted-foreground">Each page is decoded independently; replacement characters mark bytes that are not valid text.</p>
  </template>
  <details v-if="view.previewText" class="text-xs">
   <summary class="cursor-pointer text-muted-foreground">Server text preview (supplemental<span v-if="view.previewMode"> · {{view.previewMode}}</span>)</summary>
   <pre class="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-words font-mono text-[12px]">{{view.previewText}}</pre>
   <p v-if="view.previewTruncated" class="text-[11px] text-muted-foreground">The server preview is truncated; captured bytes remain the primary record.</p>
  </details>
 </section>
</template>
