import { expect, test } from 'bun:test'
import * as traffic from '../src/features/traffic/traffic'
import { mergeMessages } from '../src/features/traffic/live'
import { captureView } from '../src/features/traffic/capture'

test('live session refresh keeps newest ordering and replaces stale state', () => {
 expect(traffic).toHaveProperty('mergeFlows')
 const merge=Reflect.get(traffic,'mergeFlows') as (current:traffic.Flow[],incoming:traffic.Flow[],older?:boolean)=>traffic.Flow[]
 const current=traffic.flowRows({items:[{flow_id:'old',occurred_ms:0}],next_cursor:null})
 const received=traffic.flowRows({items:[{flow_id:'new',occurred_ms:1},{flow_id:'old',occurred_ms:0,closed:{}}],next_cursor:null})
 const merged=merge(current,received)
 expect(merged.map(f=>f.flow_id)).toEqual(['new','old'])
 expect(merged[1]?.state).toBe('Closed')
 expect(merge(merged,current,true).map(f=>f.flow_id)).toEqual(['new','old'])
})

test('session rows expose both endpoints, closure and byte counters', () => {
 const rows = traffic.flowRows({items:[{flow_id:'session',service_id:'docs',occurred_ms:0,client:{ip:'192.0.2.1',port:4567},upstream:{ip:'127.0.0.1',port:8000},closed:{bytes_client_to_server:'18446744073709551615',bytes_server_to_client:'80'}}],next_cursor:null})
 expect(rows[0]).toMatchObject({client:'192.0.2.1:4567',destination:'127.0.0.1:8000',state:'Closed',bytesUp:'18446744073709551615',bytesDown:'80'})
})

test('decoded stream preserves typed scalar precision and multiline text', () => {
 expect(traffic).toHaveProperty('streamText')
 const render = Reflect.get(traffic,'streamText') as (message:{fields:Record<string,unknown>}) => string
 expect(render({fields:{'http.path':{type:'string',value:'/hello'},'protocol.text':{type:'string',value:'first\nsecond'},'protocol.count':{type:'uint',value:'18446744073709551615'}}})).toBe('http.path: /hello\nprotocol.text: first\nsecond\nprotocol.count: 18446744073709551615')
})

test('Raw profile opens the session in hex capture mode', () => {
 expect(traffic).toHaveProperty('initialStreamMode')
 const mode = Reflect.get(traffic,'initialStreamMode') as (protocolId:string)=>string
 expect(mode('raw')).toBe('bytes')
 expect(mode('utf8')).toBe('terminal')
 expect(mode('http')).toBe('decoded')
})

test('byte view preserves line breaks and displays offsets and nonprinting bytes', () => {
 expect(traffic).toHaveProperty('bytePreview')
 const render = Reflect.get(traffic,'bytePreview') as (data:number[]) => {ascii:string;hex:string;utf8:string}
 const preview=render([65,13,10,0,255,66])
 expect(preview.ascii).toBe('A\r\n··B')
 expect(preview.hex).toContain('00000000  41 0d 0a 00 ff 42')
 expect(preview.utf8).toBe('A\r\n\u0000�B')
})

test('raw byte preview keeps the complete capture in hex and UTF-8', () => {
 const render = Reflect.get(traffic,'bytePreview') as (data:number[]) => {ascii:string;hex:string;utf8:string}
 const bytes = [...new TextEncoder().encode('€'), ...new Array(5000).fill(0x61)]
 const preview=render(bytes)
 expect(preview.utf8).toBe('€'+'a'.repeat(5000))
 expect(preview.hex).toContain('00001380')
 expect(preview.hex.split('\n')).toHaveLength(Math.ceil(bytes.length/16))
})

test('stream previews are bounded and visibly report omitted content', () => {
 expect(traffic).toHaveProperty('streamText')
 const render = Reflect.get(traffic,'streamText') as (message:{fields:Record<string,unknown>}) => string
 const output=render({fields:{body:{type:'string',value:'x'.repeat(20000)}}})
 expect(output.length).toBeLessThan(8300)
 expect(output).toContain('[preview truncated]')
})

test('blocked streams are hidden by default and service colors are stable',()=>{
 const rows=traffic.flowRows({items:[{flow_id:'ok'},{flow_id:'blocked',blocked:true,has_flag:true}],next_cursor:null})
 expect(traffic.visibleFlows(rows,false).map(f=>f.flow_id)).toEqual(['ok'])
 expect(traffic.visibleFlows(rows,true)).toHaveLength(2)
 expect(traffic.serviceColor('docs')).toBe(traffic.serviceColor('docs'))
 expect(new Set(['docs','ark','crypter','aquarius'].map(traffic.serviceColor)).size).toBe(4)
 expect(traffic.serviceColor('untrusted; color:red')).toMatch(/^#[0-9a-f]{6}$/)
})

test('activated WASM overrides raw fallback when opening the decoded conversation',()=>{
 expect(traffic).toHaveProperty('serviceProtocol')
 const protocol=Reflect.get(traffic,'serviceProtocol') as (service:{id:string;protocol_id:string},activations:{service_id:string;id:string;version:string;applied:boolean}[])=>string
 expect(protocol({id:'crypter',protocol_id:'raw'},[{service_id:'crypter',id:'sys-grpc',version:'1',applied:true}])).toBe('custom:sys-grpc/1')
 expect(traffic.initialStreamMode(protocol({id:'crypter',protocol_id:'raw'},[{service_id:'crypter',id:'sys-grpc',version:'1',applied:true}]))).toBe('decoded')
 expect(protocol({id:'ark',protocol_id:'raw'},[])).toBe('raw')
 expect(protocol({id:'crypter',protocol_id:'raw'},[{service_id:'crypter',id:'sys-grpc',version:'1',applied:false}])).toBe('raw')
})

test('byte totals remain unknown for open flows and come from completed capture history after a lost close event',()=>{
 expect(traffic).toHaveProperty('flowByteTotals')
 const totals=Reflect.get(traffic,'flowByteTotals') as (flow:traffic.Flow|undefined,history?:{closed_at_ms:number;bytes_client_to_server:number;bytes_server_to_client:number})=>{bytesUp:string;bytesDown:string}|undefined
 const [open]=traffic.flowRows({items:[{flow_id:'open',service_id:'s'}],next_cursor:null})
 expect(open?.state).toBe('Open')
 expect(open?.bytesUp).toBe('')
 expect(totals(open)).toBeUndefined()
 expect(totals(open,{closed_at_ms:2,bytes_client_to_server:4,bytes_server_to_client:2})).toEqual({bytesUp:'4',bytesDown:'2'})
 const [closedZero]=traffic.flowRows({items:[{flow_id:'closed-zero',closed:{bytes_client_to_server:'0',bytes_server_to_client:'0'}}],next_cursor:null})
 expect(totals(closedZero)).toEqual({bytesUp:'0',bytesDown:'0'})
})

test('capture message rows preserve the raw-first fields and keep parse/body/retention independent',()=>{
 const [row]=traffic.messageRows({items:[{message_id:'f1:1:0',flow_id:'f1',direction:1,revision:3,parse_state:'final',generation:4096,prefix_len:4096,durable_prefix:4096,wire_bytes:4096,body_availability:'evicted',retention_state:'expired',reason:'store_tail_lost',entire_parse:true,entire_parse_supported:true,body_bytes_seen:3000,has_body_length:true,body_length:9000,entity_bytes:2500,parsed_through:4096,reparse_count:2,bytes_reparsed:6000,amplification:1.46,capture_complete:true,content_decoded:false,preview_mode:'snapshot',preview:'GET / HTTP/1.1',preview_offset:0,preview_truncated:false,fields:{'http.method':{type:'string',value:'GET'}}}],next_cursor:null})
 expect(row).toMatchObject({message_id:'f1:1:0',revision:3,parse_state:'final',generation:4096,prefix_len:4096,durable_prefix:4096,wire_bytes:4096,body_availability:'evicted',retention_state:'expired',reason:'store_tail_lost',entire_parse:true,entire_parse_supported:true,body_bytes_seen:3000,has_body_length:true,body_length:9000,entity_bytes:2500,parsed_through:4096,reparse_count:2,bytes_reparsed:6000,capture_complete:true,content_decoded:false,preview:'GET / HTTP/1.1'})
 const view=captureView(row)
 expect(view).toMatchObject({stateLabel:'Complete',bodyState:'Evicted',showBytes:true,emptyMessage:undefined})
 expect(view.bytesLabel).toBe('4,096 bytes captured')
})

test('legacy message rows keep their shape and gain no capture-only values',()=>{
 const [row]=traffic.messageRows({items:[{message_id:'legacy',flow_id:'f',direction:2,message_type:'response',protocol_id:'http',fields:{'http.status_code':{type:'uint',value:'200'}}}],next_cursor:null})
 expect(row).toMatchObject({message_id:'legacy',direction:2,message_type:'response',protocol_id:'http',truncated:false})
 expect(row?.parse_state).toBe('')
 expect(row?.wire_bytes).toBeUndefined()
 expect(captureView(row).showBytes).toBe(false)
})

test('mergeMessages replaces a row only at a newer revision and keeps decoded fields',()=>{
 const [base]=traffic.messageRows({items:[{message_id:'m1',flow_id:'f',stream_sequence:2,occurred_ms:5,revision:1,parse_state:'started',prefix_len:10,fields:{a:{type:'string',value:'x'}}}],next_cursor:null})
 const [newer]=traffic.messageRows({items:[{message_id:'m1',flow_id:'f',revision:2,parse_state:'partial',prefix_len:20}],next_cursor:null})
 const [older]=traffic.messageRows({items:[{message_id:'m1',flow_id:'f',revision:0,parse_state:'pending',prefix_len:1}],next_cursor:null})
 const merged=mergeMessages([base!],[newer!])
 expect(merged).toHaveLength(1)
 expect(merged[0]).toMatchObject({revision:2,parse_state:'partial',prefix_len:20,stream_sequence:2,occurred_ms:5})
 expect(merged[0]!.fields).toEqual(base!.fields)
 expect(mergeMessages(merged,[older!])[0]).toMatchObject({revision:2,prefix_len:20})
})
