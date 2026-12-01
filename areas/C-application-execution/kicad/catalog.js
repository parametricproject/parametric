export const id = 'kicad.typed-pcb-layout', version = '0.1.0'
const groups = ['module-registration','capability-discovery','application-context','operation-request','validation','authorization','execution-lifecycle','execution-result','verification']
export const manifest = {
  module_id:id, name:'KiCad typed PCB layout', version, description:'Inspect and edit the enrolled saved PCB project.',
  module_type:'application_execution', application:{id:'kicad',name:'KiCad'},
  contract_support:Object.fromEntries(groups.map(g=>[g,['v1']])),entrypoint:{type:'local_adapter',reference:'engine-package.js'}
}
export const object = properties=>({type:'object',properties,required:Object.keys(properties),additionalProperties:false})
const integer = (minimum,maximum)=>({type:'integer',minimum,maximum})
const list = (items,maxItems)=>({type:'array',items,maxItems})
const uuid = {type:'string',pattern:'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'}
const label = {type:'string',minLength:1,maxLength:64}
const point = object({x:integer(0,100000000),y:integer(0,100000000)})
const degrees = {enum:[0,90,180,-90]}
const fcu = {const:'F.Cu'}
const code = integer(1,65535)
export const target = object({project:uuid,revision:uuid,guard:{type:'string',pattern:'^[a-f0-9]{64}$'}})
const width = integer(200000,500000)
const pad = object({id:uuid,number:label,net:label,code,position:point})
const footprint = object({id:uuid,reference:label,position:point,degrees,side:fcu,pads:list(pad,16)})
const track = object({id:uuid,start:point,end:point,width,layer:fcu,net:label,code,connected:list(uuid,16)})
const state = object({target,footprints:list(footprint,16),tracks:list(track,64)})
const result = object({state,drc:object({violations:integer(0,1000),unconnected:integer(0,256)}),added:list(uuid,5)})
export const operations = {
  'kicad.board.inspect':['Inspect the enrolled saved board, footprint/pad UUIDs, absolute nanometres, nets, copper connectivity and native DRC.',{},'inspect_board'],
  'kicad.footprint.place':['Place one unwired front footprint in a new editable board revision. Absolute board nanometres (+x right, +y down), KiCad degrees.',{target,footprint:uuid,position:point,degrees,side:fcu},'place_footprint'],
  'kicad.board.capture':['Share a verified native PNG top view of the identified saved board with the selected client.',{target},'capture_board'],
  'kicad.trace.route':['Connect two identified pads on one measured net. Publish a new revision with 1–5 front copper segments after native connectivity and DRC.',{target,from:uuid,to:uuid,net:label,code,layer:fcu,width,via_points:list(point,4)},'route_copper']
}
export const toolName = op=>op.replaceAll('.','_')
export const schemas = Object.fromEntries(Object.entries(operations).map(([op,[,fields]])=>[op,{
  input_reference:op+'.input.v1',input_schema:object(fields),output_reference:op+'.output.v1',output_schema:op==='kicad.board.capture'?object({...result.properties,
    target_id:{type:'string',maxLength:256},width:integer(1,384),height:integer(1,384),mime_type:{const:'image/png'},
    sha256:{type:'string',pattern:'^[a-f0-9]{64}$'},parametric_png_v1:{type:'string',maxLength:120000}}):result
}]))
export const backendSchema = op=>object({...operations[op][1],target})
export const catalog = {module_id:id,discovered_at:'2026-11-27T00:00:00Z',capabilities:Object.entries(operations).map(([op,[description]])=>({
  capability_id:op,name:op,description,version,operation:toolName(op),input_schema:{reference:schemas[op].input_reference},
  output_schema:{reference:schemas[op].output_reference},requirements:{application_context:true,document_required:true,human_approval:'always'},
  verification:{supported:true,methods:['native_readback']}
}))}
