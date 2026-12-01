import library from './inputs.json' with {type:'json'}
export const id='gimp.typed-editing',version='0.1.1'
const groups=['module-registration','capability-discovery','application-context','operation-request','validation','authorization','execution-lifecycle','execution-result','verification']
export const manifest={module_id:id,name:'GIMP typed image editing',version,description:'Paired editable raster images and layers',
  module_type:'application_execution',application:{id:'gimp',name:'GIMP'},contract_support:Object.fromEntries(groups.map(g=>[g,['v1']])),
  entrypoint:{type:'local_adapter',reference:'engine-package.js'}}
export const operations={
  'gimp.image.create':['Create an editable RGB image and visible background using the qualified session generation.','create_image_display'],
  'gimp.image.inspect':['Inspect an enrolled image and its ordered native layers and state guard.','inspect_image'],
  'gimp.layer.create':['Insert one transparent editable layer into the reviewed image.','create_layer'],
  'gimp.layer.inspect':['Inspect a specific layer and sample up to eight native RGBA pixels.','inspect_layer'],
  'gimp.layer.fill_rectangle':['Fill one bounded rectangle on the reviewed layer and measure all affected and exterior pixels.','edit_layer_pixels'],
  'gimp.image.capture':['Capture the visible native composite and share a verified PNG with the selected provider.','read_image_pixels'],
  'gimp.image.list':['List eligible images registered by this native generation. Choose the intended image explicitly.','inspect_registered_images']}
export function toolName(op){return op.replaceAll('.','_')}
const expand=v=>v?.$ref?expand(library.$defs[v.$ref.split('/').pop()]):Array.isArray(v)?v.map(expand):
  v && typeof v==='object'?Object.fromEntries(Object.entries(v).map(([k,c])=>[k,expand(c)])):v
const shape=(fields)=>({type:'object',properties:fields,required:Object.keys(fields),additionalProperties:false})
const bool={type:'boolean'},hex=expand(library.$defs.guard),size=expand(library.$defs.size)
const layer=shape({layer:expand(library.$defs.layer),name:{type:'string',pattern:'^[a-zA-Z0-9 _-]{1,48}$'},width:size,height:size,
  offset_x:{const:0},offset_y:{const:0},position:{type:'integer',minimum:0,maximum:7},root:{const:true},visible:{const:true},editable:{const:true},
  has_alpha:bool,pixel_sha256:hex})
const state=shape({image:expand(library.$defs.image),width:size,height:size,mode:{const:'RGB'},precision:{const:'u8-nonlinear'},space:{const:'sRGB'},
  stack:{type:'array',minItems:1,maxItems:8,items:layer},guard:hex})
const sample=shape({...expand(library.$defs.point).properties,rgba:{type:'array',minItems:4,maxItems:4,items:{type:'integer',minimum:0,maximum:255}}})
const outputs=[{state,display_open:{const:true}},{state},{before:state,state},{state,samples:{type:'array',maxItems:8,items:sample}},
  {before:state,state,rect:expand(library.$defs.rect),color:library.$defs.color,matched_pixels:{type:'integer',minimum:1,maximum:65536},
    outside_before:hex,outside_after:hex,expected_pixel_sha256:hex,exterior_unchanged:{const:true}},
  {state,target_id:{type:'string',maxLength:256},width:size,height:size,mime_type:{const:'image/png'},projection_sha256:hex,sha256:hex,parametric_png_v1:{type:'string',maxLength:1398104}},
  {session:expand(library.$defs.session),images:{type:'array',maxItems:8,items:shape({image:expand(library.$defs.image),width:size,height:size,layer_count:{type:'integer',minimum:1,maximum:8}})}}]
export const schemas=Object.fromEntries(Object.keys(operations).map((op,i)=>[op,{input_reference:op+'.input.v1',input_schema:expand(library.$defs[op]),
  output_reference:op+'.output.v1',output_schema:shape(outputs[i])}]))
export const catalog={module_id:id,capabilities:Object.entries(operations).map(([op,[description]])=>({capability_id:op,name:op,
  description,version,operation:toolName(op),input_schema:{reference:schemas[op].input_reference},output_schema:{reference:schemas[op].output_reference},
  requirements:{application_context:true,document_required:!['gimp.image.create','gimp.image.list'].includes(op),human_approval:'always'},verification:{supported:true,methods:['native_readback']}})),
  discovered_at:'2026-11-25T00:00:00Z'}
