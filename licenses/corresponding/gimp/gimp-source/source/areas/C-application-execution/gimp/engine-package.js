import Ajv from 'ajv/dist/2020.js'
import {createHash} from 'node:crypto'
import {isDeepStrictEqual as same} from 'node:util'
import {inflateSync,crc32} from 'node:zlib'
import {homedir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {catalog,schemas,operations,toolName,version} from './catalog.js'
export {manifest,catalog,schemas} from './catalog.js'
const hash=data=>createHash('sha256').update(data).digest('hex')
const canonical=v=>Array.isArray(v)?v.map(canonical):v && typeof v==='object'?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v
const validator=new Ajv({strict:true})
const valid=Object.fromEntries(Object.entries(schemas).map(([id,s])=>[id,[validator.compile(s.input_schema),validator.compile(s.output_schema)]]))
const assert=condition=>{if(!condition)throw Error('GIMP native evidence invalid')}
function stateValid(s){
  const {guard,...fields}=s
  assert(hash(JSON.stringify(canonical(fields)))===guard)
  const tokens=new Set(),ids=new Set()
  for(const [i,l] of s.stack.entries()){
    assert(same(l.layer.image,s.image) && l.width===s.width && l.height===s.height && l.position===i)
    tokens.add(l.layer.layer_token);ids.add(l.layer.layer_id)
  }
  assert(tokens.size===s.stack.length && ids.size===s.stack.length)
}
function pngValid(r){
  const b=Buffer.from(r.parametric_png_v1,'base64')
  assert(b.length<=1048576 && b.toString('base64')===r.parametric_png_v1 && hash(b)===r.sha256 && b.subarray(0,8).toString('hex')==='89504e470d0a1a0a')
  let offset=8,data
  for(const name of ['IHDR','IDAT','IEND']){
    const len=b.readUInt32BE(offset),tag=b.toString('ascii',offset+4,offset+8),end=offset+8+len
    assert(tag===name && end+4<=b.length && crc32(b.subarray(offset+4,end))===b.readUInt32BE(end))
    const body=b.subarray(offset+8,end)
    if(tag==='IHDR')assert(len===13 && body.readUInt32BE(0)===r.width && body.readUInt32BE(4)===r.height && body.subarray(8).toString('hex')==='0806000000')
    if(tag==='IDAT')data=inflateSync(body,{maxOutputLength:(r.width*4+1)*r.height})
    if(tag==='IEND')assert(!len)
    offset=end+4
  }
  const stride=r.width*4+1,rows=[]
  assert(offset===b.length && data.length===stride*r.height)
  for(let i=0;i<data.length;i+=stride){assert(data[i]===0);rows.push(data.subarray(i+1,i+stride))}
  assert(hash(Buffer.concat(rows))===r.projection_sha256)
}
function verifyObservation(id,a,r){
  assert(valid[id][1](r))
  if(id==='gimp.image.list'){
    assert(r.session===a.session)
    const ids=new Set(),tokens=new Set()
    for(const state of r.images){
      assert(state.image.session===r.session)
      ids.add(state.image.image_id)
      tokens.add(state.image.image_token)
    }
    assert(ids.size===r.images.length && tokens.size===r.images.length)
    return {verified:true,evidence:{session:r.session,eligible_images:r.images.length}}
  }
  stateValid(r.state)
  const s=r.state,w=s.width,h=s.height
  if(a.image||a.layer)assert(same(s.image,a.image??a.layer.image))
  if(r.before){stateValid(r.before);assert(r.before.guard===a.expected_guard && same(r.before.image,s.image) && r.before.width===w && r.before.height===h)}
  if(id==='gimp.image.create'){
    assert(s.image.session===a.session && w===a.width && h===a.height && s.stack.length===1 && !s.stack[0].has_alpha && s.stack[0].name==='Background')
    assert(s.stack[0].pixel_sha256===hash(Buffer.alloc(w*h*4,Buffer.from(a.background.slice(1)+'ff','hex'))))
  }else if(id==='gimp.layer.create'){
    const [top,...old]=s.stack
    assert(top.name===a.name && top.has_alpha && top.pixel_sha256===hash(Buffer.alloc(w*h*4)))
    assert(same(old,r.before.stack.map(l=>({...l,position:l.position+1}))))
  }else if(id==='gimp.layer.inspect'){
    assert(s.stack.some(l=>same(l.layer,a.layer)) && same(r.samples.map(({x,y})=>({x,y})),a.probes))
    assert(a.probes.every(p=>p.x<w && p.y<h))
  }else if(id==='gimp.layer.fill_rectangle'){
    const index=s.stack.findIndex(l=>same(l.layer,a.layer))
    assert(index>=0 && same(r.rect,a.rect) && r.color===a.color && r.matched_pixels===a.rect.width*a.rect.height && r.exterior_unchanged && r.outside_before===r.outside_after)
    assert(a.rect.x+a.rect.width<=w && a.rect.y+a.rect.height<=h && r.expected_pixel_sha256===s.stack[index].pixel_sha256)
    assert(same(s.stack,r.before.stack.map((l,i)=>i===index?{...l,pixel_sha256:r.expected_pixel_sha256}:l)))
  }else if(id==='gimp.image.capture'){
    assert(s.guard===a.expected_guard && w===r.width && h===r.height && r.target_id===[s.image.session,s.image.image_id,s.image.image_token].join('/'))
    pngValid(r)
  }
  return {verified:true,evidence:{image_id:s.image.image_id,guard:s.guard,width:w,height:h,
    ...(r.matched_pixels && {matched_pixels:r.matched_pixels,exterior_sha256:r.outside_after,exterior_unchanged:true}),...(r.sha256 && {target_id:r.target_id,sha256:r.sha256})}}
}
let qualifiedGeneration
export function createModule(){
  const observed=new Map(),discovered=new Map()
  const capabilityMappings=Object.fromEntries(Object.entries(operations).map(([id,[description,effect]])=>[id,{version,allowLegacyChallenge:false,
    effects:[effect],approvalNotes:[description],tools:{[toolName(id)]:{effects:[effect],argumentsSchema:schemas[id].input_schema}}}]))
  return {capabilityMappings,async prepare({capability_id:id,arguments:a}){
    if(!valid[id]?.[0](a) || (a.rect && (a.rect.x+a.rect.width>256 || a.rect.y+a.rect.height>256)))throw Error('INVALID_ARGUMENTS')
    const image=a.image??a.layer?.image
    if(id==='gimp.image.create' || id==='gimp.image.list'){
      if(qualifiedGeneration && a.session!==qualifiedGeneration)throw Error('INVALID_ARGUMENTS')
    }else if(id==='gimp.image.inspect'){
      if(!same(observed.get(image.image_token)?.image??discovered.get(image.image_token),image))throw Error('INVALID_ARGUMENTS')
    }else{
      const state=observed.get(image.image_token)
      if(!state || !same(state.image,image) || (a.expected_guard && a.expected_guard!==state.guard) ||
        (a.layer && !state.stack.some(l=>same(l.layer,a.layer))) ||
        (a.rect && (a.rect.x+a.rect.width>state.width || a.rect.y+a.rect.height>state.height)) ||
        a.probes?.some(p=>p.x>=state.width || p.y>=state.height))throw Error('INVALID_ARGUMENTS')
    }
    return {capability_id:id,calls:[{toolName:toolName(id),arguments:structuredClone(a)}],approvalNotes:[operations[id][0]]}
  },async execute(plan,scope){
    const [call]=plan.calls
    const reply=await scope.invoke(call.toolName,call.arguments)
    if(reply.isError || !reply.structuredContent)throw Error('BACKEND_RESULT_INVALID')
    return reply.structuredContent
  },async verify(plan,result){
    try{
      const verification=verifyObservation(plan.capability_id,plan.calls[0].arguments,result)
      if(plan.capability_id==='gimp.image.create')assert(!observed.has(result.state.image.image_token))
      if(plan.capability_id==='gimp.image.list'){
        observed.clear()
        discovered.clear()
        for(const {image} of result.images)discovered.set(image.image_token,structuredClone(image))
      }else observed.set(result.state.image.image_token,structuredClone(result.state))
      return verification
    }
    catch{return {verified:false,evidence:{reason:'Native postcondition or result binding invalid'}}}
  }}
}
export async function prepareExecution({workspace,hostTransport}){
  if(process.env.PARAMETRIC_REVIEW_MODE==='indefinite')throw Error('GIMP requires finite operator review')
  const options={capabilityIds:Object.keys(operations),independentContext:true}
  if(hostTransport)return {...options,transport:hostTransport}
  const {qualify}=await import('./native-client.js')
  const peer=await qualify()
  qualifiedGeneration=peer.session
  for(const item of catalog.capabilities){
    if(['gimp.image.create','gimp.image.list'].includes(item.capability_id))item.description=operations[item.capability_id][0]+' Current qualified generation: '+peer.session
  }
  return {...options,southboundMcp:{command:process.execPath,args:[fileURLToPath(new URL('./backend.js',import.meta.url))],cwd:workspace,
    env:{HOME:homedir(),XDG_DATA_HOME:process.env.XDG_DATA_HOME||join(homedir(),'.local/share')},allowedTools:Object.keys(operations).map(toolName)}}
}
