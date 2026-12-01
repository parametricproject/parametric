import {validImage} from './png.js'
import Ajv from 'ajv/dist/2020.js'
import {isDeepStrictEqual as equal} from 'node:util'
import {fileURLToPath} from 'node:url'
import {backendSchema,operations,schemas,toolName,version} from './catalog.js'
import {environment,run} from './peer.js'
export {catalog,manifest,schemas} from './catalog.js'
const ajv=new Ajv({strict:true})
const checks=Object.fromEntries(Object.entries(schemas).map(([id,s])=>[id,ajv.compile(s.input_schema)]))
const outputs=Object.fromEntries(Object.entries(schemas).map(([id,s])=>[id,ajv.compile(s.output_schema)]))
const inspect='kicad.board.inspect', place='kicad.footprint.place'
function require(ok){if(!ok)throw Error('KiCad target, operands or native evidence invalid')}
function pads(state){return state.footprints.flatMap(f=>f.pads)}
function endpoints(a,s){return [a.from,a.to].map(id=>pads(s).find(p=>p.id===id))}
function inBoard(p){return p.x>=11000000 && p.x<=34000000 && p.y>=11000000 && p.y<=39000000}
function operands(id,a,old){
  require(checks[id]?.(a))
  if(id===inspect)return
  require(old && equal(a.target,old.state.target) && old.drc.violations===0)
  if(id==='kicad.board.capture')return
  const s=old.state
  if(id===place){
    const fp=s.footprints.find(f=>f.id===a.footprint)
    require(fp && !(equal(fp.position,a.position) && fp.degrees===a.degrees) && inBoard(a.position) && !s.tracks.some(t=>fp.pads.some(p=>t.connected.includes(p.id))))
  }else{
    const [p,q]=endpoints(a,s)
    require(p && q && p.id!==q.id && p.net===a.net && q.net===a.net && p.code===a.code && q.code===a.code)
    require(!s.footprints.some(f=>f.pads.includes(p)&&f.pads.includes(q)))
    require(!s.tracks.some(t=>t.connected.includes(p.id)&&t.connected.includes(q.id)))
    const path=[p.position,...a.via_points,q.position]
    require(new Set(path.map(v=>v.x+','+v.y)).size===path.length && path.every(inBoard))
    for(const [i,v] of path.slice(1).entries()){
      const dx=Math.abs(v.x-path[i].x),dy=Math.abs(v.y-path[i].y)
      require(dx===0 || dy===0 || dx===dy)
    }
  }
}
function verify(id,a,old,r){
  require(outputs[id](r) && r.state.target.project===a.target.project)
  const s=r.state
  const ids=[...s.footprints,...pads(s),...s.tracks].map(x=>x.id)
  require(ids.length===new Set(ids).size)
  if(id===inspect)return require(equal(s.target,a.target) && !r.added.length)
  if(id==='kicad.board.capture'){
    require(equal(s,old.state) && equal(r.drc,old.drc) && !r.added.length && equal(s.target,a.target))
    return require(r.target_id===[a.target.project,a.target.revision,a.target.guard].join('/') && validImage(r))
  }
  require(old && equal(old.state.target,a.target) && s.target.revision!==a.target.revision && s.target.guard!==a.target.guard)
  const prev=old.state
  require(r.drc.violations===0 && equal(prev.tracks,s.tracks.filter(t=>!r.added.includes(t.id))))
  if(id===place){
    require(!r.added.length && old.drc.unconnected===r.drc.unconnected)
    require(equal(s.footprints.map(f=>f.id),prev.footprints.map(f=>f.id)))
    for(const [i,f] of s.footprints.entries()){
      const prior=prev.footprints[i]
      if(f.id!==a.footprint){require(equal(prior,f));continue}
      require(equal(f.position,a.position) && f.degrees===a.degrees && f.side===a.side && f.reference===prior.reference)
      require(equal(f.pads.map(({position,...rest})=>rest),prior.pads.map(({position,...rest})=>rest)))
    }
  }else{
    const [p,q]=endpoints(a,prev)
    const points=[p.position,...a.via_points,q.position]
    require(equal(s.footprints,prev.footprints) && r.drc.unconnected===old.drc.unconnected-1)
    require(r.added.length===points.length-1 && new Set(r.added).size===r.added.length)
    for(const [i,id] of r.added.entries()){
      const track=s.tracks.find(t=>t.id===id)
      require(track && equal(track.start,points[i]) && equal(track.end,points[i+1]) && track.width===a.width && track.layer===a.layer &&
        track.net===a.net && track.code===a.code && equal(track.connected.toSorted(),[a.from,a.to].sort()))
    }
  }
}
export function createModule(){
  let last
  const capabilityMappings=Object.fromEntries(Object.entries(operations).map(([id,[description,,effect]])=>[id,{version,allowLegacyChallenge:false,
    effects:[effect],approvalNotes:[description],tools:{[toolName(id)]:{effects:[effect],argumentsSchema:backendSchema(id)}}}]))
  return {capabilityMappings,async prepare({capability_id:id,arguments:a}){
    operands(id,a,last)
    const current=JSON.parse(await run('target'))
    if(id!==inspect)require(equal(current,a.target))
    return {capability_id:id,calls:[{toolName:toolName(id),arguments:{...structuredClone(a),target:current}}],approvalNotes:[operations[id][0]]}
  },async execute(plan,scope){
    const [call]=plan.calls
    const r=await scope.invoke(call.toolName,call.arguments)
    if(r.isError || !r.structuredContent)throw Error('KiCad native result unavailable')
    return r.structuredContent
  },async verify(plan,r){
    try{
      verify(plan.capability_id,plan.calls[0].arguments,last,r)
      last=structuredClone(r)
      return {verified:true,evidence:{...r.state.target,...r.drc,added:r.added,...(r.sha256 && {target_id:r.target_id,sha256:r.sha256})}}
    }catch{return {verified:false,evidence:{reason:'KiCad native readback or binding failed'}}}
  }}
}
export async function prepareExecution({workspace,hostTransport}){
  if(hostTransport || process.env.PARAMETRIC_REVIEW_MODE==='indefinite')throw Error('KiCad requires finite review and native Engine stdio')
  const project=await run('check')
  return {capabilityIds:Object.keys(operations),independentContext:false,southboundMcp:{command:process.execPath,cwd:workspace,
    args:[fileURLToPath(new URL('./backend.js',import.meta.url))],env:{...environment(),KICAD_ENROLLED_PROJECT:project},
    allowedTools:Object.keys(operations).map(toolName)}}
}
