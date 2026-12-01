// Private evidence for operator-confirmed session restrictions. Inspection
// authenticates past decisions, but only the owning live process applies them.
import {createPublicKey,randomUUID,verify} from 'node:crypto'
import {closeSync,constants,fsyncSync,openSync,readdirSync,renameSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {isDeepStrictEqual as same} from 'node:util'
import {digestValue,hashBytes,privateRecord,requireHistory as need} from './provenance-floor.js'

export const uuid=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/
const hex=/^[0-9a-f]{64}$/
const limit=8*1024*1024
export const policyPurpose='session-ask-block/v1'
export function keys(value,fields){
  return value && typeof value==='object' && !Array.isArray(value) && same(Object.keys(value).sort(),fields.split(' ').sort())
}
export function verifyConfirmation(spki,challenge,signature){
  const bytes=Buffer.from(spki,'base64'),sig=Buffer.from(signature,'base64')
  const key=createPublicKey({key:bytes,type:'spki',format:'der'})
  return key.asymmetricKeyType==='ed25519' && sig.length===64 && sig.toString('base64')===signature &&
    verify(null,Buffer.from(JSON.stringify(challenge)),key,sig)
}
const mode=value=>value==='Ask' || value==='Block'
const text=value=>typeof value==='string' && value.length>0 && value.length<=512
function validMember(r){
  return keys(r,'id version human_approval input_reference output_reference input_sha256 output_sha256 effects native_tool mode') &&
    [r.id,r.version,r.input_reference,r.output_reference,r.native_tool].every(text) &&
    r.human_approval==='always' && [r.input_sha256,r.output_sha256].every(v=>hex.test(v)) &&
    Array.isArray(r.effects) && r.effects.every(text) && mode(r.mode)
}
export function inspectPolicyHistory(path,index,floor,records){
  const sessions=new Map(),nonces=new Set(),receipts=new Set()
  need(Array.isArray(index.decisions))
  for(const row of index.decisions){
    need(keys(row,'challenge signature confirmed_at in_flight'))
    receipts.add(digestValue(row))
    const c=row.challenge,s=c.scope
    need(keys(c,'purpose nonce session expires_at revision scope mode members') && c.purpose===policyPurpose && mode(c.mode) &&
      uuid.test(c.nonce) && !nonces.has(c.nonce) && uuid.test(c.session) && Number.isSafeInteger(c.revision))
    nonces.add(c.nonce)
    need(keys(s,'installation epoch generation edition receipt_sha256 binding_sha256 subject_sha256 module primary primary_role security_head operator_sha256') &&
      s.installation===floor.installation && s.epoch===floor.epoch && s.primary_role==='primary' &&
      [s.edition,s.primary,s.module].every(text) && keys(s.security_head,'revision sha256') &&
      Number.isSafeInteger(s.security_head.revision) && s.security_head.revision>0 &&
      [s.generation,s.receipt_sha256,s.binding_sha256,s.subject_sha256,s.operator_sha256,s.security_head.sha256].every(v=>hex.test(v)))
    if(!sessions.has(c.session)){
      const {value:trust}=privateRecord(join(path,'history-session-policy-'+c.session+'.json'))
      need(keys(trust,'purpose session scope_sha256 spki') && trust.purpose===policyPurpose && trust.session===c.session &&
        trust.scope_sha256===digestValue(s) && hashBytes(Buffer.from(trust.spki,'base64'))===s.operator_sha256)
      sessions.set(c.session,{scope:s,spki:trust.spki,revision:0,modes:new Map()})
    }
    const live=sessions.get(c.session)
    need(c.revision===live.revision && same(live.scope,s) && verifyConfirmation(live.spki,c,row.signature))
    live.revision++
    need(Array.isArray(c.members) && c.members.length && c.members.every(validMember))
    const ids=c.members.map(r=>r.id)
    need(same(ids,[...new Set(ids)].sort()))
    for(const member of c.members){
      const prior=live.modes.get(member.id)
      need(member.mode===(prior?.mode??'Ask') && (!prior || same(prior,member)))
      live.modes.set(member.id,{...member,mode:c.mode})
    }
    const at=Date.parse(row.confirmed_at),end=Date.parse(c.expires_at)
    need(Number.isFinite(at) && Number.isFinite(end) && at>=end-60000 && at<end)
    need(Array.isArray(row.in_flight) && row.in_flight.length<=1 && row.in_flight.every(id=>{
      const record=records.find(r=>r.invocation_id===id)
      const member=c.members.find(r=>r.id===record?.capability_id)
      return uuid.test(id) && member && record.dispatch_count===1 && record.approval_state==='approved' &&
        record.core_node_id===s.installation && record.module_id===s.module.slice(0,s.module.lastIndexOf('@')) &&
        record.capability_version===member.version && record.input_schema_reference===member.input_reference &&
        record.output_schema_reference===member.output_reference && same(record.declared_effects,[...member.effects].sort()) &&
        same(record.disclosed_effects,record.declared_effects)
    }))
  }
  for(const name of readdirSync(path).filter(name=>name.startsWith('history-grant-policy-'))){
    const pin=name.slice('history-grant-policy-'.length,-5)
    need(name.endsWith('.json') && receipts.has(pin) && same(privateRecord(join(path,name)).value,{sha256:pin}))
  }
  return {decisions:index.decisions.length,sha256:digestValue(index.decisions)}
}

function publish(path,name,value){
  const temp=join(path,'.policy-write-'+randomUUID())
  const bytes=Buffer.from(JSON.stringify(value))
  need(bytes.length<=limit)
  writeFileSync(temp,bytes,{mode:0o600,flag:'wx',flush:true})
  renameSync(temp,join(path,name))
  const dir=openSync(path,constants.O_DIRECTORY)
  try{fsyncSync(dir)}finally{closeSync(dir)}
}
export function readPolicyIndex(path){return privateRecord(join(path,'provenance-index.json'),limit)}
export function appendPolicyDecision(path,expected,row,spki){
  const {value:index,sha256}=readPolicyIndex(path)
  need(expected===sha256)
  const c=row.challenge
  need(index.epoch===c.scope.epoch && (index.format===1 || index.format===2))
  if(index.format===1){
    // Publish an empty successor first. From this sync onward dev.17 refuses
    // startup, recovery access and installed target validation.
    index.format=2
    index.decisions=[]
    publish(path,'provenance-index.json',index)
  }
  if(c.revision===0){
    publish(path,'history-session-policy-'+c.session+'.json',{purpose:policyPurpose,session:c.session,scope_sha256:digestValue(c.scope),spki})
  }
  index.decisions.push(row)
  publish(path,'provenance-index.json',index)
  // An acknowledged head also has an immutable receipt. A lone stale index
  // cannot discard it, including when read by the actual predecessor.
  const pin=digestValue(row)
  publish(path,'history-grant-policy-'+pin+'.json',{sha256:pin})
  return digestValue(index)
}
