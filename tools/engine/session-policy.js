// Installation-owner private protocol. Every Ask still enters the ordinary
// exact-operation review and one-call dispatch path.
import {randomUUID} from 'node:crypto'
import {isDeepStrictEqual as same} from 'node:util'
import {digestValue,hashBytes} from '../../areas/B-integration-core/execution/provenance-floor.js'
import {appendPolicyDecision,keys,policyPurpose,readPolicyIndex,uuid,verifyConfirmation} from '../../areas/B-integration-core/execution/session-policy-history.js'

function need(ok,code='POLICY_INVALID'){
  if(!ok)throw Object.assign(Error(code),{code})
}
export function openSessionPolicy({directory,scope,rows,spki,checkCurrent}){
  const session=randomUUID()
  const modes=new Map(),operations=new Map()
  const catalog=new Map(rows.map(row=>[row.id,structuredClone(row)]))
  let revision=0,pending,deadline,lastAck=null,closed=false,poisoned=false
  let expected=readPolicyIndex(directory).sha256
  function current(){
    need(!closed && !poisoned,'POLICY_UNAVAILABLE')
    need(readPolicyIndex(directory).sha256===expected,'POLICY_STALE')
  }
  function committed(){
    return [...operations.values()].filter(op=>op.committed()).map(op=>op.id)
  }
  function member(id){
    need(catalog.has(id))
    return {...catalog.get(id),mode:modes.get(id)??'Ask'}
  }
  function command(frame){
    current()
    // Only the actual committed journal tracked by this runtime can be
    // discounted for inspection while its result is pending.
    checkCurrent(committed()[0])
    if(frame.op==='inspect' && keys(frame,'op id')){
      return {status:{session,revision,scope,members:[...catalog.keys()].sort().map(member),last_ack:lastAck,in_flight:committed()}}
    }
    if(frame.op==='draft'){
      need(keys(frame,'op id mode members session revision') && ['Ask','Block'].includes(frame.mode))
      need(frame.session===session && frame.revision===revision,'POLICY_STALE')
      need(Array.isArray(frame.members) && frame.members.length && frame.members.length<=catalog.size &&
        new Set(frame.members).size===frame.members.length && frame.members.every(id=>catalog.has(id)))
      const members=[...frame.members].sort().map(member)
      deadline=performance.now()+60000
      pending={purpose:policyPurpose,session,revision,scope,mode:frame.mode,members,nonce:randomUUID(),
        expires_at:new Date(Date.now()+60000).toISOString()}
      return {challenge:pending}
    }
    need(frame.op==='confirm' && keys(frame,'op id nonce signature'))
    const c=pending
    need(c && frame.nonce===c.nonce && c.session===session && c.revision===revision,'POLICY_STALE')
    pending=undefined
    const now=Date.now(),end=Date.parse(c.expires_at)
    need(performance.now()<deadline && now>=end-60000 && now<end,'POLICY_EXPIRED')
    need(typeof frame.signature==='string' && frame.signature.length===88 && verifyConfirmation(spki,c,frame.signature),'POLICY_SIGNATURE')
    const ids=c.members.map(r=>r.id)
    need(same(c.members,ids.map(member)),'POLICY_STALE')
    const affected=[...operations.values()].filter(op=>ids.includes(op.capability))
    const in_flight=affected.filter(op=>op.committed()).map(op=>op.id)
    const row={challenge:c,signature:frame.signature,confirmed_at:new Date(now).toISOString(),in_flight}
    try{expected=appendPolicyDecision(directory,expected,row,spki)}
    catch{poisoned=true;need(false,'POLICY_STORAGE')}
    for(const id of ids)modes.set(id,c.mode)
    revision++
    // No await between durable publication, revocation and acknowledgment.
    // A previously committed call keeps its ordinary completion/unknown path.
    for(const op of affected)if(!op.committed())op.cancel(c.mode)
    lastAck={session,nonce:c.nonce,revision,mode:c.mode,members:ids,in_flight}
    return {ack:lastAck}
  }
  return {
    command(frame){
      need(uuid.test(frame?.id))
      return structuredClone(command(frame))
    },
    register(id,capability,committed,cancel){
      this.check(capability)
      operations.set(id,{id,capability,committed,cancel})
    },
    check(id){
      current()
      need(catalog.has(id) && modes.get(id)!=='Block','SESSION_POLICY_BLOCKED')
    },
    finish(id){operations.delete(id)},
    close(){closed=true;pending=undefined},
  }
}

export function sessionPolicyInputs({subject,binding,epoch,installation,generation,head,edition,spki,ids}){
  const scope={installation,epoch,generation,edition,receipt_sha256:subject.product_receipt_sha256,
    binding_sha256:subject.binding_sha256,subject_sha256:digestValue(subject),module:binding.application.identity,
    primary:binding.agent.identity,primary_role:'primary',security_head:{revision:head.revision,sha256:head.sha256},
    operator_sha256:hashBytes(Buffer.from(spki,'base64'))}
  const rows=ids.map(id=>{
    const r=subject.catalog[id]
    need(r?.approval==='always','POLICY_UNAVAILABLE')
    return {id,version:r.version,human_approval:r.approval,input_reference:r.input_reference,
      output_reference:r.output_reference,input_sha256:digestValue(r.input_schema),output_sha256:digestValue(r.output_schema),
      effects:r.effects,native_tool:r.native_tool}
  })
  return {scope,rows}
}
