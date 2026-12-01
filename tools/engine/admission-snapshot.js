// Format 2 carries the complete signed disposition history for its issuer/scope.
// Validation operates on parsed fields; Ed25519 always verifies the original bytes.
import {isDeepStrictEqual as same} from 'node:util'

const hex=/^[a-f0-9]{64}$/
const editionId=/^[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+$/
const object=value=>value!==null && typeof value==='object' && !Array.isArray(value)
const keys=(v,names)=>object(v) && same(Object.keys(v).sort(),names.split(' ').sort())
const digest=value=>typeof value==='string' && hex.test(value)
const instant=value=>typeof value==='string' && Number.isFinite(Date.parse(value)) && new Date(value).toISOString()===value

// JSON.parse accepts repeated members. Signed format 2 has exactly one
// interpretation even for parsers that would otherwise choose the first name.
function uniqueMembers(bytes,need){
  const text=new TextDecoder('utf-8',{fatal:true}).decode(bytes)
  const stack=[]
  for(const match of text.matchAll(/"(?:\\[\s\S]|[^"\\])*"\s*:|"(?:\\[\s\S]|[^"\\])*"|[{}\[\]]/g)){
    const token=match[0]
    if(token==='{' || token==='[')stack.push(token==='{'?new Set():null)
    else if(token==='}' || token===']')stack.pop()
    else if(token.endsWith(':')){
      const name=JSON.parse(token.slice(0,-1))
      const names=stack.at(-1)
      need(names && !names.has(name))
      names.add(name)
    }
  }
}
function validTerm(v,disposition){
  if(v?.kind==='persistent')return keys(v,'kind')
  return keys(v,'kind expires_at disposition_sha256') && v.kind==='finite' &&
    instant(v.expires_at) && v.disposition_sha256===disposition
}

export function validateSnapshot(s,bytes,need){
  uniqueMembers(bytes,need)
  need(keys(s,'format reader issuer scope purpose issued_at revision index_sha256 verifier_sha256 common_files subjects history'))
  need(object(s.history) && instant(s.issued_at) && digest(s.index_sha256) && object(s.common_files) &&
    Object.values(s.common_files).every(digest) && s.verifier_sha256.every(digest))
  const identities=new Map()
  for(const [receipt,record] of Object.entries(s.history)){
    need(digest(receipt) && keys(record,'edition events') && typeof record.edition==='string' &&
      editionId.test(record.edition) && !identities.has(record.edition) && Array.isArray(record.events) && record.events.length)
    identities.set(record.edition,receipt)
    let previous
    const decisions=new Set()
    for(const e of record.events){
      need(object(e) && Number.isSafeInteger(e.revision) && e.revision>(previous?.revision??0) && e.revision<=s.revision)
      need(digest(e.disposition_sha256) && !decisions.has(e.disposition_sha256))
      decisions.add(e.disposition_sha256)
      if(e.action==='withdraw'){
        need(keys(e,'action revision disposition_sha256') && previous?.action!=='withdraw')
      }else{
        const reinstating=previous?.action==='withdraw'
        need(e.action===(reinstating?'reinstate':previous?'supersede':'admit'))
        need(keys(e,reinstating?'action revision disposition_sha256 validity withdrawn_revision':'action revision disposition_sha256 validity'))
        if(reinstating)need(e.withdrawn_revision===previous.revision,'ADMISSION_WITHDRAWN')
        need(validTerm(e.validity,e.disposition_sha256))
      }
      previous=e
    }
  }
  const supported=new Set(['disposition','product_receipt_sha256','binding_sha256','assignment','assessment_sha256',
    'native_boundary_sha256','requirements','files','catalog','callers','readiness_member','producer','reviewer','owner_disposition_sha256','validity'])
  for(const [edition,row] of Object.entries(s.subjects)){
    need(object(row) && Object.keys(row).every(k=>supported.has(k)) && digest(row.product_receipt_sha256) &&
      identities.get(edition)===row.product_receipt_sha256)
    const event=s.history[row.product_receipt_sha256].events.at(-1)
    need(row.owner_disposition_sha256===event.disposition_sha256)
    if(event.action==='withdraw')need(row.disposition==='withdrawn' && !Object.hasOwn(row,'validity'))
    else need(row.disposition==='admitted' && same(row.validity,event.validity) &&
      [row.binding_sha256,row.assessment_sha256,row.native_boundary_sha256].every(digest) &&
      object(row.catalog) && object(row.files) && object(row.callers) && object(row.assignment))
  }
}

export function snapshotWithdrawals(s,previousStatus,priorWithdrawals,need){
  // Every observed event remains the same parsed JSON value in the signed
  // prefix, including when the latest index omits its receipt from subjects.
  if(previousStatus?.format===2){
    for(const [receipt,record] of Object.entries(previousStatus.history)){
      const current=s.history[receipt]
      need(current?.edition===record.edition && same(current.events.slice(0,record.events.length),record.events),'ADMISSION_FLOOR')
    }
    for(const [receipt,record] of Object.entries(s.history)){
      const added=record.events.slice(previousStatus.history[receipt]?.events.length??0)
      need(added.every(e=>e.revision>previousStatus.revision),'ADMISSION_FLOOR')
    }
  }else if(previousStatus){
    for(const [receipt,rev] of Object.entries(priorWithdrawals)){
      const before=s.history[receipt]?.events.filter(e=>e.revision<=previousStatus.revision).at(-1)
      need(before?.action==='withdraw' && before.revision===rev,'ADMISSION_WITHDRAWN')
    }
    for(const record of Object.values(s.history)){
      const event=record.events.at(-1)
      if(event.action!=='withdraw')need(event.revision>previousStatus.revision &&
        event.disposition_sha256!==previousStatus.subjects[record.edition]?.owner_disposition_sha256,'ADMISSION_REQUIREMENT')
    }
  }
  const withdrawals={}
  for(const [receipt,{events}] of Object.entries(s.history)){
    const last=events.at(-1)
    if(last.action==='withdraw')withdrawals[receipt]=last.revision
  }
  return withdrawals
}
