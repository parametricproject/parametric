import {join} from 'node:path'
import {openAdmission,withAdmission} from '../engine/component-admission.js'

const official=Object.freeze({requiredDomain:'official-pnap'})
export function officialReader(){return openAdmission(official)}

export function officialAuthority(result){
  return result?.authority?.mode===official.requiredDomain && typeof result.authority.root_sha256==='string' &&
    /^[0-9a-f]{64}$/.test(result.authority.root_sha256)
}

export function inspectOfficial(edition,reader){
  let result
  try{result=(reader??officialReader()).inspect(edition)}catch{return {edition,disposition:'unavailable',code:'ADMISSION_UNAVAILABLE'}}
  if(result.disposition==='unavailable')return result
  return result.edition===edition && officialAuthority(result)?result:
    {edition,disposition:'unavailable',code:'ADMISSION_AUTHORITY'}
}

export function requireOfficial(edition,reader){
  const result=inspectOfficial(edition,reader)
  if(result.disposition!=='admitted'){
    const code=/^ADMISSION_[A-Z_]+$/.test(result.code)?result.code:'ADMISSION_AUTHORITY'
    const diagnostic='Official Node admission unavailable ('+code+'). Inspect c security and c inventory.'
    throw Object.assign(Error(diagnostic),{code,diagnostic})
  }
  return result
}

// Discovery is a read-only, measured preflight. The Engine still owns each effect.
export function officialOffer(node,reader){
  try{
    reader??=officialReader()
    const status=inspectOfficial(node.id,reader)
    if(status.disposition!=='admitted')return status
    reader.check({edition:node.id,action:'discovery',caller:join(node.application.root,node.application.descriptor)},status)
    return status
  }catch(error){
    return {edition:node.id,disposition:'unavailable',code:/^ADMISSION_[A-Z_]+$/.test(error.code)?error.code:'ADMISSION_UNAVAILABLE'}
  }
}

export function withOfficialAdmission(request,run){
  return withAdmission(request,recheck=>{
    // A predecessor reader can ignore unknown options. Require its authenticated
    // subject result to identify the official domain before entering the callback.
    const subject=requireOfficial(request.edition)
    const stamp=recheck()
    if(stamp.revision!==subject.revision || stamp.sha256!==subject.sha256)throw Error('Admission changed. Inspect c security.')
    return run(recheck)
  },official)
}

const local=Object.freeze({requiredDomain:'local-operator'})
export function localReader(){return openAdmission(local)}
export function nodeReader(node){return node.domain===local.requiredDomain?localReader():officialReader()}
export function trustLabel(mode){
  if(mode==='official-pnap')return 'Official — PNAP admitted'
  if(mode===local.requiredDomain)return 'Local development — Operator trusted'
  return 'Admission unavailable'
}

export function inspectNode(node,reader=nodeReader(node)){
  if(node.domain!==local.requiredDomain)return inspectOfficial(node.id,reader)
  const blocked={edition:node.id,disposition:'unavailable',code:'ADMISSION_AUTHORITY'}
  try{
    const result=reader.inspect(node.id)
    if(result.disposition==='unavailable')return result
    if(result.edition!==node.id || result.authority?.mode!==local.requiredDomain ||
      !/^[0-9a-f]{64}$/.test(result.authority.root_sha256))return blocked
    if(result.disposition==='admitted'){
      const active=reader.resolveLocal(node.id)
      if(active.receipt_sha256!==node.receipt || active.binding_sha256!==node.binding ||
        active.revision!==result.revision || active.sha256!==result.sha256)return {...blocked,code:'ADMISSION_STALE'}
    }
    return result
  }catch{return blocked}
}

export function requireNode(node,reader=nodeReader(node)){
  if(node.domain!==local.requiredDomain)return requireOfficial(node.id,reader)
  const result=inspectNode(node,reader)
  if(result.disposition!=='admitted'){
    const code=/^ADMISSION_[A-Z_]+$/.test(result.code??'')?result.code:'ADMISSION_AUTHORITY'
    throw Object.assign(Error('Local admission unavailable ('+code+'). Inspect c local and m recovery.'),{code})
  }
  return result
}

export function nodeOffer(node,reader=nodeReader(node)){
  if(node.domain!==local.requiredDomain)return officialOffer(node,reader)
  try{
    const status=requireNode(node,reader)
    reader.check({edition:node.id,action:'discovery',caller:join(node.application.root,node.application.descriptor)},
      {revision:status.revision,sha256:status.sha256})
    return status
  }catch(error){
    return {edition:node.id,disposition:'unavailable',code:/^ADMISSION_[A-Z_]+$/.test(error.code??'')?error.code:'ADMISSION_UNAVAILABLE'}
  }
}

export function withNodeAdmission(node,request,run){
  if(node.id!==request.edition)throw Error('Node edition changed. Select the Node again.')
  if(node.domain!==local.requiredDomain)return withOfficialAdmission(request,run)
  const initial=requireNode(node)
  const expectedHead=node.head
  if(initial.revision!==expectedHead?.revision || initial.sha256!==expectedHead?.sha256)throw Error('Local admission changed. Inspect c local.')
  return withAdmission(request,recheck=>{
    const subject=requireNode(node)
    const stamp=recheck()
    if(stamp.revision!==subject.revision || stamp.sha256!==subject.sha256)
      throw Error('Local admission changed. Inspect c local.')
    return run(recheck)
  },{...local,expectedHead})
}
