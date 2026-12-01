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
