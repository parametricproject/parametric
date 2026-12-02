// The installation bootstrap independently authenticates the root. A status
// packet contains neither its verifier nor a choice of installation authority.
import {createPublicKey,verify} from 'node:crypto'
import {join} from 'node:path'
import {privateRecord,hashBytes} from '../../areas/B-integration-core/execution/provenance-floor.js'

export function requireAuthority(condition){
  if(!condition)throw Object.assign(Error('ADMISSION_AUTHORITY'),{code:'ADMISSION_AUTHORITY'})
}
export function readAuthority(store){
  try{
    const {value,sha256}=privateRecord(join(store,'installation-authority.json'),4096)
    return decodeAuthority(value,sha256)
  }catch{requireAuthority(false)}
}
export function decodeAuthority(value,sha256){
    requireAuthority(Object.keys(value).sort().join(',')==='format,issuer,mode,root_sha256,scope,spki' &&
      value.format===1 && ['official-pnap','standalone-operator'].includes(value.mode) &&
      [value.issuer,value.scope].every(v=>typeof v==='string' && /^[!-~][ -~]{0,127}$/.test(v)))
    const bytes=Buffer.from(value.spki,'base64')
    requireAuthority(bytes.toString('base64')===value.spki && hashBytes(bytes)===value.root_sha256)
    const key=createPublicKey({type:'spki',format:'der',key:bytes})
    requireAuthority(key.asymmetricKeyType==='ed25519' && key.export({type:'spki',format:'der'}).equals(bytes))
    return {value,sha256,key}
}
export function verifyStatus(authority,status,bytes,signature){
  const {value,key}=authority
  requireAuthority(status.format===1 || status.format===2)
  const prefix=Buffer.from('parametric-admission/v'+status.format+'\0'+value.mode+'\0')
  requireAuthority(value.issuer===status.issuer && value.scope===status.scope &&
    status.purpose===(value.mode==='official-pnap'?'production':'operator'))
  if(!Buffer.isBuffer(signature) || signature.length!==64 || !verify(null,Buffer.concat([prefix,bytes]),key,signature)){
    throw Object.assign(Error('ADMISSION_SIGNATURE'),{code:'ADMISSION_SIGNATURE'})
  }
}
