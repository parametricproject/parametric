// Installation-private evidence. Ordinary readers never complete a partial migration.
import {createHash} from 'node:crypto'
import {closeSync,constants,fstatSync,lstatSync,openSync,readFileSync,realpathSync} from 'node:fs'
import {join} from 'node:path'
import {isDeepStrictEqual} from 'node:util'

const hex=/^[a-f0-9]{64}$/
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/
const hasKeys=(obj,names)=>obj && isDeepStrictEqual(Object.keys(obj).sort(),names.split(' ').sort())
export const hashBytes=bytes=>createHash('sha256').update(bytes).digest('hex')
export const digestValue=value=>hashBytes(JSON.stringify(value))
export const present=path=>Boolean(lstatSync(path,{throwIfNoEntry:false}))
export function requireHistory(ok){
  if(!ok)throw Object.assign(Error('Execution history missing, incompatible or interrupted'),{code:'EXECUTION_HISTORY_INCOMPATIBLE'})
}
export function privateRecord(path,limit=65536){
  requireHistory(realpathSync(path)===path)
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK)
  try{
    const s=fstatSync(fd,{bigint:true})
    requireHistory(s.isFile() && s.uid===BigInt(process.getuid()) && s.nlink===1n && !(s.mode&0o077n) && s.size>0n && s.size<=BigInt(limit))
    const bytes=readFileSync(fd),after=lstatSync(path,{bigint:true})
    requireHistory(s.dev===after.dev && s.ino===after.ino && s.ctimeNs===after.ctimeNs && BigInt(bytes.length)===s.size)
    return {value:JSON.parse(bytes),sha256:hashBytes(bytes)}
  }finally{closeSync(fd)}
}
export function executionFloor(path,{pending=false}={}){
  const marker=join(path,'instance.json'),floor=join(path,'provenance-floor.json'),index=join(path,'provenance-index.json')
  const m=present(marker)?privateRecord(marker).value:null
  if(!m || m.version===1){
    requireHistory(!present(floor) && !present(index) && !m?.transition && !m?.provenance)
    const anchor=join(path,'owner.lock','component-gate.json')
    if(present(anchor)){
      const active=join(privateRecord(anchor).value.components,'active.json')
      if(present(active))requireHistory(privateRecord(active).value.minimum_reader!==2)
    }
    return null
  }
  requireHistory(m.version===2 && [undefined,2].includes(m.executionStorage) && /^[a-f0-9]{64}$/.test(m.provenance))
  const saved=present(floor)?privateRecord(floor).value:null
  const intent=m.transition??saved
  requireHistory(intent?.format===1 && intent.installation===m.id && digestValue(intent)===m.provenance && (!saved||isDeepStrictEqual(saved,intent)))
  requireHistory(hasKeys(intent,'format installation epoch components selection reader legacy_history') && uuid.test(intent.epoch) &&
    uuid.test(intent.installation) && hex.test(intent.reader) && hex.test(intent.legacy_history))
  const original=intent.selection
  requireHistory(((original.format===2 && hasKeys(original,'format minimum_reader current previous policy')) ||
    (original.format===4 && original.admission_reader===2 && hasKeys(original,'format admission_reader minimum_reader current previous policy'))) &&
    original.minimum_reader===1 && hex.test(original.current) && (original.previous===null || hex.test(original.previous)) &&
    hasKeys(original.policy,'revision sha256') && Number.isSafeInteger(original.policy.revision) && original.policy.revision>0 && hex.test(original.policy.sha256))
  const anchor=privateRecord(join(path,'owner.lock','component-gate.json')).value
  requireHistory([1,2].includes(anchor.format) && anchor.installation===m.id && anchor.components===intent.components &&
    typeof intent.components==='string' && intent.components.startsWith('/') && realpathSync(intent.components)===intent.components)
  const sel=privateRecord(join(anchor.components,'active.json')).value
  if(m.transition){
    requireHistory(pending && (isDeepStrictEqual(sel,intent.selection) || isDeepStrictEqual(sel,{...intent.selection,format:original.format===4?4:3,minimum_reader:2})))
  }else{
    requireHistory(saved && (sel.format===3 || (sel.format===4 && sel.admission_reader===2)) && sel.minimum_reader===2)
    const ix=privateRecord(index,8*1024*1024).value
    requireHistory([1,2].includes(ix.format) && ix.epoch===intent.epoch && ix.uses && typeof ix.uses==='object' && !Array.isArray(ix.uses))
  }
  return {marker:m,intent}
}
