// Private, explicitly enrolled operator decisions. The official selection,
// instance, owner lock and invocation store remain the installation's own.
import {lstatSync,readFileSync,mkdtempSync,renameSync,realpathSync} from 'node:fs'
import {dirname,join,relative} from 'node:path'
import {fileURLToPath,pathToFileURL} from 'node:url'
import {isBuiltin,registerHooks,createRequire} from 'node:module'
import {isDeepStrictEqual as same} from 'node:util'
import {decodeAuthority,verifyStatus} from './installation-authority.js'
import {snapshotWithdrawals} from './admission-snapshot.js'
import {privateRecord,hashBytes} from '../../areas/B-integration-core/execution/provenance-floor.js'

const hex=/^[0-9a-f]{64}$/
const editionId=/^[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+$/
const keys=(v,names)=>v && typeof v==='object' && !Array.isArray(v) && same(Object.keys(v).sort(),names.split(' ').sort())

function sameDecision(a,b){
  return a && b && a.op===b.op && a.base===b.base && same(a.pins,b.pins)
}

export function localPolicy({stateDirectory,store,need,hash,readBytes,writeBytes,sync,parseStatus,official,officialAt,officialIndex,ownerCheck}){
  const state=join(stateDirectory,'local-admission'),storeRoot=join(store,'local')
  const floorPath=join(stateDirectory,'local-admission-floor.json')
  const instance=()=>privateRecord(join(stateDirectory,'instance.json')).value.id
  function object(dir,pin,suffix='',limit=8*1024*1024){
    need(typeof pin==='string' && hex.test(pin),'ADMISSION_PIN')
    const bytes=readBytes(dir,pin+suffix,limit)
    need(hash(bytes)===pin,'ADMISSION_PIN')
    return bytes
  }
  function read(retry){
    const installation=instance()
    const floor=lstatSync(floorPath,{throwIfNoEntry:false})?privateRecord(floorPath).value:null
    if(lstatSync(floorPath,{throwIfNoEntry:false}))need(keys(floor,'installation sequence base') &&
      floor.installation===installation && Number.isSafeInteger(floor.sequence) && floor.sequence>0 && hex.test(floor.base),'ADMISSION_FLOOR')
    if(!lstatSync(state,{throwIfNoEntry:false})){
      need(!floor,'ADMISSION_FLOOR')
      return {installation,sequence:0,base:null,authority:null,status:null}
    }
    const st=lstatSync(state)
    need(st.isDirectory() && realpathSync(state)===state && st.uid===process.getuid() && !(st.mode&0o077),'ADMISSION_FLOOR')
    const head=privateRecord(join(state,'current.json')).value
    const r=JSON.parse(object(state,head.base))
    need(r.installation===installation && Number.isSafeInteger(r.sequence) && r.sequence>0 && head.sequence===r.sequence,'ADMISSION_FLOOR')
    const next={installation,sequence:r.sequence,base:head.base}
    if(!same(floor,next)){
      // Only the original owner-reviewed command can complete a split.
      // Losing either side never resets an established local enrollment.
      need(sameDecision(retry,r.request) &&
        r.sequence===(floor?.sequence??0)+1 &&
        r.request.base===(floor?.base??'-') && (!floor || floor.installation===installation),'ADMISSION_FLOOR')
      if(r.status)retained(r)
      else if(r.authority)descriptor(r)
      writeBytes(floorPath,JSON.stringify(next),0o600)
    }
    return {...r,base:head.base}
  }
  function descriptor(r){
    const pin=r.descriptor,bytes=object(state,pin,'',4096)
    const authority=decodeAuthority(JSON.parse(bytes),pin)
    need(authority.value.scope===r.authority.scope && authority.value.root_sha256===r.authority.root_sha256 &&
      authority.value.mode==='standalone-operator','ADMISSION_AUTHORITY')
    return authority
  }
  function packet(authority,bytes,sig){
    const s=parseStatus(bytes)
    need(s.format===2 && s.purpose==='operator','ADMISSION_AUTHORITY')
    try{verifyStatus(authority,s,bytes,sig)}catch(e){need(false,e.code==='ADMISSION_SIGNATURE'?e.code:'ADMISSION_AUTHORITY')}
    return s
  }
  function retained(r){
    need(r.status && r.authority,'ADMISSION_MISSING')
    const s=packet(descriptor(r),object(state,r.status.sha256),object(state,r.signature,'.sig',64))
    need(s.revision===r.status.revision,'ADMISSION_FLOOR')
    return s
  }
  function indexFor(s,installation){
    const i=JSON.parse(object(join(storeRoot,'indexes'),s.index_sha256))
    const includesDecisions=Object.hasOwn(i,'decisions_sha256')
    need(keys(i,includesDecisions?'format installation nodes decisions_sha256':'format installation nodes') &&
      i.format===1 && i.installation===installation && i.nodes && typeof i.nodes==='object' && !Array.isArray(i.nodes),'ADMISSION_SUBJECT')
    if(includesDecisions)object(join(storeRoot,'decisions'),i.decisions_sha256)
    for(const [edition,row] of Object.entries(i.nodes)){
      need(editionId.test(edition) && keys(row,'receipt') && hex.test(row.receipt) &&
        s.history[row.receipt]?.edition===edition,'ADMISSION_SUBJECT')
    }
    for(const [edition,row] of Object.entries(s.subjects))if(row.disposition==='admitted')need(i.nodes[edition]?.receipt===row.product_receipt_sha256,'ADMISSION_SUBJECT')
    return i
  }
  function summary(r){
    const pin=r.status?indexFor(retained(r),r.installation).decisions_sha256:undefined
    return {installation:r.installation,sequence:r.sequence,base:r.base,authority:r.authority,status:r.status,
      ...(pin && {decisions_sha256:pin})}
  }
  function change(op,generation,officialPin,base,pins){
    ownerCheck(generation)
    const verified=official()
    need(verified.selected===generation && verified.stamp.sha256===officialPin && verified.status.format===2,'ADMISSION_STALE')
    const pending=join(storeRoot,'pending')
    const request={op,generation,officialPin,base,pins}
    const r=read(request)
    if(sameDecision(request,r.request))return {state:'acknowledged',...summary(r)}
    need((r.base??'-')===base,'ADMISSION_STALE')
    const next={installation:r.installation,sequence:r.sequence+1,request,descriptor:r.descriptor??null,authority:r.authority,status:r.status,signature:r.signature??null}
    const blobs=[]
    if(op==='local-enroll'){
      need(pins.length===1,'ADMISSION_INVALID')
      const bytes=object(pending,pins[0],'',4096),a=decodeAuthority(JSON.parse(bytes),pins[0]).value
      need(a.mode==='standalone-operator' && a.root_sha256!==verified.authority.root_sha256 &&
        a.scope==='local/'+r.installation+'/'+next.sequence,'ADMISSION_AUTHORITY')
      Object.assign(next,{descriptor:pins[0],authority:{mode:'local-operator',root_sha256:a.root_sha256,issuer:a.issuer,scope:a.scope},status:null,signature:null})
      blobs.push([pins[0],bytes])
    }else if(op==='local-disable'){
      need(!pins.length && r.authority,'ADMISSION_MISSING')
      Object.assign(next,{descriptor:null,authority:null,status:null,signature:null})
    }else{
      need(op==='local-promote' && pins.length===2 && r.authority,'ADMISSION_INVALID')
      const bytes=object(pending,pins[0]),sig=object(pending,pins[1],'.sig',64)
      const s=packet(descriptor(r),bytes,sig)
      need(s.revision>(r.status?.revision??0),'ADMISSION_STALE')
      need(Date.parse(s.issued_at)<=verified.at,'ADMISSION_TIME')
      compatible(s,verified)
      snapshotWithdrawals(s,r.status?retained(r):null,{},need)
      indexFor(s,r.installation)
      for(const [edition,row] of Object.entries(s.subjects))if(row.disposition==='admitted')eligible(edition,row,verified)
      Object.assign(next,{status:{revision:s.revision,sha256:pins[0]},signature:pins[1]})
      blobs.push([pins[0],bytes],[pins[1]+'.sig',sig])
    }
    const dest=r.sequence?state:mkdtempSync(join(stateDirectory,'.local-enroll-'))
    const bytes=Buffer.from(JSON.stringify(next)),pin=hash(bytes)
    for(const [name,data] of [...blobs,[pin,bytes]])writeBytes(join(dest,name),data,0o400)
    writeBytes(join(dest,'current.json'),JSON.stringify({sequence:next.sequence,base:pin}),0o600)
    if(!r.sequence){renameSync(dest,state);sync(stateDirectory)}
    writeBytes(floorPath,JSON.stringify({installation:r.installation,sequence:next.sequence,base:pin}),0o600)
    return {state:'acknowledged',...summary(read())}
  }
  function compatible(s,v){
    need(v.status.format===2 && same(s.common_files,v.status.common_files) &&
      s.verifier_sha256.includes(v.status.common_files['tools/engine/component-admission.js']),'ADMISSION_REQUIREMENT')
  }
  // A skipped withdrawal may lack a previously seen positive inventory. A
  // local signer cannot supply its replacement: hold until official evidence.
  function eligible(edition,row,v){
    const index=officialIndex(v)
    for(const [id,record] of Object.entries(index.nodes)){
      need(edition!==id && row.product_receipt_sha256!==record.receipt,'ADMISSION_SUBJECT')
    }
    const members=new Set(Object.values(row.files))
    need(Object.keys(row.files).every(path=>path.startsWith('nodes/'+edition+'/')) &&
      Object.values(row.catalog).every(cap=>cap?.approval==='always'),'ADMISSION_REQUIREMENT')
    for(const [receipt,record] of Object.entries(v.status.history)){
      need(edition!==record.edition && receipt!==row.product_receipt_sha256,'ADMISSION_SUBJECT')
      const subject=v.status.subjects[record.edition]
      const event=record.events.at(-1)
      if(subject?.disposition==='admitted' && (event.validity.kind==='persistent' || Date.parse(event.validity.expires_at)>v.at))continue
      const packaged=index.nodes[record.edition]
      if(packaged?.productJson){
        need(hash(Buffer.from(packaged.productJson))===receipt,'ADMISSION_FLOOR')
        const product=JSON.parse(packaged.productJson)
        need(Array.isArray(product.artifacts) && !members.has(receipt) &&
          !members.has(packaged.envelope?.sha256) && product.artifacts.every(a=>!members.has(a.sha256)),'ADMISSION_WITHDRAWN')
      }
      const measured=officialAt(receipt,v)
      need(measured && Object.keys(measured).length,'ADMISSION_WITHDRAWN')
      need(!Object.values(measured).some(digest=>members.has(digest)),'ADMISSION_WITHDRAWN')
    }
  }
  function view(edition,expectedHead){
    const v=official(),r=read(),s=retained(r)
    compatible(s,v)
    need(Date.parse(s.issued_at)<=v.at,'ADMISSION_TIME')
    const index=indexFor(s,r.installation)
    const sha256=hash(Buffer.from(JSON.stringify(['local-operator',r.installation,v.selected,v.stamp,r.base])))
    if(expectedHead)need(expectedHead.revision===r.sequence && expectedHead.sha256===sha256,'ADMISSION_STALE')
    let withdrawn=false
    if(edition!==undefined){
      need(typeof edition==='string' && editionId.test(edition),'ADMISSION_SUBJECT')
      const row=s.subjects[edition]
      withdrawn=row?row.disposition==='withdrawn':
        Object.values(s.history).some(record=>record.edition===edition && record.events.at(-1).action==='withdraw')
      need(withdrawn || row,'ADMISSION_SUBJECT')
      if(!withdrawn){
        need(index.nodes[edition]?.receipt===row.product_receipt_sha256,'ADMISSION_SUBJECT')
        eligible(edition,row,v)
      }
    }
    return {...v,status:s,stamp:{revision:r.sequence,sha256},authority:r.authority,withdrawn,
      payloadRoot:join(storeRoot,'generations',s.index_sha256),selectedReceipts:index.nodes,officialHead:v.stamp,localHead:r.status}
  }
  return {change,view,status:()=>summary(read())}
}

// Installed only by the exclusive owner of a local session or setup action.
// Resolution keeps Node's package conditions, exports and CommonJS lookup rules.
export function localDependencies({root,payloadRoot,edition,files,common,measure,fence,need}){
  const node=join(payloadRoot,'nodes',edition),shared=join(root,'node_modules')
  const sharedBase=join(root,'package.json')
  const fromShared=createRequire(sharedBase)
  const dependencies=new Set()
  const pathOf=url=>{
    if(typeof url!=='string' || !url.startsWith('file:'))return null
    const parsed=new URL(url)
    need(!parsed.search && !parsed.hash,'ADMISSION_SUBJECT')
    return fileURLToPath(parsed)
  }
  function checkFile(path){
    const local=path.startsWith(node+'/'),base=local?payloadRoot:root
    need(local || path.startsWith(shared+'/'),'ADMISSION_SUBJECT')
    const name=relative(base,path),pin=(local?files:common)[name]
    need(typeof pin==='string' && hex.test(pin),'ADMISSION_SUBJECT')
    measure(base,name,pin)
  }
  // Never use an ambient package.json to choose package type or an export.
  function nearestPackage(parent,boundary){
    let closest
    for(let dir=dirname(parent);dir===boundary || dir.startsWith(boundary+'/');dir=dirname(dir)){
      const manifest=join(dir,'package.json')
      if(lstatSync(manifest,{throwIfNoEntry:false})){
        checkFile(manifest)
        closest??=manifest
      }
    }
    return closest
  }
  function packageAt(parent,boundary,name){
    const own=nearestPackage(parent,boundary)
    if(own){
      const metadata=JSON.parse(readFileSync(own))
      if(metadata.name===name && metadata.exports!=null)return dirname(own)
    }
    for(let dir=dirname(parent);dir===boundary || dir.startsWith(boundary+'/');dir=dirname(dir)){
      const pkg=join(dir,'node_modules',name)
      if(lstatSync(pkg,{throwIfNoEntry:false})){
        checkFile(join(pkg,'package.json'))
        return pkg
      }
    }
  }
  function allowedTarget(result,requestedPackage){
    const path=pathOf(result.url)
    need(path && (!requestedPackage || path.startsWith(requestedPackage+'/')),'ADMISSION_SUBJECT')
    checkFile(path)
    nearestPackage(path,path.startsWith(node+'/')?node:shared)
    if(path.startsWith(shared+'/'))dependencies.add(path)
    return result
  }
  return registerHooks({
    resolve(specifier,context,next){
      const url=context.parentURL
      if(!url?.startsWith('file:'))return next(specifier,context)
      const parent=fileURLToPath(url),local=parent.startsWith(node+'/')
      if(!local && !dependencies.has(parent))return next(specifier,context)
      if(isBuiltin(specifier))return next(specifier,context)
      fence()
      checkFile(parent)
      if(specifier.startsWith('.') || specifier.startsWith('/') || specifier.startsWith('#') || specifier.startsWith('file:')){
        nearestPackage(parent,local?node:shared)
        return allowedTarget(next(specifier,context))
      }
      const match=/^((?:@[a-zA-Z0-9_~-][a-zA-Z0-9._~-]*\/)?[a-zA-Z0-9_~-][a-zA-Z0-9._~-]*)(?:\/|$)/.exec(specifier)
      need(match && !specifier.includes('\\'),'ADMISSION_SUBJECT')
      const pkg=packageAt(parent,local?node:shared,match[1])
      if(pkg)return allowedTarget(next(specifier,context),pkg)
      need(hex.test(common['package.json']),'ADMISSION_SUBJECT')
      measure(root,'package.json',common['package.json'])
      const selected=join(shared,match[1])
      checkFile(join(selected,'package.json'))
      // The synchronous CommonJS resolver retains its original parent even if
      // parentURL is changed. Resolve from the verified generation explicitly.
      const result=Array.from(context.conditions).includes('require')
        ?{url:pathToFileURL(fromShared.resolve(specifier)).href,shortCircuit:true}
        :next(specifier,{...context,parentURL:pathToFileURL(sharedBase).href})
      return allowedTarget(result,selected)
    },
    load(url,context,next){
      if(!url.startsWith('file:'))return next(url,context)
      const path=fileURLToPath(url)
      if(!path.startsWith(node+'/') && !dependencies.has(path))return next(url,context)
      fence()
      checkFile(path)
      const result=next(url,context)
      // Where the built-in loader returns source, validate the actual bytes
      // consumed, including cached CommonJS source and JSON modules.
      if(result.source!=null){
        const pin=path.startsWith(node+'/')?files[relative(payloadRoot,path)]:common[relative(root,path)]
        need(hashBytes(typeof result.source==='string'?result.source:Buffer.from(result.source))===pin,'ADMISSION_SUBJECT')
      }
      return result
    },
  })
}
