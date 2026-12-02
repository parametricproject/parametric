// Private managed-installation interface. Promotion runs only in the lock owner.
// Hash exact retained bytes. The trusted status and the application never provide
// their own issuer pin, installation root, owner, clock or caller path.
import {spawnSync} from 'node:child_process'
import {createHash, randomUUID} from 'node:crypto'
import {closeSync,constants as F,existsSync,fstatSync,fsyncSync,lstatSync,mkdtempSync,rmSync,openSync,readFileSync,readdirSync,readSync,realpathSync,renameSync,unlinkSync,writeFileSync} from 'node:fs'
import {basename,dirname,join,relative} from 'node:path'
import {homedir} from 'node:os'
import {fileURLToPath,pathToFileURL} from 'node:url'
import {isDeepStrictEqual as same} from 'node:util'
import {acquireComponentOwner,assertCurrentComponent,assertPolicyOwner,inspectReader,componentSelection,components,engineRoot,installationAuthority} from './component-gate.js'
import {loadModulePackage} from '../../areas/C-application-execution/module-loader.js'
import {loadAgentPackages} from '../../areas/D-agent-definition/definition-loader.js'
import {validateSnapshot,snapshotWithdrawals} from './admission-snapshot.js'
import {localPolicy,localDependencies} from './local-admission.js'
import {verifyStatus} from './installation-authority.js'
import {instanceDirectory} from './state.js'

const hex = /^[0-9a-f]{64}$/
const actions = new Set(['import','discovery','inspect','worker','panel','enroll','launch','connect','review','dispatch','activate'])
const maxBytes = 8 * 1024 * 1024
const hash = bytes => createHash('sha256').update(bytes).digest('hex')
const executingReader=hash(readFileSync(fileURLToPath(import.meta.url)))
const warningWindow=7*24*60*60*1000
const refusals=new WeakMap()
function fail(code,edition){
  const error=Object.assign(Error(code),{code})
  refusals.set(error,edition===undefined?{error:code}:{error:code,edition})
  throw error
}
// A package exception can carry its own code, edition or message. Only
// diagnostics constructed by this Engine are eligible for operator reporting.
export function admissionRefusal(error){
  return {...(refusals.get(error)??{error:'ADMISSION_UNAVAILABLE'})}
}
function need(condition,code='ADMISSION_INVALID'){if(!condition)fail(code)}
function entryPresent(path){return lstatSync(path,{throwIfNoEntry:false})!==undefined}
function syncDir(path){
  const fd=openSync(path,F.O_RDONLY|F.O_DIRECTORY|F.O_NOFOLLOW)
  try{fsyncSync(fd)}finally{closeSync(fd)}
}
function writeAtomicBytes(path,bytes,mode){
  const tmp=join(dirname(path),'.policy-'+randomUUID())
  writeFileSync(tmp,bytes,{flag:'wx',mode,flush:true})
  renameSync(tmp,path)
  syncDir(dirname(path))
}
function writeAtomic(path,value){writeAtomicBytes(path,JSON.stringify(value),0o600)}
function safePath(root,path){
  need(typeof path==='string' && path.length<=1024 && path.split('/').every(part=>/^[a-zA-Z0-9_.@+-]+$/.test(part) && part!=='.' && part!=='..'))
  const full=join(root,path)
  need(realpathSync(full)===full,'ADMISSION_SUBJECT')
  for(let dir=dirname(full);;dir=dirname(dir)){
    const stat=lstatSync(dir)
    need([process.getuid(),0].includes(stat.uid) && (!(stat.mode&0o022) || (stat.uid===0 && stat.mode&0o1000)),'ADMISSION_SUBJECT')
    if(dir==='/')break
  }
  return full
}
function file(root,path,expected,parse=false){
  const full=safePath(root,path)
  const fd=openSync(full,F.O_RDONLY|F.O_NOFOLLOW|F.O_NONBLOCK)
  try{
    const before=fstatSync(fd,{bigint:true})
    need(before.isFile() && [0n,BigInt(process.getuid())].includes(before.uid) && !(before.mode&0o022n),'ADMISSION_SUBJECT')
    if(parse){
      need(before.size<=BigInt(maxBytes))
      const bytes=readFileSync(fd)
      if(expected)need(hash(bytes)===expected,'ADMISSION_SUBJECT')
      return JSON.parse(bytes.toString('utf8'))
    }
    const h=createHash('sha256'),buf=Buffer.alloc(65536)
    for(let n;(n=readSync(fd,buf))>0;)h.update(buf.subarray(0,n))
    const after=lstatSync(full,{bigint:true})
    need(after.ino===before.ino && after.dev===before.dev && after.ctimeNs===before.ctimeNs && h.digest('hex')===expected,'ADMISSION_SUBJECT')
  }finally{closeSync(fd)}
}
// Check executable search trees for undeclared files as well as missing pins.
// installation-files.json is manager-generated inert inventory, checked by the
// Launcher separately. It cannot add a member to the authenticated pin set.
function checkMembers(root,dirs,common,files,prefix){
  const pending=[...dirs]
  while(pending.length){
    const current=pending.pop()
    for(const entry of readdirSync(join(root,current),{withFileTypes:true})){
      const path=current+'/'+entry.name
      if(entry.isDirectory())pending.push(path)
      else need(entry.isFile() && (Object.hasOwn(files,path) || Object.hasOwn(common,path) ||
        path===prefix+'installation-files.json'),'ADMISSION_SUBJECT')
    }
  }
}
function instant(value){
  const t=Date.parse(value)
  need(Number.isFinite(t) && new Date(t).toISOString()===value)
  return t
}
function head(status,sha256){return {revision:status.revision,sha256}}
function parseStatus(bytes){
  need(Buffer.isBuffer(bytes) && bytes.length<=maxBytes)
  const s=JSON.parse(bytes.toString('utf8'))
  const keys=['format','reader','issuer','scope','purpose','index_sha256','issued_at','revision','common_files','subjects','verifier_sha256',...(s.format===2?['history']:['expires_at','reinstatements'])]
  need(Object.keys(s).every(k=>keys.includes(k)),'ADMISSION_REQUIREMENT')
  need([1,2].includes(s.format) && s.reader===s.format && Number.isSafeInteger(s.revision) && s.revision>0 && typeof s.subjects==='object' && s.subjects!==null && !Array.isArray(s.subjects))
  need(['issuer','scope'].every(k=>typeof s[k]==='string' && s[k].length>0 && s[k].length<=128))
  need(['operator','production'].includes(s.purpose) && hex.test(s.index_sha256))
  need(Array.isArray(s.verifier_sha256) && s.verifier_sha256.length>0 && s.verifier_sha256.every(pin=>hex.test(pin)),'ADMISSION_REQUIREMENT')
  if(s.format===2){
    validateSnapshot(s,bytes,need)
    for(const row of Object.values(s.subjects))if(row.disposition==='admitted')requireSubject(s,row)
  }else{
    const duration=instant(s.expires_at)-instant(s.issued_at)
    need(duration>0 && duration<=30*86400000)
  }
  return s
}
function packetEnd(status){return status.format===2?Infinity:instant(status.expires_at)}
function termState(row,now){
  if(row.validity.kind==='persistent')return 'persistent'
  const remaining=instant(row.validity.expires_at)-now
  return remaining<=0?'expired':remaining<=warningWindow?'expiring':'current'
}
function readerFields(sel){
  return {minimum_reader:sel.minimum_reader,...(sel.format===4 && {admission_reader:2})}
}
function productionReview(subject){
  return hex.test(subject.assessment_sha256) && hex.test(subject.native_boundary_sha256) &&
    typeof subject.producer==='string' && subject.producer.length>0 && typeof subject.reviewer==='string' &&
    subject.reviewer.length>0 && subject.producer!==subject.reviewer && hex.test(subject.owner_disposition_sha256)
}
function requireSubject(status,subject){
  need(hex.test(subject.assessment_sha256) && hex.test(subject.native_boundary_sha256) &&
    Array.isArray(subject.requirements) && subject.requirements.every(r=>['exact-files-v1','request-bound-v1'].includes(r)) &&
    subject.requirements.includes('exact-files-v1') && subject.requirements.includes('request-bound-v1'),'ADMISSION_REQUIREMENT')
  if(status.purpose==='production')need(hex.test(status.common_files?.['tools/engine/component-admission.js']) &&
    productionReview(subject),'ADMISSION_REQUIREMENT')
}
function withdrawalHistory(s,prior,stamp){
  const withdrawals={...prior?.withdrawals}
  if(prior && same(prior.head,stamp))return withdrawals
  for(const r of s.reinstatements??[]){
    const priorRevision=withdrawals[r.receipt]
    need(hex.test(r.receipt) && hex.test(r.owner_disposition_sha256) && Number.isSafeInteger(priorRevision) &&
      r.withdrawn_revision===priorRevision && priorRevision<s.revision &&
      s.subjects[r.edition]?.product_receipt_sha256===r.receipt && s.subjects[r.edition].disposition==='admitted','ADMISSION_WITHDRAWN')
    delete withdrawals[r.receipt]
  }
  for(const row of Object.values(s.subjects)){
    need(hex.test(row.product_receipt_sha256) && ['withdrawn','admitted'].includes(row.disposition))
    if(row.disposition==='withdrawn')withdrawals[row.product_receipt_sha256]=s.revision
    else need(!Object.hasOwn(withdrawals,row.product_receipt_sha256),'ADMISSION_WITHDRAWN')
  }
  return withdrawals
}
function planFor(store,generation,status){
  need(hex.test(generation),'ADMISSION_STALE')
  const plan=file(store,'plans/'+generation+'.json',null,true)
  need(hex.test(plan.index) && plan.index===status.index_sha256 && Array.isArray(plan.withdrawn),'ADMISSION_STALE')
  const selected=Object.fromEntries(Object.entries(plan.selected).sort(([a],[b])=>a<b?-1:a>b?1:0))
  const withdrawn=[...new Set(plan.withdrawn)].sort()
  // Existing component_store.composition_id uses canonical JSON plus LF;
  // publisher status, indexes, catalogs and file pins always hash raw bytes.
  need(hash(Buffer.from(JSON.stringify({index:plan.index,selected,withdrawn})+'\n'))===generation,'ADMISSION_STALE')
  const index=file(store,'indexes/'+plan.index,plan.index,true)
  for(const [edition,receipt] of Object.entries(selected)){
    need(/^[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+$/.test(edition) && hex.test(receipt) &&
      index.nodes?.[edition]?.receipt===receipt,'ADMISSION_SUBJECT')
  }
  return plan
}
function guard(fn){
  try{return fn()}catch(e){if(refusals.has(e))throw e;fail('ADMISSION_UNAVAILABLE')}
}

export function openAdmission({stateDirectory=instanceDirectory({create:false}),root=engineRoot,owner,requiredDomain}={}){
  const policyDir=join(stateDirectory,'component-policy')
  const floorPath=join(policyDir,'floor.json')
  const store=components()
  const config=join(process.env.XDG_CONFIG_HOME||join(homedir(),'.config'),'parametric-platform')
  const origin=Date.now(),mono=performance.now()
  let observed=origin
  const measured=new Map()
  function time(floor){
    const now=Date.now()
    need(now>=observed && now>=floor && now+1000>=origin+performance.now()-mono,'ADMISSION_TIME')
    observed=now
    return now
  }
  function ownerCheck(){return assertPolicyOwner(owner,stateDirectory)}
  const target=basename(root)
  const stagedRepair=root===engineRoot && target==='repaired' && dirname(dirname(root))===join(store,'staging')
    ? lstatSync(root,{bigint:true}) : null
  function observeOwner(){return assertPolicyOwner(owner,stateDirectory,['engine','repair','activate','rollback','setup'])}
  function selection(){
    authority()
    const sel=componentSelection(stateDirectory)
    if(root===join(store,'generations',sel?.current??''))assertCurrentComponent(stateDirectory,root)
    else{
      need(owner && ['activate','repair','rollback'].includes(ownerCheck()) && hex.test(target) &&
        root===join(store,'generations',target) && realpathSync(root)===root,'ADMISSION_STALE')
      assertCurrentComponent(stateDirectory,join(store,'generations',sel.current))
    }
    return sel
  }
  function authority(){
    try{return installationAuthority(stateDirectory,requiredDomain==='local-operator'?'official-pnap':requiredDomain)}catch{fail('ADMISSION_AUTHORITY')}
  }
  function publicAuthority(a){return {mode:a.value.mode,root_sha256:a.value.root_sha256}}
  function readBytes(dir,name,limit){
    const path=safePath(dir,name)
    const fd=openSync(path,F.O_RDONLY|F.O_NOFOLLOW|F.O_NONBLOCK)
    try{
      const before=fstatSync(fd,{bigint:true})
      need(before.isFile() && before.size>0n && before.size<=BigInt(limit) && !(before.mode&0o022n) &&
        [0n,BigInt(process.getuid())].includes(before.uid),'ADMISSION_AUTHORITY')
      const bytes=readFileSync(fd),after=lstatSync(path,{bigint:true})
      need(before.dev===after.dev && before.ino===after.ino && before.ctimeNs===after.ctimeNs && BigInt(bytes.length)===before.size,'ADMISSION_AUTHORITY')
      return bytes
    }finally{closeSync(fd)}
  }
  function signed(a,status,bytes,signature){
    try{verifyStatus(a,status,bytes,signature)}catch{fail('ADMISSION_AUTHORITY')}
  }
  function signature(dir,pin){
    try{return readBytes(dir,pin+'.sig',64)}catch{fail('ADMISSION_AUTHORITY')}
  }
  function selectedFloor(sel){
    need((sel?.format===2 && sel.minimum_reader===1)||(sel?.format===3 && sel.minimum_reader===2) || (sel?.format===4 && sel.admission_reader===2),'ADMISSION_MISSING')
    const f=file(policyDir,'floor.json',null,true)
    need(f.installation===file(stateDirectory,'instance.json',null,true).id && same(f.head,sel.policy),'ADMISSION_FLOOR')
    return f
  }
  function authenticatedFloor(a,f){
    need(f.authority_sha256===a.sha256,'ADMISSION_AUTHORITY')
    need(Number.isSafeInteger(f.observed_at) && f.observed_at>0,'ADMISSION_TIME')
    need(hex.test(f.head?.sha256),'ADMISSION_FLOOR')
    const bytes=readBytes(policyDir,f.head.sha256,maxBytes)
    need(hash(bytes)===f.head.sha256,'ADMISSION_FLOOR')
    const status=parseStatus(bytes)
    signed(a,status,bytes,signature(policyDir,f.head.sha256))
    need(status.revision===f.head.revision && f.scope===status.scope &&
      f.issuer===status.issuer && f.purpose===status.purpose,'ADMISSION_FLOOR')
    need(f.withdrawals && typeof f.withdrawals==='object' && !Array.isArray(f.withdrawals) &&
      Object.entries(f.withdrawals).every(([receipt,revision])=>hex.test(receipt) &&
        Number.isSafeInteger(revision) && revision>0 && revision<=status.revision),'ADMISSION_FLOOR')
    if(status.format===2)need(same(f.withdrawals,snapshotWithdrawals(status,null,{},need)),'ADMISSION_FLOOR')
    for(const [edition,row] of Object.entries(status.subjects)){
      withdrawnReceipt(edition,row.product_receipt_sha256,status,f.withdrawals)
    }
    return status
  }
  function retainedPolicy(sel){
    const f=selectedFloor(sel)
    const a=authority(),status=authenticatedFloor(a,f)
    need((sel.format===4)===(status.format===2),'ADMISSION_FLOOR')
    need(status.verifier_sha256.includes(executingReader) &&
      status.verifier_sha256.includes(status.common_files?.['tools/engine/component-admission.js']),'ADMISSION_REQUIREMENT')
    return {status,f,authority:publicAuthority(a)}
  }
  function observePolicyTime(f){
    need(Number.isSafeInteger(f.observed_at) && f.observed_at>0,'ADMISSION_TIME')
    const now=time(f.observed_at)
    // Save observations even on expiry, so rollback of wall time cannot reopen a head.
    if(owner && now>f.observed_at){observeOwner();writeAtomic(floorPath,{...f,observed_at:now})}
    return now
  }
  function current(){
    if(owner)observeOwner()
    const sel=selection()
    const {status,f,authority:originAuthority}=retainedPolicy(sel)
    const now=observePolicyTime(f)
    // Finite v2 terms use the absolute UTC observation persisted above. A
    // monotonic clock also fences clock regression through time(). Decisions
    // cannot expire on a clock observation that would be lost across restart.
    const at=status.format===2?now:Math.max(now,origin+performance.now()-mono)
    need(now>=instant(status.issued_at) && at<packetEnd(status),'ADMISSION_EXPIRED')
    return {status,at,authority:originAuthority,stamp:sel.policy,selected:sel.current,withdrawals:f.withdrawals}
  }
  function inspectPolicy(){
    try{
      const sel=selection()
      need(sel && root===join(store,'generations',sel.current),'ADMISSION_STALE')
      const {status,authority}=retainedPolicy(sel)
      planFor(store,sel.current,status)
      for(const label of [status.issuer,status.scope]){
        need(typeof label==='string' && label.length>0 && label.length<=128 && !/[^ -~]/.test(label),'ADMISSION_INVALID')
      }
      const f=selectedFloor(sel)
      need(same(componentSelection(stateDirectory),sel),'ADMISSION_STALE')
      // This inspection is read-only, including in a process holding ownership.
      // The execution path independently enforces expiry and persists its clock.
      const now=time(f.observed_at)
      need(Number.isSafeInteger(f.observed_at) && f.observed_at>0 && now>=instant(status.issued_at),'ADMISSION_TIME')
      if(status.format===2)return {state:'current',format:2,issued_at:status.issued_at,authority,issuer:status.issuer,scope:status.scope,...sel.policy}
      const remaining=instant(status.expires_at)-Math.max(now,origin+performance.now()-mono)
      const state=remaining<=0?'expired':remaining<=warningWindow?'expiring':'current'
      return {state,authority,issuer:status.issuer,scope:status.scope,revision:status.revision,sha256:sel.policy.sha256,expires_at:status.expires_at}
    }catch(error){return {state:'unavailable',code:admissionRefusal(error).error}}
  }
  function verifyHistoryReader(status,sel){
    const helper='tools/engine/recovery-admin.js'
    need(hex.test(status.common_files[helper]),'ADMISSION_HISTORY_READER')
    // Only verified shared infrastructure is eligible here. Target Node
    // packages remain inert until this read-only comparison has succeeded.
    checkMembers(root,['areas','tools','node_modules'].filter(d=>existsSync(join(root,d))),status.common_files,{},'')
    const env=Object.fromEntries(['HOME','PATH','LANG','TMPDIR','XDG_CONFIG_HOME','XDG_DATA_HOME','XDG_STATE_HOME','XDG_RUNTIME_DIR']
      .filter(k=>process.env[k]!==undefined).map(k=>[k,process.env[k]]))
    const probe='tools/engine/component-admin.js'
    need(hex.test(status.common_files[probe]),'ADMISSION_AUTHORITY')
    const result=spawnSync(process.execPath,[join(root,probe),'authority-info'],{env,encoding:'utf8',timeout:30000,maxBuffer:4096})
    let proof
    try{proof=JSON.parse(result.stdout)}catch{fail('ADMISSION_AUTHORITY')}
    need(result.status===0 && same(proof,{protocol:1,authority_sha256:authority().sha256}),'ADMISSION_AUTHORITY')
    if(sel.format===4){
      const info=spawnSync(process.execPath,[join(root,probe),'admission-reader-info'],{env,encoding:'utf8',timeout:30000,maxBuffer:4096})
      let compatibility
      try{compatibility=JSON.parse(info.stdout)}catch{fail('ADMISSION_HISTORY_READER')}
      need(info.status===0 && same(compatibility,{admission_reader:2,authority_sha256:authority().sha256}),'ADMISSION_HISTORY_READER')
    }
    if(sel.minimum_reader!==2)return
    const expected=inspectReader(stateDirectory).provenance
    const child=spawnSync(process.execPath,[join(root,helper),'status',stateDirectory],{env,encoding:'utf8',timeout:30000,maxBuffer:8*1024*1024})
    need(child.status===0,'ADMISSION_HISTORY_READER')
    let report
    try{report=JSON.parse(child.stdout)}catch{fail('ADMISSION_HISTORY_READER')}
    need(expected && report.installation===owner.id && report.storage_version===2 && Array.isArray(report.errors) &&
      !report.errors.length && same(report.provenance,expected),'ADMISSION_HISTORY_READER')
  }
  function historySource(sel,resuming){
    assertPolicyOwner(owner,stateDirectory,['provenance'])
    need(root===engineRoot && root===join(store,'generations',sel.current),'ADMISSION_CALLER')
    const {status,f}=retainedPolicy(sel)
    planFor(store,sel.current,status)
    if(!resuming){
      const now=time(f.observed_at)
      need(now>=instant(status.issued_at) && now<packetEnd(status),'ADMISSION_EXPIRED')
    }
    need(status.common_files['tools/engine/component-admission.js']===executingReader,'ADMISSION_REQUIREMENT')
    checkMembers(root,['areas','tools','node_modules'].filter(d=>existsSync(join(root,d))),status.common_files,{},'')
    for(const [name,pin] of Object.entries(status.common_files))file(root,name,pin)
    return executingReader
  }
  // Receives only the generation. The authenticated offline bootstrap owns exact
  // media reconstruction and verification of every staged byte and mode before
  // starting this helper. This command never resolves code in the active tree.
  function confirmRepair(generation,expectedSelection){
    return guard(()=>{
      assertPolicyOwner(owner,stateDirectory,['repair'])
      function assertStagedRoot(){
        need(stagedRepair && realpathSync(root)===root,'ADMISSION_CALLER')
        const stat=lstatSync(root,{bigint:true})
        need(stat.isDirectory() && stat.ino===stagedRepair.ino && stat.dev===stagedRepair.dev,'ADMISSION_STALE')
      }
      assertStagedRoot()
      for(const path of [dirname(root),join(store,'staging')]){
        const stat=lstatSync(path)
        need(stat.isDirectory() && stat.uid===process.getuid() && !(stat.mode&0o077),'ADMISSION_CALLER')
      }
      const sel=componentSelection(stateDirectory)
      need(same(sel,expectedSelection) && generation===sel?.current && owner.generation===generation,'ADMISSION_STALE')
      const {status,f}=retainedPolicy(sel)
      need(f.installation===owner.id && f.issuer===status.issuer && f.scope===status.scope &&
        f.purpose===status.purpose && f.withdrawals && typeof f.withdrawals==='object' &&
        !Array.isArray(f.withdrawals) && Object.entries(f.withdrawals).every(([receipt,revision])=>
          hex.test(receipt) && Number.isSafeInteger(revision) && revision>0 && revision<=status.revision),'ADMISSION_FLOOR')
      for(const row of Object.values(status.subjects)){
        if(row.disposition==='withdrawn')need(Object.hasOwn(f.withdrawals,row.product_receipt_sha256),'ADMISSION_FLOOR')
      }
      const plan=planFor(store,generation,status)
      const common=status.common_files
      need(common?.['tools/engine/component-admission.js']===executingReader &&
        hex.test(common['tools/engine/component-admin.js']) && hex.test(common['tools/engine/component-gate.js']),'ADMISSION_REQUIREMENT')
      const dirs=['areas','tools','node_modules'].filter(dir=>existsSync(join(root,dir)))
      checkMembers(root,dirs,common,{},'')
      for(const [name,digest] of Object.entries(common))file(root,name,digest)
      verifyHistoryReader(status,sel)
      for(const [edition,receipt] of Object.entries(plan.selected)){
        const name=plan.withdrawn.includes(edition)?'.withdrawn-'+edition:edition
        file(root,'nodes/'+name+'/.product-digest',hash(Buffer.from(receipt)))
      }
      assertStagedRoot()
      assertPolicyOwner(owner,stateDirectory,['repair'])
      need(same(componentSelection(stateDirectory),sel),'ADMISSION_STALE')
      // Expiry blocks every executable use. Repair may restore exact inert
      // bytes after expiry, but must retain that clock observation durably.
      need(observePolicyTime(f)>=instant(status.issued_at),'ADMISSION_TIME')
      return {target:generation,policy:sel.policy,...readerFields(sel),operation:'restore-bytes'}
    })
  }
  function refresh(){
    return guard(()=>{
      ownerCheck()
      const trust=file(config,'security-trust.json',null,true)
      need(hex.test(trust.sha256),'ADMISSION_PIN')
      const path=safePath(store,'status-inputs/'+trust.sha256)
      const st=lstatSync(path)
      need(st.isFile() && st.size<=maxBytes && !(st.mode&0o022),'ADMISSION_PIN')
      return promote(readFileSync(path),trust.sha256)
    })
  }
  function promote(bytes,trustedDigest){
    return guard(()=>{
      ownerCheck()
      need(hex.test(trustedDigest) && Buffer.isBuffer(bytes) && hash(bytes)===trustedDigest,'ADMISSION_PIN')
      const trust=file(config,'security-trust.json',null,true)
      const sig=signature(join(store,'status-inputs'),trustedDigest)
      const status=authenticate(bytes,trustedDigest,sig)
      need(trust.format===1 && trust.sha256===trustedDigest && trust.scope===status.scope &&
        trust.issuer===status.issuer && trust.purpose===status.purpose,'ADMISSION_PIN')
      return publish(bytes,trustedDigest,sig,status)
    })
  }
  function authenticate(bytes,pin,sig,pending=false){
    need(hex.test(pin) && Buffer.isBuffer(bytes) && bytes.length<=maxBytes && hash(bytes)===pin,'ADMISSION_PIN')
    const status=parseStatus(bytes)
    try{verifyStatus(authority(),status,bytes,sig)}catch(error){
      fail(pending && error.code==='ADMISSION_SIGNATURE'?'ADMISSION_SIGNATURE':'ADMISSION_AUTHORITY')
    }
    return status
  }
  // A confirmed observation compares the authenticated retained packet, durable floor
  // and active selection while this process still holds the installation lock. Expired
  // heads remain observable. Inspection of a split publication cannot establish a head.
  function durableHead(){
    ownerCheck()
    const sel=selection()
    need(root===join(store,'generations',sel.current),'ADMISSION_STALE')
    if(sel.format===1){
      need(!entryPresent(policyDir),'ADMISSION_FLOOR')
      return null
    }
    const {status}=retainedPolicy(sel)
    const observed=head(status,sel.policy.sha256)
    need(same(sel.policy,observed),'ADMISSION_FLOOR')
    need(!entryPresent(join(policyDir,'initial.json')),'ADMISSION_FLOOR')
    syncDir(stateDirectory)
    syncDir(policyDir)
    syncDir(store)
    owner.assertOwned()
    need(same(componentSelection(stateDirectory),sel),'ADMISSION_STALE')
    return observed
  }
  function promotePending(base,statusPin,signaturePin){
    try{
      ownerCheck()
      need(base===null || (Number.isSafeInteger(base?.revision) && base.revision>0 && hex.test(base.sha256)),'ADMISSION_INVALID')
      need(hex.test(statusPin) && hex.test(signaturePin),'ADMISSION_PIN')
      const bytes=readBytes(store,'status-pending/'+statusPin,maxBytes)
      const sig=readBytes(store,'status-pending/'+signaturePin+'.sig',64)
      need(sig.length===64 && hash(sig)===signaturePin,'ADMISSION_PIN')
      const status=authenticate(bytes,statusPin,sig,true)
      need(status.verifier_sha256.includes(executingReader) &&
        status.verifier_sha256.includes(status.common_files?.['tools/engine/component-admission.js']),'ADMISSION_REQUIREMENT')
      const stamp=publish(bytes,statusPin,sig,status,base)
      const confirmed=durableHead()
      need(same(stamp,confirmed),'ADMISSION_FLOOR')
      const f=selectedFloor(selection())
      if(time(f.observed_at)>=packetEnd(status)){
        // The head is durable but already expired. Remember that observation.
        observePolicyTime(f)
        fail('ADMISSION_EXPIRED')
      }
      return {state:'acknowledged',head:confirmed}
    }catch(error){
      const reason=admissionRefusal(error).error
      const publicCodes=['ADMISSION_SIGNATURE','ADMISSION_AUTHORITY','ADMISSION_STALE','ADMISSION_EXPIRED',
        'ADMISSION_PIN','ADMISSION_REQUIREMENT','ADMISSION_WITHDRAWN','ADMISSION_TIME','ADMISSION_FLOOR','ADMISSION_INVALID']
      const code=publicCodes.includes(reason)?reason:'ADMISSION_UNAVAILABLE'
      try{
        const head=durableHead()
        return {state:'refused',code,effect:same(base,head)?'unchanged':'changed',head}
      }catch{return {state:'refused',code,effect:'indeterminate',head:null}}
    }
  }
  function publish(bytes,trustedDigest,sig,s,base){
    const a=authority(),sel=selection()
    need(root===join(store,'generations',sel.current),'ADMISSION_STALE')
    const prior=entryPresent(floorPath)?file(policyDir,'floor.json',null,true):null
    const stamp=head(s,trustedDigest)
    const intentPath=join(policyDir,'initial.json')
    const initial=entryPresent(intentPath)?file(policyDir,'initial.json',null,true):null
    need(sel.format!==4 || s.format===2,'ADMISSION_FLOOR')
    const crossing=s.format===2 && sel.format!==4
    // The transition receipt binds the exact old floor to the fenced head.
    // This lets a stopped manager retry using the visible new selection while
    // refusing a restored or inconsistent prior floor, even for the same issuer.
    const migrationPath=join(policyDir,trustedDigest+'.reader-transition.json')
    const resumeFence=sel.format===4 && same(sel.policy,stamp) && prior && !same(prior.head,stamp)
    if(initial)need(initial.installation===owner.id && same(initial.head,stamp) &&
      (same(sel,initial.selection) || ([2,4].includes(sel.format) && same(sel.policy,stamp) && sel.current===initial.selection.current)),'ADMISSION_FLOOR')
    // An exact retry may observe either side of the floor/selection publication.
    // A different proposal reviewed against an old head must start a new review.
    if(base!==undefined && !same(base,sel.policy??null)){
      need(same(sel.policy,stamp) && (resumeFence && same(prior.head,base) || prior && same(prior.head,stamp) && same(prior.previous,base) ||
        initial && same(initial.selection.policy??null,base)),'ADMISSION_STALE')
    }
    let previousStatus
    if(s.format===2)need(s.verifier_sha256.includes(executingReader) &&
      s.verifier_sha256.includes(s.common_files?.['tools/engine/component-admission.js']),'ADMISSION_REQUIREMENT')
    if(prior){
      previousStatus=authenticatedFloor(a,prior)
      if(previousStatus.format===2)need(sel.format===4 && s.format===2,'ADMISSION_FLOOR')
      if(resumeFence){
        need(previousStatus.format===1,'ADMISSION_FLOOR')
        const receipt=file(policyDir,trustedDigest+'.reader-transition.json',null,true)
        need(same(receipt,{installation:owner.id,generation:sel.current,head:stamp,
          prior_floor_sha256:hash(readBytes(policyDir,'floor.json',maxBytes)),signature_sha256:hash(sig)}),'ADMISSION_FLOOR')
      }
      need(prior.installation===owner.id && prior.scope===s.scope && prior.issuer===s.issuer && prior.purpose===s.purpose,'ADMISSION_FLOOR')
      need(s.revision>prior.head.revision || same(stamp,prior.head),base===undefined?'ADMISSION_FLOOR':'ADMISSION_STALE')
      // Only reconcile the exact retained successor after an interrupted promotion.
      if(!resumeFence && !same(sel.policy,prior.head))need(same(stamp,prior.head) && same(prior.previous,sel.policy??null),'ADMISSION_FLOOR')
    }else need(initial || (sel.format===1 && !entryPresent(policyDir)),'ADMISSION_FLOOR')
    const withdrawals=s.format===2?snapshotWithdrawals(s,previousStatus,prior?.withdrawals,need):withdrawalHistory(s,prior,stamp)
    const now=time(Math.max(prior?.observed_at??0,initial?.observed_at??0))
    const issued=instant(s.issued_at),expires=packetEnd(s)
    // Only finish a previously authenticated exact publication after expiry.
    // Carry its time floor forward and report expiry after the pair is durable.
    const acceptedInitial=initial && Number.isSafeInteger(initial.observed_at) &&
      initial.observed_at>=issued && initial.observed_at<expires
    const resuming=base!==undefined && (same(prior?.head,stamp) || acceptedInitial)
    need(now>=issued && (now<expires || resuming),'ADMISSION_EXPIRED')
    if(base!==undefined && same(sel.policy,stamp) && same(prior?.head,stamp) && !initial){
      need(signature(policyDir,trustedDigest).equals(sig),'ADMISSION_PIN')
      return stamp
    }
    if(!prior && !initial){
      const staging=mkdtempSync(join(stateDirectory,'.initial-policy-'))
      writeAtomic(join(staging,'initial.json'),{head:stamp,installation:owner.id,selection:sel,observed_at:now})
      renameSync(staging,policyDir)
      syncDir(stateDirectory)
    }
    const dest=join(policyDir,trustedDigest)
    if(!entryPresent(dest))writeAtomicBytes(dest,bytes,0o400)
    const detached=dest+'.sig'
    if(!entryPresent(detached))writeAtomicBytes(detached,sig,0o400)
    const retainedSignature=signature(policyDir,trustedDigest)
    signed(a,s,bytes,retainedSignature)
    if(base!==undefined)need(retainedSignature.equals(sig),'ADMISSION_PIN')
    file(policyDir,trustedDigest,trustedDigest)
    syncDir(policyDir)
    // The durable floor moves first. A split pair is unusable until this exact
    // promotion is resumed. The stable ownership inode is never replaced.
    const successor=s.format===2?{...sel,format:4,minimum_reader:sel.minimum_reader??1,admission_reader:2,policy:stamp}:
      {...sel,format:sel.format===3?3:2,minimum_reader:sel.format===3?2:1,policy:stamp}
    need(same(componentSelection(stateDirectory),sel),'ADMISSION_STALE')
    // Fence predecessor readers before establishing the first usable floor.
    if(crossing && prior)writeAtomic(migrationPath,{installation:owner.id,generation:sel.current,head:stamp,
      prior_floor_sha256:hash(readBytes(policyDir,'floor.json',maxBytes)),signature_sha256:hash(sig)})
    if(!prior || crossing)writeAtomic(join(store,'active.json'),successor)
    const previous=same(stamp,prior?.head)?prior.previous:prior?.head??initial?.selection.policy??null
    writeAtomic(floorPath,{installation:owner.id,authority_sha256:a.sha256,issuer:s.issuer,scope:s.scope,purpose:s.purpose,
      head:stamp,withdrawals,previous,observed_at:now})
    if(prior && !crossing){
      need(same(componentSelection(stateDirectory),sel),'ADMISSION_STALE')
      writeAtomic(join(store,'active.json'),successor)
    }
    if(entryPresent(intentPath)){unlinkSync(intentPath);syncDir(policyDir)}
    return stamp
  }
  const localRoute=requiredDomain==='local-operator'
  function officialIndex(v){
    planFor(store,v.selected,v.status)
    return file(store,'indexes/'+v.status.index_sha256,v.status.index_sha256,true)
  }
  function officialAt(receipt,v){
    // Only previously authenticated positive inventory for the exact receipt
    // can establish what bytes the interdiction covers. Never use a local row.
    const candidates=[v.status]
    for(const pin of readdirSync(policyDir).filter(name=>hex.test(name))){
      if(pin===v.stamp.sha256)continue
      const bytes=readBytes(policyDir,pin,maxBytes)
      need(hash(bytes)===pin,'ADMISSION_FLOOR')
      const s=parseStatus(bytes)
      signed(authority(),s,bytes,signature(policyDir,pin))
      if(s.revision<v.stamp.revision)candidates.push(s)
    }
    const inventories=candidates.flatMap(s=>Object.values(s.subjects).filter(row=>
      row.product_receipt_sha256===receipt && row.disposition==='admitted' && row.files && hex.test(row.binding_sha256)))
    return inventories.length?Object.fromEntries(inventories.flatMap((r,i)=>Object.entries(r.files).map(([k,v])=>[i+'/'+k,v]))):null
  }
  function official(){
    const v=current()
    need(v.authority.mode==='official-pnap' && v.selected===target && v.status.format===2,'ADMISSION_AUTHORITY')
    need(v.status.common_files['tools/engine/component-admission.js']===executingReader,'ADMISSION_REQUIREMENT')
    for(const member of ['tools/engine/local-admission.js','tools/engine/installation-authority.js']){
      need(hex.test(v.status.common_files[member]),'ADMISSION_REQUIREMENT')
      file(root,member,v.status.common_files[member])
    }
    return v
  }
  const local=localPolicy({stateDirectory,store,need,hash,readBytes,writeBytes:writeAtomicBytes,sync:syncDir,parseStatus,
    official,officialIndex,officialAt,ownerCheck(generation){
      assertPolicyOwner(owner,stateDirectory,['setup'])
      need(root===engineRoot && owner.generation===generation,'ADMISSION_STALE')
    }})
  const effective=(edition,expectedHead)=>localRoute?local.view(edition,expectedHead):current()
  function resolveLocal(edition){
    return guard(()=>{
      need(localRoute,'ADMISSION_AUTHORITY')
      const v=local.view(edition),row=v.status.subjects[edition]
      need(!v.withdrawn,'ADMISSION_WITHDRAWN')
      need(termState(row,v.at)!=='expired','ADMISSION_EXPIRED')
      const path='nodes/'+edition+'/node.json'
      file(v.payloadRoot,path,row.binding_sha256,true)
      return {edition,root:v.payloadRoot,receipt_sha256:row.product_receipt_sha256,binding_sha256:row.binding_sha256,authority:v.authority,...v.stamp}
    })
  }
  function localEditions(){
    return guard(()=>{
      need(localRoute,'ADMISSION_AUTHORITY')
      return Object.keys(local.view().status.subjects).filter(id=>inspect(id).disposition==='admitted').sort()
    })
  }
  function checkSubject({edition,action,caller},expectedHead,releasedInvocation){
    return guard(()=>{
      const {status,stamp,selected,at,payloadRoot=root,selectedReceipts,withdrawn}=effective(edition,expectedHead)
      if(localRoute)need(!withdrawn,'ADMISSION_WITHDRAWN')
      if(expectedHead)need(stamp.sha256===expectedHead.sha256 && stamp.revision===expectedHead.revision,'ADMISSION_STALE')
      need(actions.has(action) && /^[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+$/.test(edition) && Object.hasOwn(status.subjects,edition),'ADMISSION_SUBJECT')
      need(selected===target || action==='activate','ADMISSION_STALE')
      const plan=localRoute?null:planFor(store,target,status)
      const subject=status.subjects[edition]
      need(localRoute?selectedReceipts[edition]?.receipt===subject.product_receipt_sha256:
        !plan.withdrawn.includes(edition) && plan.selected[edition]===subject.product_receipt_sha256,'ADMISSION_SUBJECT')
      need(!inspectReader(stateDirectory,{releasedInvocation}).holds,'ADMISSION_HOLD')
      need(subject.disposition==='admitted','ADMISSION_WITHDRAWN')
      if(status.format===2)need(termState(subject,at)!=='expired','ADMISSION_EXPIRED')
      requireSubject(status,subject)
      const prefix='nodes/'+edition+'/'
      const pins=subject.files
      const localCaller=localRoute && caller.startsWith(payloadRoot+'/')
      const callerRoot=localCaller?payloadRoot:root
      const path=relative(callerRoot,caller)
      if(localRoute){
        need(Object.keys(pins).every(k=>k.startsWith(prefix)),'ADMISSION_SUBJECT')
        need(localCaller?Object.hasOwn(pins,path):Object.hasOwn(status.common_files,path),'ADMISSION_CALLER')
        // Forbid unmeasured Node module lookup outside the scoped tree. The
        // package may vendor its dependencies inside its measured edition.
        for(let dir=join(payloadRoot,'nodes');;dir=dirname(dir)){
          need(!entryPresent(join(dir,'node_modules')) && !entryPresent(join(dir,'package.json')),'ADMISSION_SUBJECT')
          if(dir==='/')break
        }
      }
      need(join(callerRoot,path)===caller && subject.callers?.[action]?.includes(path) && (Object.hasOwn(pins,path) || Object.hasOwn(status.common_files,path)),'ADMISSION_CALLER')
      need(status.common_files && Object.keys(status.common_files).length>0,'ADMISSION_SUBJECT')
      const commonDirs=['tools','areas','node_modules'].filter(dir=>existsSync(join(root,dir)))
      if(localRoute){
        checkMembers(root,commonDirs,status.common_files,{},'')
        checkMembers(payloadRoot,[prefix.slice(0,-1)],{},pins,'')
      }else checkMembers(root,[...commonDirs,prefix.slice(0,-1)],status.common_files,pins,prefix)
      for(const [name,digest] of [...Object.entries(status.common_files),...Object.entries(pins)]){
        need(hex.test(digest))
        // Immutable generation. Reuse a byte measurement only while identity,
        // contents, permissions and trusted resolution still match.
        const base=localRoute && Object.hasOwn(pins,name)?payloadRoot:root
        const full=safePath(base,name)
        const stat=lstatSync(full,{bigint:true})
        const token=[digest,stat.dev,stat.ino,stat.ctimeNs,stat.size].join('/')
        if(measured.get(full)!==token){file(base,name,digest);measured.set(full,token)}
      }
      need(hex.test(subject.product_receipt_sha256) && pins[prefix+'.product-digest']===hash(Buffer.from(subject.product_receipt_sha256)),'ADMISSION_SUBJECT')
      need(hex.test(subject.binding_sha256) && pins[prefix+'node.json']===subject.binding_sha256,'ADMISSION_SUBJECT')
      const binding=file(payloadRoot,prefix+'node.json',subject.binding_sha256,true)
      need(binding.id+'@'+binding.version===edition && subject.assignment?.role==='primary' &&
        binding.agent.identity===subject.assignment.id+'@'+subject.assignment.version,'ADMISSION_SUBJECT')
      for(const key of ['application','agent','panel']){
        const item=binding[key]
        need(hex.test(item.sha256) && pins[prefix+item.file]===item.sha256,'ADMISSION_SUBJECT')
        if(key==='panel')continue
        const pkg=file(payloadRoot,prefix+item.file,item.sha256,true)
        need(pkg.id+'@'+pkg.version===item.identity && (key!=='agent' || pkg.role==='primary'),'ADMISSION_SUBJECT')
        for(const r of pkg.resources)need(hex.test(r.sha256) && pins[join(dirname(prefix+item.file),r.path)]===r.sha256,'ADMISSION_SUBJECT')
      }
      need(same([...binding.capabilities].sort(),Object.keys(subject.catalog).sort()),'ADMISSION_SCHEMA')
      const final=effective(edition,stamp)
      need(final.selected===selected && same(final.stamp,stamp),'ADMISSION_STALE')
      if(status.format===2)need(termState(subject,final.at)!=='expired','ADMISSION_EXPIRED')
      return {edition,...stamp}
    })
  }
  // A later policy can omit an earlier withdrawal. The installation retains
  // it by receipt until an explicit authenticated reinstatement.
  function withdrawnReceipt(edition,receipt,status,withdrawals){
    const row=status.subjects[edition]
    if(row)need(row.product_receipt_sha256===receipt,'ADMISSION_SUBJECT')
    need(withdrawals && typeof withdrawals==='object' && !Array.isArray(withdrawals),'ADMISSION_FLOOR')
    const revision=withdrawals[receipt]
    if(revision===undefined){
      need(row?.disposition!=='withdrawn','ADMISSION_FLOOR')
      return false
    }
    need(Number.isSafeInteger(revision) && revision>0 && revision<=status.revision &&
      (!row || row.disposition==='withdrawn'),'ADMISSION_FLOOR')
    return true
  }
  function checkTargetTime(checks,stamp){
    const final=current()
    need(same(final.stamp,stamp),'ADMISSION_STALE')
    if(final.status.format===2){
      for(const {request} of checks){
        need(termState(final.status.subjects[request.edition],final.at)!=='expired','ADMISSION_EXPIRED')
      }
    }
  }
  let validatedTarget
  function targetChecks(expectedSelection){
    return guard(()=>{
      need(['activate','rollback','repair'].includes(ownerCheck()),'ADMISSION_CALLER')
      need(same(selection(),expectedSelection),'ADMISSION_STALE')
      const {status,stamp,withdrawals,authority,at}=current()
      const plan=planFor(store,target,status)
      need(status.common_files && Object.keys(status.common_files).length>0 &&
        hex.test(status.common_files['tools/engine/component-admission.js']),'ADMISSION_REQUIREMENT')
      for(const [name,digest] of Object.entries(status.common_files))file(root,name,digest)
      verifyHistoryReader(status,expectedSelection)
      const editions=Object.keys(plan.selected).filter(e=>!plan.withdrawn.includes(e))
      const checks=[]
      for(const edition of editions){
        const path='nodes/'+edition+'/'
        const receipt=plan.selected[edition]
        if(withdrawnReceipt(edition,receipt,status,withdrawals)){
          need(edition.length<=255,'ADMISSION_SUBJECT')
          file(root,path+'.product-digest',hash(Buffer.from(receipt)))
          need(!inspectReader(stateDirectory).holds,'ADMISSION_HOLD')
          need(same(selection(),expectedSelection) && same(current().stamp,stamp),'ADMISSION_STALE')
          fail('ADMISSION_WITHDRAWN',edition)
        }
        const s=status.subjects[edition]
        need(s && hex.test(s.binding_sha256),'ADMISSION_SUBJECT')
        const binding=file(root,path+'node.json',s.binding_sha256,true)
        const request={edition,action:'activate',caller:join(root,path,binding.application.file)}
        checkSubject(request,stamp)
        checks.push({request,binding,path})
      }
      need(same(selection(),expectedSelection),'ADMISSION_STALE')
      checkTargetTime(checks,stamp)
      return {checks,stamp}
    })
  }
  function confirmTarget(expectedSelection){
    need(validatedTarget && same(validatedTarget,expectedSelection),'ADMISSION_STALE')
    const {stamp}=targetChecks(expectedSelection)
    return {target,policy:stamp,...readerFields(expectedSelection)}
  }
  async function validateTarget(expectedSelection){
    validatedTarget=undefined
    const {checks,stamp}=targetChecks(expectedSelection)
    // All static subjects must pass before the first target package is evaluated.
    const workspace=mkdtempSync(join(stateDirectory,'.admission-validation-'))
    try{
      for(const {request,binding,path} of checks){
        checkSubject(request,stamp)
        const agent=join(root,path,binding.agent.file)
        loadAgentPackages([{root:dirname(agent),descriptor:basename(agent)}])
        const selected=await loadModulePackage(dirname(request.caller),basename(request.caller),
          caller=>checkSubject({...request,caller},stamp))
        checkSubject(request,stamp)
        const module=selected.createModule({outputRoot:workspace})
        try{verifyRuntime(request,stamp,selected,module)}finally{await module.dispose?.()}
      }
      need(same(selection(),expectedSelection),'ADMISSION_STALE')
      checkTargetTime(checks,stamp)
      validatedTarget=structuredClone(expectedSelection)
      return {target,policy:stamp,...readerFields(expectedSelection)}
    }finally{rmSync(workspace,{recursive:true,force:true})}
  }
  const check=(request,expectedHead)=>checkSubject(request,expectedHead)
  function checkRelease(request,expectedHead,id){
    need(ownerCheck()==='engine' && request.action==='dispatch' && /^[a-f0-9-]{36}$/.test(id),'ADMISSION_CALLER')
    const journal=file(stateDirectory,'invocations/'+id+'/journal.json',null,true)
    need(journal.invocation_id===id && journal.state==='dispatch_started' && journal.dispatch_count===1 && journal.approval_state==='approved','ADMISSION_HOLD')
    return checkSubject(request,expectedHead,id)
  }
  let probing=false
  async function qualifyConnection(request,stamp){
    need(ownerCheck()==='engine' && request.action==='connect' && !probing,'ADMISSION_CALLER')
    check(request,stamp)
    const signal=AbortSignal.timeout(45000)
    const {status,authority,payloadRoot=root}=effective(request.edition)
    const member=localRoute || authority.mode==='official-pnap'?'tools/launcher/engine-readiness.js':status.subjects[request.edition].readiness_member
    need(typeof member==='string' && (Object.hasOwn(status.common_files,member) ||
      Object.hasOwn(status.subjects[request.edition].files,member)),'ADMISSION_REQUIREMENT')
    const hook=safePath(localRoute && Object.hasOwn(status.subjects[request.edition].files,member)?payloadRoot:root,member)
    let live=true
    function checkResource(action,caller){
      need(live && !signal.aborted && ['connect','import','panel','inspect'].includes(action),'ADMISSION_CALLER')
      return check({edition:request.edition,action,caller},stamp)
    }
    probing=true
    const attempt=(async()=>{
      checkResource('connect',hook)
      const {checkSelectedNative}=await import(pathToFileURL(hook).href)
      checkResource('connect',hook)
      const binding=file(payloadRoot,'nodes/'+request.edition+'/node.json',null,true)
      const bindingDigest=hash(readFileSync(join(payloadRoot,'nodes',request.edition,'node.json')))
      need(binding.id+'@'+binding.version===request.edition,'ADMISSION_SUBJECT')
      const result=await checkSelectedNative({edition:request.edition,binding:bindingDigest,check:checkResource,signal,...(localRoute && {authority:'local-operator',expectedHead:{revision:stamp.revision,sha256:stamp.sha256}})})
      checkResource('connect',request.caller)
      need(result?.state==='qualified','ADMISSION_NATIVE')
      return {nativeReadiness:'qualified',...(localRoute && {securityAuthority:'local-operator',securityReceipt:status.subjects[request.edition].product_receipt_sha256}),securityEdition:request.edition,securityHead:{revision:stamp.revision,sha256:stamp.sha256}}
    })().finally(()=>{live=false;probing=false})
    let onAbort
    try{
      return await Promise.race([attempt,new Promise((_,reject)=>{
        onAbort=()=>reject(Object.assign(Error('ADMISSION_NATIVE'),{code:'ADMISSION_NATIVE'}))
        signal.addEventListener('abort',onAbort,{once:true})
      })])
    }finally{signal.removeEventListener('abort',onAbort)}
  }
  function verifyRuntime(request,expected,selected,module){
    const stamp=check(request,expected)
    const {status,stamp:currentHead}=effective(request.edition)
    const rows=status.subjects[request.edition].catalog
    const caps=selected.catalog.capabilities
    need(same(currentHead,{revision:stamp.revision,sha256:stamp.sha256}),'ADMISSION_STALE')
    for(const [id,r] of Object.entries(rows)){
      const matches=caps.filter(c=>c.capability_id===id)
      need(matches.length===1,'ADMISSION_SCHEMA')
      const [c]=matches,s=selected.schemas[id],m=module.capabilityMappings[id]
      need(s && m && c.version===r.version && m.version===r.version && c.requirements.human_approval===r.approval &&
        c.operation===r.operation && c.input_schema.reference===r.input_reference && c.output_schema.reference===r.output_reference &&
        s.input_reference===r.input_reference && s.output_reference===r.output_reference && same(s.input_schema,r.input_schema) &&
        same(s.output_schema,r.output_schema) && same(m.effects,r.effects) && same(Object.keys(m.tools),[r.native_tool]) &&
        same(m.tools[r.native_tool].effects,r.effects),'ADMISSION_SCHEMA')
    }
    return stamp
  }
  function inspect(edition){
    try{
      const {status,stamp,withdrawals,authority,at,selectedReceipts,withdrawn}=effective(edition)
      const plan=localRoute?null:planFor(store,target,status)
      if(!localRoute)need(Object.hasOwn(plan.selected,edition),'ADMISSION_SUBJECT')
      if(localRoute?withdrawn:withdrawnReceipt(edition,plan.selected[edition],status,withdrawals)){
        return {edition,...stamp,authority,disposition:'withdrawn',code:'ADMISSION_WITHDRAWN'}
      }
      const subject=status.subjects[edition]
      need(subject?.disposition==='admitted' && (localRoute?selectedReceipts[edition]?.receipt===subject.product_receipt_sha256:!plan.withdrawn.includes(edition)),'ADMISSION_SUBJECT')
      requireSubject(status,subject)
      const validity=status.format===2?{validity:subject.validity,validity_state:termState(subject,at)}:{}
      if(validity.validity_state==='expired')return {edition,...stamp,authority,...validity,disposition:'expired',code:'ADMISSION_EXPIRED'}
      return {edition,...stamp,authority,...validity,disposition:'admitted',...(localRoute && {receipt_sha256:subject.product_receipt_sha256,binding_sha256:subject.binding_sha256}),catalog:subject.catalog}
    }catch(error){return {edition,disposition:'unavailable',code:admissionRefusal(error).error}}
  }
  function offers(index){
    return guard(()=>{
      const {status,stamp,withdrawals,authority,at}=current()
      need(authority.mode==='official-pnap','ADMISSION_AUTHORITY')
      need(hex.test(index) && status.index_sha256===index,'ADMISSION_STALE')
      const nodeOffers={}
      for(const [edition,row] of Object.entries(status.subjects)){
        need(/^[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+$/.test(edition) && hex.test(row.product_receipt_sha256),'ADMISSION_SUBJECT')
        if(row.disposition==='admitted' && !withdrawnReceipt(edition,row.product_receipt_sha256,status,withdrawals)){
          requireSubject(status,row)
          nodeOffers[edition]=row.product_receipt_sha256
        }
      }
      const final=current()
      need(same(final.stamp,stamp),'ADMISSION_STALE')
      if(status.format===2){
        for(const edition of Object.keys(nodeOffers))if(termState(status.subjects[edition],final.at)==='expired')delete nodeOffers[edition]
      }
      return {admission:{mode:authority.mode,index_sha256:index,...stamp},nodeOffers}
    })
  }
  function reviewSubject(request,head){
    need(ownerCheck()==='engine','ADMISSION_CALLER')
    check({...request,action:'review'},head)
    return structuredClone(effective(request.edition).status.subjects[request.edition])
  }
  function localStatus(){return guard(()=>{official();return local.status()})}
  function changeLocal(...args){return guard(()=>local.change(...args))}
  function attachDependencies(request,expected){
    assertPolicyOwner(owner,stateDirectory,['engine','setup'])
    const {edition}=request,stamp=checkSubject(request,expected)
    const v=effective(edition,stamp),row=v.status.subjects[edition]
    return localDependencies({root,payloadRoot:v.payloadRoot,edition,
      files:row.files,common:v.status.common_files,measure:file,need,
      fence(){
        const now=effective(edition,stamp)
        need(!now.withdrawn && termState(row,now.at)!=='expired','ADMISSION_EXPIRED')
        need(!inspectReader(stateDirectory).holds,'ADMISSION_HOLD')
      },
    })
  }
  if(localRoute)return Object.freeze({attachDependencies,localStatus,changeLocal,localEditions,resolveLocal,reviewSubject,check,qualifyConnection,checkRelease,verifyRuntime,inspect})
  return Object.freeze({offers,historySource,reviewSubject,check,qualifyConnection,validateTarget,confirmTarget,confirmRepair,checkRelease,verifyRuntime,promote,promotePending,refresh,inspect,inspectPolicy})
}

// Workers take the lock in the process performing the effect. No receipt is
// passed from a parent process. Busy owners cause refusal. The checked callback
// must recheck immediately before each effect after asynchronous preparation.
export async function withAdmission(request,run,{requiredDomain,expectedHead}={}){
  const stateDirectory=instanceDirectory({create:false})
  const owner=acquireComponentOwner(stateDirectory,{role:'setup',requireExisting:true})
  try{
    const reader=openAdmission({stateDirectory,owner,requiredDomain})
    const check=expected=>{owner.assertOwned();return reader.check(request,expected)}
    const stamp=check(expectedHead)
    const hooks=requiredDomain==='local-operator'?reader.attachDependencies(request,stamp):null
    try{return await run(()=>check(stamp))}finally{hooks?.deregister()}
  }finally{owner.close()}
}
