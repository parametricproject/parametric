// Native local filesystem. The permanent nonempty directory fences legacy mkdir owners.
// flock operates on the parent's inherited open file description, including after flock exits.
import {spawnSync} from 'node:child_process'
import {createHash,randomUUID} from 'node:crypto'
import {closeSync,constants as C,fstatSync,fsyncSync,lstatSync,mkdirSync,mkdtempSync,openSync,readFileSync,readdirSync,readlinkSync,realpathSync,renameSync,rmdirSync,unlinkSync,writeFileSync} from 'node:fs'
import {homedir} from 'node:os'
import {join,resolve} from 'node:path'
import {fileURLToPath} from 'node:url'
import {validCadSessionState} from '../../areas/B-integration-core/approval/cad-session-state-store.js'
import {historySummary} from '../../areas/B-integration-core/execution/historical-authority.js'
import {executionFloor,digestValue,requireHistory,privateRecord} from '../../areas/B-integration-core/execution/provenance-floor.js'
import {isDeepStrictEqual as same} from 'node:util'
import {readAuthority,requireAuthority} from './installation-authority.js'
import {ownInstance} from './state.js'
import {administrativeIdentity,blockingInvocations,createInvocationStateStore} from '../../areas/B-integration-core/execution/invocation-state-store.js'

export const engineRoot=fileURLToPath(new URL('../..',import.meta.url)).replace(/\/$/,'')
const hex=/^[0-9a-f]{64}$/
const uuid=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/
const roles=['engine','setup','recovery','activate','repair','rollback','enroll','provenance']
const hash=data=>createHash('sha256').update(data).digest('hex')
const entry=path=>lstatSync(path,{throwIfNoEntry:false})
function requireThat(test,message){if(!test)throw Error(message)}
const owners = new WeakMap()
export function assertPolicyOwner(owner,path,roles=['engine','repair','activate','rollback']){
  const held=owners.get(owner)
  requireThat(held?.path===path && roles.includes(held.role),'Exclusive managed owner required')
  owner.assertOwned()
  return held.role
}
export function components(){return join(process.env.XDG_DATA_HOME||join(homedir(),'.local/share'),'parametric-platform/components')}
function files(path){
  const outer=join(path,'owner.lock')
  return {outer,anchor:join(outer,'component-gate.json'),owner:join(outer,'managed-owner.json'),active:join(components(),'active.json')}
}
function dir(path){
  const s=lstatSync(path)
  requireThat(s.isDirectory() && realpathSync(path)===path && s.uid===process.getuid() && !(s.mode&0o077),'Unsafe private component state directory')
}
function sync(path){
  const fd=openSync(path,C.O_DIRECTORY|C.O_RDONLY)
  try{fsyncSync(fd)}finally{closeSync(fd)}
}
function record(path,limit=8192n){
  const fd=openSync(path,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK)
  try{
    const s=fstatSync(fd,{bigint:true})
    requireThat(s.isFile() && s.nlink===1n && s.uid===BigInt(process.getuid()) && !(s.mode&0o077n) && s.size>0n && s.size<=limit,'Unsafe component state record')
    const bytes=readFileSync(fd)
    const now=lstatSync(path,{bigint:true})
    requireThat(now.dev===s.dev && now.ino===s.ino && now.ctimeNs===s.ctimeNs,'Component state changed')
    return {bytes,value:JSON.parse(bytes),token:hash([s.dev,s.ino,s.ctimeNs,hash(bytes)].join(':'))}
  }finally{closeSync(fd)}
}
function create(path,value){
  writeFileSync(path,JSON.stringify(value),{mode:0o600,flag:'wx',flush:true})
}
function installation(path){
  dir(path)
  const v=record(join(path,'instance.json')).value
  requireThat([1,2].includes(v.version) && uuid.test(v.id) && [undefined,v.version].includes(v.executionStorage),'Unsupported installation state')
  return v
}
function readSelection(path){
  const file=files(path).active
  const established=entry(join(path,'component-policy','floor.json'))
  if(!entry(file)){requireThat(!established,'Established security selection is missing');return null}
  dir(components())
  const v=record(file).value
  const legacy=!established && v.format===1 && Object.keys(v).sort().join(',')==='current,format,previous'
  const layout=Object.keys(v).sort().join(',')
  const protectedLayout=((v.format===2 && v.minimum_reader===1)||(v.format===3 && v.minimum_reader===2)) &&
    layout==='current,format,minimum_reader,policy,previous'
  const separate=v.format===4 && v.admission_reader===2 && [1,2].includes(v.minimum_reader) &&
    layout==='admission_reader,current,format,minimum_reader,policy,previous'
  const enforcing=(protectedLayout || separate) && Number.isSafeInteger(v.policy?.revision) && v.policy.revision>0 && hex.test(v.policy?.sha256)
  requireThat((legacy || enforcing) &&
    typeof v.current==='string' && hex.test(v.current) && (v.previous===null || typeof v.previous==='string' && hex.test(v.previous) && v.previous!==v.current),'Invalid component selection')
  return v
}
export function componentSelection(path){
  const selection=readSelection(path)
  const floor=executionFloor(path)
  requireHistory(Boolean(floor)===(selection?.minimum_reader===2))
  return selection
}
function active(path){return componentSelection(path)?.current ?? null}
function anchor(path){
  const f=files(path)
  dir(f.outer)
  const a=record(f.anchor)
  requireThat(([1,2].includes(a.value.format)) && a.value.installation===installation(path).id &&
    a.value.components===components(),'Invalid installation fence or component data root')
  return a
}
export function assertCurrentComponent(path,root=engineRoot){
  const f=files(path)
  const selected=active(path)
  if(entry(f.anchor)){
    anchor(path)
    requireThat(selected && root===join(components(),'generations',selected) && realpathSync(root)===root,'Stale or inactive component generation. Relaunch the current Launcher.')
  }else requireThat(!selected && !resolve(root).startsWith(components()+'/generations/'),'Managed generation requires an enrolled installation fence')
  return selected
}
export function installationAuthority(path,requiredDomain){
  let a
  try{a=anchor(path).value}catch{requireAuthority(false)}
  requireAuthority(a.format===2 && a.state===path)
  const authority=readAuthority(components())
  requireAuthority(a.authority_sha256===authority.sha256 && (requiredDomain===undefined || authority.value.mode===requiredDomain))
  return authority
}
function gate(path){
  const f=files(path)
  const bound=anchor(path)
  const fd=openSync(f.anchor,C.O_RDONLY|C.O_NOFOLLOW)
  try{
    const held=fstatSync(fd,{bigint:true})
    const assertOwned=()=>{
      const current=lstatSync(f.anchor,{bigint:true})
      requireThat(current.dev===held.dev && current.ino===held.ino && anchor(path).token===bound.token,'Component gate changed')
    }
    const locked=spawnSync('/usr/bin/flock',['-x','-n','3'],{stdio:['ignore','ignore','pipe',fd]})
    if(locked.status===1)throw Object.assign(Error('Component ownership busy'),{code:'ADMISSION_BUSY'})
    requireThat(locked.status===0,'Cannot establish kernel ownership')
    assertOwned()
    return {assertOwned,close:()=>closeSync(fd)}
  }catch(e){closeSync(fd);throw e}
}
function enroll(path){
  if(entry(files(path).anchor)){installationAuthority(path);return}
  requireAuthority(readdirSync(path).length===0)
  requireThat(!active(path),'Existing selection without fence')
  // mkdir competes atomically with every supported pre-migration Engine and setup owner.
  const authority=readAuthority(components())
  const legacy=ownInstance(path)
  const f=files(path)
  try{
    dir(components())
    maintenanceReader(path)
    create(f.anchor,{format:2,installation:legacy.id,components:components(),state:path,authority_sha256:authority.sha256})
    sync(f.outer)
    sync(path)
  }catch(e){if(!entry(f.anchor))legacy.close();throw e}
}
function proc(pid){
  const text=readFileSync('/proc/'+pid+'/stat','utf8')
  return {pid,start:text.slice(text.lastIndexOf(')')+2).split(' ')[19]}
}
function context(){
  return {machine:readFileSync('/etc/machine-id','utf8').trim(),boot:readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim(),
    namespace:readlinkSync('/proc/self/ns/pid')}
}
export function inspectReader(path,{releasedInvocation,pendingTransition=false}={}){
  const inst=installation(path)
  requireThat(administrativeIdentity().state!=='invalid','Invalid recovery trust state')
  if(inst.executionStorage===undefined){
    requireThat(!entry(join(path,'invocations')) && !entry(join(path,'sessions')),'Incomplete execution storage')
    const provenance=historySummary(path,[],{pending:pendingTransition})
    return {holds:0,storage:null,...(provenance && {provenance})}
  }
  dir(join(path,'sessions'))
  const store=createInvocationStateStore({stateDirectory:join(path,'invocations'),requireExisting:true})
  try{
    const checked=store.inspect({pendingTransition})
    requireThat(!checked.errors.length,'Governance evidence or recovery identity invalid')
    const blocking=blockingInvocations(checked).filter(r=>r.invocation_id!==releasedInvocation)
    return {holds:blocking.length,storage:inst.executionStorage,...(checked.provenance && {provenance:checked.provenance})}
  }finally{store.close()}
}
function maintenanceReader(path,pendingTransition=false){
  const reader=inspectReader(path,{pendingTransition})
  if(reader.storage!==null){
    for(const marker of ['cad-sessions.lock','cad-sessions.broker.lock']){
      requireThat(!entry(join(path,'sessions',marker)),'Resolve existing session ownership before component maintenance')
    }
    const sessions=join(path,'sessions')
    requireThat(readdirSync(sessions).every(name=>name==='cad-sessions.json'),'Unexpected session evidence; inspect offline')
    const state=record(join(sessions,'cad-sessions.json'),16n*1024n*1024n).value
    requireThat(validCadSessionState(state),'Invalid established session evidence')
    requireThat(Object.values(state.sessions).every(session=>session.status!=='active' && session.in_flight===null),
      'Active or in-flight session requires investigation before component maintenance')
  }
  return reader
}
export function componentOwnerPresent(path){
  const f=files(path)
  if(!entry(f.anchor)){
    requireThat(!active(path),'Missing legacy exclusion fence')
    return Boolean(entry(f.outer))
  }
  componentSelection(path)
  anchor(path)
  return Boolean(entry(f.owner))
}
export function acquireComponentOwner(path,{root=engineRoot,role,expected,requireExisting=false}){
  requireThat(roles.includes(role),'Unknown ownership role')
  const admin=['enroll','activate','repair','rollback','provenance'].includes(role)
  const f=files(path)
  if(role==='enroll')enroll(path)
  if(!entry(f.anchor)){
    assertCurrentComponent(path,root)
    requireThat(!admin,'Component migration required')
    requireAuthority(role!=='setup')
    return ownInstance(path,{requireExisting})
  }
  const lock=gate(path)
  try{
    if(entry(f.owner))throw Object.assign(Error('Managed owner recovery required'),{code:'ADMISSION_RECOVERY'})
    if(role!=='recovery')installationAuthority(path)
    const generation=role==='provenance'?readSelection(path)?.current:active(path)
    if(role==='provenance')requireHistory(engineRoot===join(components(),'generations',generation) && realpathSync(engineRoot)===engineRoot)
    if(admin){
      if(expected!==(generation??'-') || (role==='enroll')!==(generation===null)){
        throw Object.assign(Error('Stale maintenance proposal'),{code:'ADMISSION_STALE'})
      }
    }else assertCurrentComponent(path,root)
    const reader=admin?maintenanceReader(path,role==='provenance'):undefined
    if(!admin && installation(path).version===2)inspectReader(path)
    const id=installation(path).id
    const value={format:1,id,role,generation,nonce:randomUUID(),...context(),process:proc(process.pid),
      ...(admin?{supervisor:proc(process.ppid)}:{})}
    create(f.owner,value)
    sync(f.outer)
    const token=record(f.owner).token
    const assertOwned=()=>{lock.assertOwned();requireThat(record(f.owner).token===token,'Managed ownership changed')}
    const owner={id,generation,reader,assertOwned,abandon(){owners.delete(owner); lock.close()},close(){
      owners.delete(owner)
      try{assertOwned();unlinkSync(f.owner);sync(f.outer)}finally{lock.close()}
    }}
    owners.set(owner,{path,role})
    return owner
  }catch(e){lock.close();throw e}
}
// Bind the copied connector to the live owner's actual socket inode. IPC
// directory selection alone cannot identify an Engine installation.
export function bindEndpoint(path,owner,socket){
  assertPolicyOwner(owner,path,['engine'])
  installationAuthority(path)
  const {nonce}=record(files(path).owner).value
  const stat=lstatSync(socket,{bigint:true})
  requireAuthority(stat.isSocket() && realpathSync(socket)===socket)
  replaceSynced(join(path,'engine-endpoint.json'),{nonce,socket,dev:String(stat.dev),ino:String(stat.ino)})
}
export function checkEndpoint(path,socket){
  assertCurrentComponent(path)
  installationAuthority(path)
  const live=record(files(path).owner).value
  const endpoint=record(join(path,'engine-endpoint.json')).value
  const stat=lstatSync(socket,{bigint:true})
  requireAuthority(live.role==='engine' && live.generation===active(path) && live.id===installation(path).id &&
    live.nonce===endpoint.nonce && live.process.start===proc(live.process.pid).start &&
    endpoint.socket===socket && stat.isSocket() && endpoint.dev===String(stat.dev) && endpoint.ino===String(stat.ino))
}
function replaceSynced(path,value){
  const dir=join(path,'..'),temp=join(dir,'.history-'+randomUUID())
  create(temp,value)
  renameSync(temp,path)
  sync(dir)
}

// Caller retains the kernel owner across every durable cut. Only the original
// selected helper and reviewed head can resume. Partial state has no normal owner.
function legacyFingerprint(path){
  const leaves=[]
  function visit(name){
    for(const entry of readdirSync(join(path,name),{withFileTypes:true}).sort((a,b)=>a.name<b.name?-1:1)){
      const leaf=join(name,entry.name)
      if(entry.isDirectory())visit(leaf)
      else {requireHistory(entry.isFile());leaves.push([leaf,privateRecord(join(path,leaf),16*1024*1024).sha256])}
    }
  }
  for(const name of ['invocations','sessions'])if(entry(join(path,name)))visit(name)
  return digestValue(leaves)
}
export function establishProvenance(path,owner,expected,verifySource,onPublication){
  assertPolicyOwner(owner,path,['provenance'])
  const sel=readSelection(path),marker=installation(path)
  requireHistory(sel?.current===expected.current && same(sel.policy,expected.policy))
  const old={...sel,format:sel.format===4?4:2,minimum_reader:1}
  const source=verifySource(old,marker.version===2)
  const floorPath=join(path,'provenance-floor.json'),indexPath=join(path,'provenance-index.json')
  let intent,activeMarker
  if(marker.version===1){
    requireHistory(!executionFloor(path) && same(sel,old))
    intent={format:1,installation:owner.id,epoch:randomUUID(),components:components(),selection:old,reader:source,legacy_history:legacyFingerprint(path)}
    activeMarker={version:2,id:owner.id,provenance:digestValue(intent),...(marker.executionStorage && {executionStorage:2})}
    onPublication()
    replaceSynced(join(path,'instance.json'),{...activeMarker,transition:intent})
  }else{
    const prior=executionFloor(path,{pending:true})
    intent=prior.intent
    requireHistory(same(intent.selection,old) && intent.reader===source)
    if(!marker.transition){sync(path);sync(components());return {selection:sel,epoch:intent.epoch}}
    requireHistory(intent.legacy_history===legacyFingerprint(path))
    onPublication()
    const {transition,...rest}=marker
    activeMarker=rest
  }
  const successor={...old,format:old.format===4?4:3,minimum_reader:2}
  if(same(sel,old))replaceSynced(files(path).active,successor)
  else requireHistory(same(sel,successor))
  owner.assertOwned()
  const empty={format:1,epoch:intent.epoch,uses:{}}
  for(const [file,value] of [[indexPath,empty],[floorPath,intent]]){
    if(!entry(file))replaceSynced(file,value)
    else requireHistory(same(privateRecord(file).value,value))
  }
  owner.assertOwned()
  requireHistory(same(readSelection(path),successor))
  replaceSynced(join(path,'instance.json'),activeMarker)
  executionFloor(path)
  return {selection:successor,epoch:intent.epoch}
}
function evidence(path){
  const f=files(path)
  const saved=record(f.owner)
  const v=saved.value
  const here=context()
  const admin=['enroll','activate','repair','rollback','provenance'].includes(v.role)
  const expectedKeys=['format','id','role','generation','nonce','machine','boot','namespace','process',...(admin?['supervisor']:[])].sort()
  requireThat(Object.keys(v).sort().join()===expectedKeys.join() && v.format===1 && v.id===installation(path).id &&
    roles.includes(v.role) && uuid.test(v.nonce) && (v.generation===null || hex.test(v.generation)) &&
    /^[a-f0-9]{32}$/.test(v.machine) && here.machine===v.machine && uuid.test(v.boot) && /^pid:\[\d+\]$/.test(v.namespace),'Invalid managed ownership evidence')
  for(const p of [v.process,...(admin?[v.supervisor]:[])]){
    requireThat(p && Number.isSafeInteger(p.pid) && p.pid>0 && /^\d+$/.test(p.start),'Invalid process evidence')
    if(v.boot!==here.boot)continue
    requireThat(here.namespace===v.namespace,'PID namespace differs')
    try{requireThat(proc(p.pid).start!==p.start,'Recorded owner or supervisor still live')}
    catch(e){if(e.code!=='ENOENT' && e.code!=='ESRCH')throw e}
  }
  return saved
}
export function outerMaintenance(path,token,confirmation){
  const f=files(path)
  if(!entry(f.anchor))return {state:componentOwnerPresent(path)?'indeterminate':'absent',detail:'No evidenced managed owner.'}
  const lock=gate(path)
  try{
    if(!entry(f.owner))return {state:'absent'}
    const prior=evidence(path)
    if(token===undefined)return {state:'review',role:prior.value.role,token:prior.token,installation:prior.value.id,
      detail:'Verify original host, current storage and complete quiescence of helpers, delegated work and interrupted maintenance.'}
    requireThat(token===prior.token && confirmation==='CONFIRM-LOCAL-QUIESCENCE','Review changed or missing quiescence confirmation')
    inspectReader(path,{pendingTransition:prior.value.role==='provenance'})
    const backup=mkdtempSync(join(path,'outer-maintenance-'))
    const file=join(backup,'managed-owner.json')
    writeFileSync(file,prior.bytes,{flag:'wx',mode:0o600,flush:true})
    create(join(backup,'review.json'),{token,confirmation,at:new Date().toISOString()})
    requireThat(record(file).bytes.equals(prior.bytes),'Evidence backup failed')
    sync(backup);sync(path)
    lock.assertOwned()
    requireThat(evidence(path).token===token,'Owner changed before removal')
    unlinkSync(f.owner);sync(f.outer)
    requireThat(!entry(f.owner),'Owner cleanup unverified')
    return {state:'removed',evidence:backup}
  }finally{lock.close()}
}
