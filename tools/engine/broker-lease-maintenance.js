// Native Linux offline administration. No startup or MCP call site.
import {createHash} from 'node:crypto'
import {
  closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdtempSync, openSync, readFileSync,
  readdirSync, realpathSync, statSync, unlinkSync, writeFileSync,
} from 'node:fs'
import {join} from 'node:path'
import {validCadSessionState} from '../../areas/B-integration-core/approval/cad-session-state-store.js'
import {createInvocationStateStore} from '../../areas/B-integration-core/execution/invocation-state-store.js'
import {acquireComponentOwner,componentOwnerPresent} from './component-gate.js'

const leaseName = 'cad-sessions.broker.lock'
const hash = bytes => createHash('sha256').update(bytes).digest('hex')
function requireSafe(test, message) { if (!test) throw Error(message) }
function directory(path) {
  const st = lstatSync(path)
  requireSafe(realpathSync(path) === path && st.isDirectory() && st.uid === process.getuid() && !(st.mode & 0o077),
    'Unsafe private directory; inspect permissions and path.')
}
function snapshot(path, limit) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const st = fstatSync(fd,{bigint:true})
    requireSafe(st.isFile() && st.uid === BigInt(process.getuid()) && !(st.mode & 0o077n) &&
      st.nlink === 1n && st.size <= limit,'Unsafe file type, ownership, permissions, links or size.')
    const bytes = readFileSync(fd)
    const current = lstatSync(path,{bigint:true})
    requireSafe(current.ino === st.ino && current.dev === st.dev && current.ctimeNs === st.ctimeNs &&
      BigInt(bytes.length) === st.size,'File changed during inspection.')
    return {bytes, dev:st.dev, ino:st.ino, binding:[String(st.dev),String(st.ino),String(st.ctimeNs),hash(bytes)]}
  } finally { closeSync(fd) }
}
function ownerState(pid, lease) {
  try { process.kill(pid,0) } catch (err) {
    if (err.code === 'ESRCH') return 'absent'
    return 'indeterminate'
  }
  try {
    for (const fd of readdirSync('/proc/'+pid+'/fd')) {
      const st = statSync('/proc/'+pid+'/fd/'+fd,{bigint:true,throwIfNoEntry:false})
      if (st?.dev === lease.dev && st.ino === lease.ino) return 'active'
    }
  } catch { /* Inaccessible owner evidence cannot establish abandonment. */ }
  return 'indeterminate'
}
function review(path, ownLock = false) {
  directory(path)
  if (!ownLock && componentOwnerPresent(path))
    return {state:'outer-lock',detail:'Engine ownership lock present. Stop or investigate the Engine separately.'}
  const marker = snapshot(join(path,'instance.json'),4096)
  const instance = JSON.parse(marker.bytes)
  requireSafe([1,2].includes(instance.version) && instance.executionStorage === instance.version &&
    /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(instance.id),
    'An established execution installation is required.')
  const sessions = join(path,'sessions')
  directory(sessions)
  const names = readdirSync(sessions)
  if (names.includes('cad-sessions.lock')) return {state:'transaction-lock',detail:'Session transaction lock present. Investigate the interrupted transaction.'}
  if (!names.includes(leaseName)) return {state:'absent',detail:'No retained CAD session broker lease.'}
  requireSafe(names.every(name=>name===leaseName || name==='cad-sessions.json'),'Unexpected session storage entries. Inspect offline.')
  const lease = snapshot(join(sessions,leaseName),32)
  const text = lease.bytes.toString('utf8')
  const pid = Number(text)
  requireSafe(Number.isSafeInteger(pid) && pid > 0 && pid <= 2147483647 && text === pid+'\n','Malformed broker PID marker.')
  const state = ownerState(pid,lease)
  if (state !== 'absent') return {state,pid,detail:state==='active' ? 'A live process holds the exact lease inode.' :
    'PID exists or cannot be inspected. PID reuse or a legacy live owner cannot be excluded.'}
  const database = snapshot(join(sessions,'cad-sessions.json'),16*1024*1024)
  const sessionState = JSON.parse(database.bytes)
  requireSafe(validCadSessionState(sessionState),'Invalid session state; retain the lease.')
  requireSafe(Object.values(sessionState.sessions).every(s=>s.status!=='active' && s.in_flight===null),
    'Active or in-flight session exists. Investigate execution before maintenance.')
  const store = createInvocationStateStore({stateDirectory:join(path,'invocations'),requireExisting:true})
  try {
    const inspection = store.inspect()
    requireSafe(!inspection.errors.length,'Invocation evidence is incomplete or invalid. Retain lease.')
    requireSafe(!inspection.records.some(r=>r.execution_state==='dispatch_started'),'Incomplete dispatch requires investigation.')
  } finally {store.close()}
  const token = hash(JSON.stringify([instance.id,marker.binding,lease.binding,database.binding]))
  return {state:'review',pid,token,installation:instance.id,detail:'Recorded PID absent; no transaction or active session. Confirm native-host provenance and execution quiescence before removal.',lease,database,marker}
}
export function inspectBrokerLease(path) {
  try {
    const {lease,database,marker,...status} = review(path)
    return status
  } catch (err) {return {state:'indeterminate',detail:err.message}}
}
function syncDirectory(path) {
  const fd = openSync(path,constants.O_DIRECTORY | constants.O_RDONLY)
  try {fsyncSync(fd)} finally {closeSync(fd)}
}
export function resolveBrokerLease(path, token, confirmation) {
  requireSafe(confirmation==='CONFIRM-LOCAL-QUIESCENCE','Explicit quiescence confirmation required.')
  const check = held => {
    const result = review(path,held)
    requireSafe(result.state==='review' && result.token===token,'Lease not eligible or review changed. Refresh Maintenance.')
    return result
  }
  check(false)
  const owner = acquireComponentOwner(path,{role:'recovery',requireExisting:true})
  try {
    const result = check(true)
    const evidence = mkdtempSync(join(path,'broker-maintenance-'))
    for (const [name,bytes] of [[leaseName,result.lease.bytes],['cad-sessions.json',result.database.bytes],
      ['instance.json',result.marker.bytes],['review.json',Buffer.from(JSON.stringify({version:1,token,pid:result.pid,
        installation:owner.id,confirmation,at:new Date().toISOString()}))]]) {
      const file = join(evidence,name)
      writeFileSync(file,bytes,{flag:'wx',mode:0o600,flush:true})
      requireSafe(readFileSync(file).equals(bytes),'Evidence verification failed; retain lease.')
    }
    syncDirectory(evidence)
    syncDirectory(path)
    check(true)
    owner.assertOwned()
    const sessions = join(path,'sessions')
    unlinkSync(join(sessions,leaseName))
    syncDirectory(sessions)
    requireSafe(review(path,true).state==='absent','Inspect offline before restart.')
    return {state:'removed',pid:result.pid,evidence}
  } finally {owner.close()}
}
