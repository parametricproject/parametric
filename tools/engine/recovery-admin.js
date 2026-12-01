// Trusted offline administrative CLI. Never register as a Northbound capability.
import {readFileSync, realpathSync, lstatSync, existsSync} from 'node:fs'
import {join,resolve} from 'node:path'
import {inspectBrokerLease,resolveBrokerLease} from './broker-lease-maintenance.js'
import {readPolicyIndex,uuid} from '../../areas/B-integration-core/execution/session-policy-history.js'
import {executionFloor} from '../../areas/B-integration-core/execution/provenance-floor.js'
import {acquireComponentOwner,componentOwnerPresent,componentSelection,inspectReader} from './component-gate.js'
import {prepareRiskAcceptance,applyRiskAcceptance,administrativeIdentity,createInvocationStateStore,blockingInvocations} from '../../areas/B-integration-core/execution/invocation-state-store.js'

const [mode, directory, ...args] = process.argv.slice(2)
if (mode === 'identity' && directory === undefined) {
  const identity = administrativeIdentity()
  console.log(JSON.stringify({version:1,identity}))
  process.exit(identity.state === 'invalid' ? 2 : 0)
}
if (!directory || args.length !== ({prepare:3,apply:2,status:0,lease:0,'resolve-lease':2,'policy-history':1})[mode])
  throw Error('Usage: recovery-admin.js identity | status INSTANCE | policy-history INSTANCE SESSION_UUID | lease INSTANCE | resolve-lease INSTANCE REVIEW_TOKEN CONFIRM-LOCAL-QUIESCENCE | prepare INSTANCE INVOCATION QUIESCENCE AUTHORIZATION | apply INSTANCE DECISION_JSON SIGNATURE_FILE')
const path = resolve(directory)
const st = lstatSync(path)
if (!st.isDirectory() || st.uid !== process.geteuid() || st.mode & 0o077 || realpathSync(path) !== path
    || !lstatSync(join(path,'instance.json')).isFile()) throw Error('Expected established private installation')
if(mode==='policy-history'){
  if(!uuid.test(args[0]))throw Error('Invalid session identity')
  const index=readPolicyIndex(path)
  if(!inspectReader(path).provenance || readPolicyIndex(path).sha256!==index.sha256)throw Error('Execution history changed or unavailable')
  const decisions=(index.value.decisions??[]).filter(row=>row.challenge.session===args[0])
    .map(({challenge,confirmed_at,in_flight})=>({challenge,confirmed_at,in_flight}))
  console.log(JSON.stringify({session:args[0],decisions}))
}else if (mode === 'lease' || mode === 'resolve-lease') {
  console.log(JSON.stringify(mode==='lease' ? inspectBrokerLease(path) : resolveBrokerLease(path,...args)))
} else if (mode === 'status') {
  const marker = join(path,'instance.json')
  const stat = lstatSync(marker)
  if (stat.uid !== process.geteuid() || stat.mode & 0o077) throw Error('Unsafe installation marker')
  const instance = JSON.parse(readFileSync(marker,'utf8'))
  const floor=executionFloor(path)
  if(floor){
    componentSelection(path)
    if(instance.executionStorage===undefined){
      const {provenance}=inspectReader(path)
      console.log(JSON.stringify({version:1,installation:instance.id,storage_version:2,identity:administrativeIdentity(),owner_lock:componentOwnerPresent(path),errors:[],holds:[],receipts:[],provenance}))
      process.exit(0)
    }
  }
  if (![1,2].includes(instance.version) || instance.executionStorage !== instance.version ||
      !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(instance.id))
    throw Error('Missing or unsupported execution installation')
  const store = createInvocationStateStore({stateDirectory:join(path,'invocations'),requireExisting:true})
  try {
    const inspection = store.inspect()
    const identity = administrativeIdentity()
    const locked = componentOwnerPresent(path)
    console.log(JSON.stringify({version:1, installation:instance.id, storage_version:instance.executionStorage, identity, owner_lock:locked,
      ...(inspection.provenance && {provenance:inspection.provenance}),errors:inspection.errors, holds:inspection.errors.length ? null : blockingInvocations(inspection), receipts:inspection.records
        .filter(record=>record.residual_risk_accepted).map(({invocation_id, receipt_sha256, signer_sha256})=>
          ({invocation_id,receipt_sha256,signer_sha256}))}))
    process.exitCode = inspection.errors.length || identity.state === 'invalid' ? 2 : 0
  } finally {store.close()}
} else {
  const owner = acquireComponentOwner(path,{role:'recovery',requireExisting:true})
  try {
    const root = join(path,'invocations')
    if (mode === 'prepare') {
      process.stdout.write(JSON.stringify(prepareRiskAcceptance(root,args[0],owner.id,args[1],args[2])))
    } else {
      const decision = JSON.parse(readFileSync(args[0],'utf8'))
      applyRiskAcceptance(root,owner.id,decision,readFileSync(args[1]).toString('base64'))
      console.log('Recorded acceptance for '+decision.invocation)
    }
  } finally { owner.close() }
}
