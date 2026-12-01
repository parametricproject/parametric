// Read-only historical evidence. No entry point issues a confirmation, spends
// capacity, or supplies permission to an execution host.
import {createPublicKey,verify} from 'node:crypto'
import {homedir} from 'node:os'
import {join} from 'node:path'
import {readdirSync} from 'node:fs'
import {isDeepStrictEqual as same} from 'node:util'
import {digestValue,executionFloor,privateRecord,requireHistory as need} from './provenance-floor.js'
import {inspectInvocationAttemptBudget} from '../approval/invocation-attempt-budget.js'

import {inspectPolicyHistory} from './session-policy-history.js'

const hex=/^[a-f0-9]{64}$/
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/
const keys=(value,names)=>value && typeof value==='object' && !Array.isArray(value) && same(Object.keys(value).sort(),names.split(' ').sort())
function pinned(path,sha){
  need(typeof sha==='string' && hex.test(sha))
  const file=privateRecord(path)
  need(file.sha256===sha)
  return file.value
}
function instant(value){
  const n=Date.parse(value)
  need(Number.isFinite(n) && new Date(n).toISOString()===value)
  return n
}
function readUse(path,floor,record,link){
  const id=record.invocation_id,dir=join(path,'invocations',id)
  need(keys(link,'use_sha256 session_sha256 journal_sha256 index_sha256 budget_sha256 attempt_sha256') && record.authority_sha256===link.use_sha256)
  const use=pinned(join(dir,'policy-use.json'),link.use_sha256)
  need(keys(use,'version epoch grant_sha256 session window ordinal request invocation budget operation_sha256 consumed_at commit') && use.version===1 &&
    use.epoch===floor.epoch && uuid.test(use.session) && uuid.test(use.window) && use.request===record.request_id &&
    use.invocation===id && use.budget===record.attempt_budget_id && Number.isSafeInteger(use.ordinal) && use.ordinal>=1)
  const session=pinned(join(path,'history-session-'+use.session+'.json'),link.session_sha256)
  need(keys(session,'version epoch installation session generation policy operator_spki') && session.version===1 && session.epoch===floor.epoch &&
    session.installation===record.core_node_id && session.installation===floor.installation && session.session===use.session &&
    hex.test(session.generation) && keys(session.policy,'revision sha256') && hex.test(session.policy.sha256) &&
    Number.isSafeInteger(session.policy.revision) && session.policy.revision>0)
  // The presenter enrollment is a separate trust input. Reconstructing its
  // pin from a restored use bundle would permit a self-certifying signature.
  const config=process.env.XDG_CONFIG_HOME||join(homedir(),'.config')
  const trust=privateRecord(join(config,'parametric-platform','provenance-presenters',floor.installation,floor.epoch,use.session+'.json')).value
  need(keys(trust,'session_sha256') && trust.session_sha256===link.session_sha256)
  const envelope=pinned(join(path,'history-grant-'+use.grant_sha256+'.json'),use.grant_sha256)
  need(keys(envelope,'confirmation signature'))
  const g=envelope.confirmation
  need(keys(g,'purpose epoch session_sha256 nonce window revision mode window_start issued_at expires_at attempts scope') &&
    g.purpose==='session-policy-history/v1' && g.mode==='Allow' && g.epoch===floor.epoch && g.session_sha256===link.session_sha256 &&
    uuid.test(g.nonce) && g.window===use.window && Number.isSafeInteger(g.revision) && g.revision>0 &&
    Number.isSafeInteger(g.attempts) && g.attempts<=250 && use.ordinal<=g.attempts)
  const start=instant(g.issued_at),end=instant(g.expires_at),spent=instant(use.consumed_at)
  const windowStart=instant(g.window_start)
  need(start>=windowStart && end>start && end-windowStart<=120*60000 && spent>=start && spent<end && digestValue(g.scope)===use.operation_sha256)
  const key=createPublicKey({key:Buffer.from(session.operator_spki,'base64'),type:'spki',format:'der'})
  const signature=Buffer.from(envelope.signature,'base64')
  need(key.asymmetricKeyType==='ed25519' && signature.length===64 && signature.toString('base64')===envelope.signature &&
    verify(null,Buffer.from(JSON.stringify(g)),key,signature))
  const scope=g.scope
  need(keys(scope,'node_edition receipt binding_sha256 primary primary_role primary_sha256 assignment_sha256 dependencies_sha256 native_boundary_sha256 module_sha256 semantics_sha256 target_sha256 module capability capability_version input_ref output_ref input_sha256 output_sha256 arguments_sha256 plan_sha256 declared disclosed human_approval') &&
    scope.human_approval==='policy_dependent' && scope.primary_role==='primary' && [scope.node_edition,scope.primary].every(idText=>typeof idText==='string' && idText.length>0 && idText.length<=256) &&
    [scope.receipt,scope.binding_sha256,scope.assignment_sha256,scope.dependencies_sha256,scope.native_boundary_sha256,scope.primary_sha256,scope.module_sha256,scope.semantics_sha256,scope.target_sha256,scope.input_sha256,scope.output_sha256].every(v=>typeof v==='string'&&hex.test(v)) &&
    scope.module===record.module_id && scope.capability===record.capability_id && scope.capability_version===record.capability_version &&
    scope.input_ref===record.input_schema_reference && scope.output_ref===record.output_schema_reference &&
    scope.arguments_sha256===record.arguments_digest && scope.plan_sha256===record.prepared_plan_digest &&
    same(scope.declared,record.declared_effects) && same(scope.disclosed,record.disclosed_effects))
  const request=privateRecord(join(path,'invocations','.request-'+digestValue({coreNodeId:record.core_node_id,requestId:record.request_id})+'.json'))
  need(same(request.value,{version:1,request_id:record.request_id,invocation_id:id,core_node_id:record.core_node_id}))
  const budget=inspectInvocationAttemptBudget({stateFile:join(dir,'approval-budget.json')})
  need(budget.status==='consumed' && budget.invocationId===use.budget && budget.operationInvocationId===id && budget.requestId===use.request)
  if(record.dispatch_count===1){
    need(keys(use.commit,'invocation budget operation_sha256 at') && use.commit.invocation===id && use.commit.budget===use.budget &&
      use.commit.operation_sha256===use.operation_sha256 && instant(use.commit.at)>=spent && instant(use.commit.at)<end)
  }else need(use.commit===null)
  need(request.sha256===link.index_sha256)
  const base=pinned(join(dir,'approval-budget.json'),link.budget_sha256)
  need(base.attempts===1)
  pinned(join(dir,'approval-budget.json.attempt'),link.attempt_sha256)
  need(same(pinned(join(dir,'journal.json'),link.journal_sha256),record))
  const proof=digestValue(link)
  return {session:use.session,window:use.window,ordinal:use.ordinal,grant:use.grant_sha256,nonce:g.nonce,bounds:[g.window_start,g.expires_at,g.attempts],proof}
}
export function historySummary(path,records,{pending=false}={}){
  const floor=executionFloor(path,{pending})
  const all=[...records]
  const rows=all.filter(r=>r.version===2).sort((a,b)=>a.invocation_id.localeCompare(b.invocation_id))
  const found=readdirSync(path).filter(s=>s.startsWith('history-session-')||s.startsWith('history-grant-')).sort()
  if(!floor || floor.marker.transition){need(!rows.length && !found.length);return null}
  const index=privateRecord(join(path,'provenance-index.json'),8*1024*1024).value
  need(((keys(index,'format epoch uses') && index.format===1) || (keys(index,'format epoch uses decisions') && index.format===2)) && index.epoch===floor.intent.epoch && same(Object.keys(index.uses).sort(),rows.map(r=>r.invocation_id).sort()))
  const budgets=new Set()
  for(const r of all){if(r.attempt_budget_id){need(!budgets.has(r.attempt_budget_id));budgets.add(r.attempt_budget_id)}}
  const sessions=new Map(),grants=new Map(),windows=new Map(),proofs=[]
  for(const record of rows){
    const link=index.uses[record.invocation_id],use=readUse(path,floor.intent,record,link)
    const sessionPin=sessions.get(use.session)
    need(!sessionPin || sessionPin===link.session_sha256)
    sessions.set(use.session,link.session_sha256)
    const confirmKey=use.session+'/'+use.nonce
    need(!grants.has(confirmKey)||grants.get(confirmKey)===use.grant)
    grants.set(confirmKey,use.grant)
    const key=use.session+'/'+use.window
    if(!windows.has(key))windows.set(key,{slots:new Set(),bounds:use.bounds})
    const {slots,bounds}=windows.get(key)
    need(same(bounds,use.bounds))
    need(!slots.has(use.ordinal));slots.add(use.ordinal)
    proofs.push([record.invocation_id,use.proof])
  }
  for(const {slots} of windows.values())need(Math.max(...slots)===slots.size)
  // Reject unindexed archive objects, including loss of an index entry after
  // the last journal of a grant was removed.
  const expected=new Set([...sessions.keys()].map(s=>'history-session-'+s+'.json'))
  for(const pin of grants.values())expected.add('history-grant-'+pin+'.json')
  const legacyObjects=index.format===2?found.filter(n=>!n.startsWith('history-session-policy-') && !n.startsWith('history-grant-policy-')):found
  need(same(legacyObjects,[...expected].sort()))
  const policy=index.format===2?inspectPolicyHistory(path,index,floor.intent,all):undefined
  return {count:rows.length,sha256:digestValue({epoch:floor.intent.epoch,proofs,...(policy && {policy})})}
}
