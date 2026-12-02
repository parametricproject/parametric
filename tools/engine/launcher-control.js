import {engineConnectorEnvironment} from '../../areas/A-ai-orchestration/engine-selection.js'
import {requireNode} from '../launcher/official-admission.js'
import {createSessionPolicy} from '../launcher/session-policy.js'
import {blockingInvocations,createInvocationStateStore} from '../../areas/B-integration-core/execution/invocation-state-store.js'
import {harnessExecutable} from '../launcher/harness-executable.js'
import { createInterface } from 'node:readline'
import { spawn } from 'node:child_process'
import { mkdtempSync, rmdirSync, existsSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { once } from 'node:events'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { selectPackages } from './catalog.js'

// The native Engine receives only its installation, state and IPC settings.
export function nativeEngineEnvironment(env, ipc, publicKey, seconds=60) {
  const keys = ['HOME', 'PATH', 'TMPDIR', 'XDG_DATA_HOME', 'XDG_CONFIG_HOME', 'XDG_STATE_HOME',
    'XDG_CACHE_HOME', 'PARAMETRIC_ROBUST_INSTALL_ROOT']
  return {...Object.fromEntries(keys.filter(key => env[key] !== undefined).map(key => [key, env[key]])),
    ...(publicKey && seconds==='indefinite' && {PARAMETRIC_REVIEW_MODE:'indefinite'}),
    XDG_RUNTIME_DIR:ipc, PARAMETRIC_OPERATOR_VERIFY_KEY:publicKey ?? ''}
}

function recoveryGuidance(mode,reason) {
  let detail=''
  let procedure='See “Discontinuing unresolved work” in the release source guide docs/user/OFFLINE_LINUX_RUNTIME.md.'
  if(mode==='native'){
    const state=process.env.XDG_STATE_HOME || join(homedir(),'.local','state')
    let store
    try{
      store=createInvocationStateStore({stateDirectory:join(state,'parametric-platform','portable-engine','invocations'),requireExisting:true})
      const inspection=store.inspect()
      if(inspection.errors.length)detail='Store inspection reported '+inspection.errors.length+' error(s). '
      else {
        const held=blockingInvocations(inspection)
        if(held.length && held.every(record=>record.disposition==='retired')){
          detail='All held outcomes already have validated retirements. A module requiring historical continuity remains held. '
          procedure='Contact your trusted offline administrator and see docs/user/BETA4_RECOVERY.md in the release source.'
        }
      }
    }catch{detail='Read-only store inspection unavailable. '}
    finally{store?.close()}
  }
  return reason+'.\n'+detail+'Keep dispatch stopped and preserve the invocation store.\n'+procedure
}

export function engineControls(profiles) {
  let activeMode
  let reviewer
  let policyChannel
  let owned
  let runningStatus
  let lastStartupBlocker
  let stopRequested=false
  let connector
  const sessionPolicy=()=>runningStatus?.reviewPolicy && runningStatus?.sessionPolicy==='session-ask-block/v1'?policyChannel:undefined
  async function start([mode,...options],node) {
    if (owned) throw Error('Stop the owned Engine before changing selection')
    if(mode!=='native' || !node)throw Error('Select an official PNAP-admitted or locally trusted Node and use the native Engine.')
    if(options.length>1 || (options.length && options[0]!=='execute'))throw Error('Use 5 native or 5 execute.')
    const subject=requireNode(node)
    if(node.head && node.head.sha256!==subject.sha256)throw Error('Local trust changed. Select the edition again.')
    const execute=options[0]==='execute'
    const ids=[node.spec.application.identity,node.spec.agent.identity]
    const selection=selectPackages({applications:new Map([[ids[0],node.application]]),agents:new Map([[ids[1],node.agent]])},ids)
    const seconds=profiles.settings().seconds
    let operator
    if (execute) {
      if (!selection.application || !selection.assignment?.primary_agent || selection.assignment.secondary_agent) {
        throw Error('Select one application and one Primary for governed execution')
      }
      if (!process.stdin.isTTY || !process.stdout.isTTY) throw Error('Execution requires a trusted operator terminal')
      const {createReviewer} = await import('../launcher/review.js')
      operator = createReviewer({settings:()=>({...profiles.settings(),seconds}), send(frame) {
        if(owned!==child || !child.stdin?.writable || child.stdin.destroyed)throw Error('Operator channel unavailable')
        child.stdin.write(JSON.stringify(frame)+'\n')
      }})
    }
    const parent = process.env.XDG_RUNTIME_DIR
    if (!parent) throw Error('XDG_RUNTIME_DIR is required')
    const ipc = mkdtempSync(join(parent,'parametric-ipc-'))
    writeFileSync(join(ipc,'selected-node.json'),JSON.stringify({id:node.id,domain:node.domain,binding:node.binding,receipt:node.receipt}),{flag:'wx',mode:0o600})
    const catalog={format:1,applications:[],agents:[]}
    const config=join(ipc,'config','parametric-platform')
    mkdirSync(config,{recursive:true,mode:0o700})
    for(const entry of [selection.application,...selection.definitions].filter(Boolean)){
      catalog[entry.pkg.kind==='application'?'applications':'agents'].push({root:entry.root,descriptor:entry.descriptor})
    }
    writeFileSync(join(config,'engine.json'),JSON.stringify(catalog),{mode:0o600})
    const child=spawn(process.execPath,[fileURLToPath(new URL('./serve.js',import.meta.url)),...(node.domain==='local-operator'?['--local-edition',node.id,'--expected-head',subject.sha256]:ids)],{
      env:{...nativeEngineEnvironment(process.env,ipc,operator?.publicKey,seconds),
        XDG_CONFIG_HOME:join(ipc,'config'),PARAMETRIC_OPERATOR_CONFIG_HOME:process.env.XDG_CONFIG_HOME||join(homedir(),'.config')},
      stdio:[operator?'pipe':'ignore','pipe','pipe']})
    const policy=operator && createSessionPolicy({reviewer:operator,write(frame){
      if(owned!==child || sessionPolicy()!==policy || stopRequested || !child.stdin?.writable || child.stdin.destroyed)
        throw Error('Owned Engine policy channel unavailable.')
      child.stdin.write(JSON.stringify(frame)+'\n')
    }})
    policyChannel=policy
    activeMode=mode
    lastStartupBlocker=undefined
    stopRequested=false
    let recoveryReason
    createInterface({input:child.stderr}).on('line',line=>{
      if(!runningStatus){
        if(line.trim()==="code: 'INVOCATION_RECOVERY_REQUIRED'")recoveryReason='Invocation recovery required'
        if(line.trim()==="code: 'INVOCATION_JOURNAL_CORRUPT'")recoveryReason='Invocation journal integrity check failed'
      }
      console.error(line)
    })
    const lines = createInterface({ input: child.stdout })
    lines.once('close',()=>{policy?.close();operator?.close()})
    lines.on('line', async line => {
      if (line.startsWith('{')) {
        try {
          const message = JSON.parse(line)
          if (message.policyReply) {policy?.reply(message.policyReply);return}
          if (message.cancelReview) {operator?.cancel(message.cancelReview); return}
          if (message.cancelDispatch) return
          if (message.dispatch) {
            const id = message.dispatch.id
            const reply = payload => { if (child.stdin?.writable) child.stdin.write(JSON.stringify({backendReply:{id,...payload}})+'\n') }
            reply({error:true})
            return
          }
          if (message.review) {
            if (!runningStatus?.reviewPolicy) throw Error('Engine review protocol unconfirmed')
            operator?.display(message.review); return
          }
          if (message.composition) {
            if (operator) {
              try {
                const {inspectEngineSelection}=await import('../../areas/A-ai-orchestration/engine-selection.js')
                const actual=await inspectEngineSelection(ipc)
                if(node.domain==='local-operator' && (actual.securityAuthority!==node.domain || actual.securityReceipt!==node.receipt ||
                  actual.securityEdition!==node.id || actual.nativeReadiness!=='qualified' || actual.securityHead?.sha256!==subject.sha256 || actual.securityHead?.revision!==subject.revision))throw Error()
                const live=actual.reviewMode==='indefinite'
                if (!actual.executionEnabled || actual.moduleId!==message.module || live!==(seconds==='indefinite')) throw Error()
                message.reviewPolicy=live?'indefinite (v4)':('finite (v3), presenter '+seconds+'s')
              } catch {
                console.error('Unable to confirm the running Engine review protocol. Stopping this instance.')
                operator.close();child.kill('SIGTERM');return
              }
              if(owned!==child || child.exitCode!==null || child.killed)return
            }
            runningStatus = message
            console.log('Engine composition:',message.composition.ready?'ready':'starting','|',message.execution)
            return
          }
        } catch { console.error('Invalid Engine message'); return }
      }
      console.log(line)
    })
    reviewer = operator
    child.stdin?.on('error',() => { if (owned === child) {policy?.close();operator?.close();reviewer = undefined} })
    owned = child
    child.once('exit',()=>operator?.close())
    child.once('error',error=>{operator?.close();console.error(error.message)})
    child.once('close',async (code,signal)=>{
      operator?.close()
      if(!runningStatus?.composition?.ready && !stopRequested){
        const reason=recoveryReason?recoveryGuidance(mode,recoveryReason):'Engine exited before readiness ('+(code??signal)+'). Inspect logs for startup diagnostics.'
        lastStartupBlocker='Last '+mode+' Engine startup'+(node?' for '+node.id:'')+' failed. '+reason
      }
      policyChannel = undefined
      reviewer = undefined
      owned = undefined
      connector = undefined
      runningStatus = undefined
      console.log('Engine process exit',code ?? signal)
      try { rmSync(join(ipc,'config'),{recursive:true}); rmSync(join(ipc,'selected-node.json')); rmdirSync(ipc) } catch { console.error('Inspect retained IPC directory',ipc) }
    })
    console.log('Selected execution route: independent',mode,'Engine | approval:',execute?'signed request-bound Launcher presenter':'discovery only')
    connector = {command:process.execPath,
      args:[fileURLToPath(new URL('./connect.js',import.meta.url))],env:engineConnectorEnvironment(ipc)}
    console.log('MCP stdio connector:',JSON.stringify(connector))
  }
  async function stop() {
    if (!owned) return
    policyChannel?.close()
    reviewer?.close()
    const done = once(owned,'close')
    stopRequested=true
    owned.kill('SIGTERM')
    await done
  }
  function connection(copy=console.log,resolveHarness=true) {
    if (!connector && lastStartupBlocker){console.log(lastStartupBlocker);return true}
    if (!connector) return false
    const quote = value => "'" + value.replaceAll("'", "'\\''") + "'"
    console.log('MCP stdio connector:',JSON.stringify(connector))
    const {harness,profile}=profiles.settings()
    if(!profile){console.log('Select or create a provider profile using a.');return true}
    if(!runningStatus?.composition?.ready){console.log('Waiting for Engine readiness.');return true}
    const session=fileURLToPath(new URL('../../areas/A-ai-orchestration/'+harness+'/start-session.js',import.meta.url))
    if(!existsSync(session)){console.log('Install the selected '+harness+' integration.');return true}
    console.log('Independent '+activeMode+' Engine | '+(runningStatus.reviewPolicy??'discovery only')+' | '+harness+' profile '+profile)
    const argv=[process.execPath,session,connector.env.XDG_RUNTIME_DIR,profiles.path(profile)]
    if(resolveHarness)argv.push(...harnessExecutable(harness))
    copy(argv.map(quote).join(' '),argv)
    return true
  }
  function inspect(command) {
    if (!owned) return false
    if (!runningStatus) console.log('Waiting for Engine initialization.')
    else if (command === '2') {
      console.log('Selected module:',runningStatus.module ?? 'none',runningStatus.version ?? '')
      console.log('Backend:',runningStatus.backend,'| execution:',runningStatus.execution)
      if (runningStatus.requirements) console.log('Module requirements:',JSON.stringify(runningStatus.requirements))
    } else if (command === '3') {
      console.log('Loaded definitions:',runningStatus.definitions.join(', ') || 'none')
      console.log('Assignment:',JSON.stringify(runningStatus.assignment ?? null))
    } else console.log('Last Engine startup status:',JSON.stringify(runningStatus))
    return true
  }
  function review(){if(!reviewer)throw Error('No operator review channel');return reviewer.terminal()}
  return { policy:sessionPolicy,owns:()=>Boolean(owned),review,key:key=>reviewer?.key(key),start,stop,connection,inspect,
    status:()=>({lastStartupBlocker,engine:owned?(activeMode+' '+(runningStatus?.composition?.ready?'ready':'starting')):'stopped',
      module:runningStatus?.module,agent:runningStatus?.assignment?.primary_agent?.agent_id,
      pending:reviewer?.status(),sessionPolicy:Boolean(sessionPolicy()),reviewPolicy:runningStatus?.reviewPolicy,execution:runningStatus?.execution}) }
}
