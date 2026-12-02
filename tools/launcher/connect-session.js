import {nodeReader,requireNode} from './official-admission.js'
import {join} from 'node:path'
import {spawn} from 'node:child_process'
import {createHash} from 'node:crypto'
import {lstatSync} from 'node:fs'
import {fileURLToPath} from 'node:url'
import {readInference} from '../../areas/A-ai-orchestration/opencode/provider-declaration.js'
import {inspectEngineSelection} from '../../areas/A-ai-orchestration/engine-selection.js'
import {assertCurrentComponents} from './components.js'
import {harnessExecutable} from './harness-executable.js'
import {inferenceReadiness} from './inference-readiness.js'
import {installation,installedNodes,sessionNode} from './installed-nodes.js'
import {operatorProfiles} from './profiles.js'

export function checkedConnection(argv,node){
  const [executable,adapter,ipc,profile,harness,identity]=argv
  return [executable,fileURLToPath(new URL('./connect-session.js',import.meta.url)),ipc,profile,
    adapter,harness,identity,profileDigest(profile),node?.id??'-',node?.binding??'-']
}

function profileDigest(path){
  return createHash('sha256').update(JSON.stringify(readInference(path))).digest('hex')
}

async function main(){
  const [ipc,profile,adapter,harness,targetIdentity,digest,nodeId,binding,...extra]=process.argv.slice(2)
  const profiles=operatorProfiles()
  const unavailable=()=>Error('Engine session unavailable or stale. Use option 1 in the running Launcher for a fresh command.')
  let expectedHead
  function selected(){
    assertCurrentComponents(installation)
    const current=profiles.settings()
    const expected=fileURLToPath(new URL('../../areas/A-ai-orchestration/'+current.harness+'/start-session.js',import.meta.url))
    if(!current.profile || profile!==profiles.path(current.profile) || adapter!==expected || extra.length || profileDigest(profile)!==digest)
      throw Error('Area A selection changed. Return to the Launcher for a fresh connection command.')
    let node
    try{
      if(!lstatSync(ipc).isDirectory())throw unavailable()
      node=sessionNode(ipc)
    }catch{throw unavailable()}
    if(!node)throw unavailable()
    const saved=profiles.nodeSelection()
    if((node?.id??'-')!==nodeId || (node?.binding??'-')!==binding ||
      (saved && saved!==node?.id && node && installedNodes().has(saved)))
      throw Error('Application selection changed. Return to the Launcher and reconnect.')
    if(node){
      const reader=nodeReader(node)
      requireNode(node,reader)
      const stamp=reader.check({edition:node.id,action:'connect',caller:fileURLToPath(import.meta.url)},expectedHead)
      expectedHead={revision:stamp.revision,sha256:stamp.sha256}
      reader.check({edition:node.id,action:'connect',caller:join(node.application.root,node.application.descriptor)},expectedHead)
    }
    harnessExecutable(current.harness,harness,targetIdentity)
    return node
  }
  const node=selected()
  const ready=await inferenceReadiness(profile)
  console.log(ready.detail)
  if(!['ready','unverified'].includes(ready.state)){process.exitCode=1;return}
  const selection=await inspectEngineSelection(ipc).catch(()=>{throw unavailable()})
  if(node && (selection.moduleId!==node.application.pkg.id || selection.primary?.agent_id!==node.agent.pkg.id ||
      selection.primary?.definition_version!==node.agent.pkg.version))
    throw Error('Engine selection changed. Start the selected Engine and reconnect.')
  if(!selection.executionEnabled)console.log('Discovery session. Governed execution needs 5 execute.')
  if(selection.executionEnabled){
    if(node?.domain==='local-operator' && (selection.securityAuthority!==node.domain || selection.securityReceipt!==node.receipt))
      throw Error('The owning Engine could not confirm local trust for this receipt. Reconnect from the Launcher.')
    if(!node || selection.nativeReadiness!=='qualified' || selection.securityEdition!==node.id ||
      selection.securityHead?.revision!==expectedHead.revision || selection.securityHead?.sha256!==expectedHead.sha256)
      throw Error('The owning Engine could not confirm current native readiness. Inspect the selected Node and reconnect.')
  }
  selected()
  const child=spawn(process.execPath,[adapter,ipc,profile,harness,targetIdentity],{stdio:'inherit'})
  child.once('error',()=>{console.error('Could not start the selected client integration.');process.exitCode=1})
  child.once('exit',code=>{process.exitCode=code??1})
}

if(process.argv[1]===fileURLToPath(import.meta.url)){
  main().catch(error=>{console.error(error.message);process.exitCode=1})
}
