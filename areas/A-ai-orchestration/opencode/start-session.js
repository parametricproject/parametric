import {engineConnectorEnvironment} from '../engine-selection.js'
import {harnessExecutable} from '../../../tools/launcher/harness-executable.js'
// Only the trusted operator invokes this installed client entry point.
import {existsSync,mkdirSync,mkdtempSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {spawnSync} from 'node:child_process'
import {readInference,checkClientSources,checkLocalContext} from './provider-declaration.js'
import {createGovernedModelingOpenCodeConfig} from '../../../tools/configure-opencode-parametric.js'
import {connectDiscoveryEngine} from './engine-client.js'

async function main(){
  const [ipc,path,...rest]=process.argv.slice(2)
  if(!ipc||!path||![0,2].includes(rest.length)) throw Error('Usage: node start-session.js ENGINE_IPC INFERENCE_JSON')
  const declaration=readInference(path)
  if(ipc==='--check-context'){console.log('Reported per-slot context:',await checkLocalContext(declaration));return}
  // Keep user/client overrides and unrelated user extensions out of the governed session.
  const root=mkdtempSync(join(process.env.XDG_RUNTIME_DIR,'parametric-client-'))
  const project=join(root,'project')
  mkdirSync(join(project,'.git'),{recursive:true,mode:0o700})
  mkdirSync(join(project,'.opencode/plugins'),{recursive:true,mode:0o700})

  const snapshot=join(root,'inference.json')
  writeFileSync(snapshot,JSON.stringify(declaration),{flag:'wx',mode:0o600})
  process.env.PARAMETRIC_ENGINE_IPC=ipc
  process.env.PARAMETRIC_INFERENCE_FILE=snapshot
  const config=createGovernedModelingOpenCodeConfig(undefined,{independent:true})
  const provider=Object.values(declaration.provider)[0], model=Object.values(provider.models)[0]
  const locations=engineConnectorEnvironment(ipc)
  const env={PATH:process.env.PATH,HOME:root,XDG_CONFIG_HOME:join(root,'config'),XDG_RUNTIME_DIR:root,
    XDG_DATA_HOME:join(root,'data'),XDG_STATE_HOME:join(root,'state'),XDG_CACHE_HOME:join(root,'cache'),
    OPENCODE_DISABLE_AUTOUPDATE:'1',OPENCODE_DISABLE_MODELS_FETCH:'1',OPENCODE_CONFIG_CONTENT:JSON.stringify(config),
    PARAMETRIC_ENGINE_DATA_HOME:locations.XDG_DATA_HOME,PARAMETRIC_ENGINE_STATE_HOME:locations.XDG_STATE_HOME,
    PARAMETRIC_INFERENCE_FILE:snapshot,PARAMETRIC_OPENCODE_PROFILE:'portable-engine',PARAMETRIC_ENGINE_IPC:ipc}
  if (process.env.TERM) env.TERM=process.env.TERM
  if(provider.options.apiKey){
    const key=provider.options.apiKey.slice(5,-1)
    if(!process.env[key]) throw Error('Provider authentication environment variable is missing')
    env[key]=process.env[key]
  }
  // A system-wide managed config is outside the dedicated client configuration boundary.
  if (existsSync('/etc/opencode')) throw Error('Review managed OpenCode configuration before starting an isolated governed session')
  const [target,identity]=harnessExecutable('opencode',...rest)
  const audit=spawnSync(target,['debug','config','--standalone'],{cwd:project,env,encoding:'utf8',timeout:20000,maxBuffer:1024*1024})
  if(audit.error?.code==='ETIMEDOUT')throw Error('OpenCode configuration preflight timed out after 20 seconds.')
  if(audit.error)throw Error('Cannot execute the selected OpenCode binary or its interpreter ('+audit.error.code+').')
  if(audit.status!==0)throw Error('OpenCode configuration preflight exited '+(audit.status??audit.signal)+'. Check the installed CLI version.')
  let sources
  try {sources=JSON.parse(audit.stdout)} catch {throw Error('OpenCode preflight returned invalid configuration JSON. Check the installed CLI version.')}
  const allowed=new Set([join(env.XDG_CONFIG_HOME,'opencode'),join(project,'.opencode')])
  checkClientSources(sources,allowed,config)
  writeFileSync(join(project,'.opencode/plugins/parametric-cordis.js'),'export {default} from '+JSON.stringify(new URL('../../../.opencode/plugins/parametric-cordis.js',import.meta.url).href),{flag:'wx',mode:0o600})
  try {const policy=await connectDiscoveryEngine(ipc);await policy.close()} catch {throw Error('Independent Engine unavailable or assignment incompatible. Start the selected Engine and use its current option 1 command.')}
  console.log('Independent Engine |',config.default_agent,'| request-bound execution approval in Launcher | model',declaration.model,
    '| context',model.limit.context,'| output',model.limit.output,'| input',model.modalities.input.join(','))
  const result=spawnSync(harnessExecutable('opencode',target,identity)[0],['--standalone'],{cwd:project,env,stdio:'inherit'})
  if(result.error) throw Error('Cannot start the selected OpenCode executable or its interpreter')
  process.exitCode=result.status??1
}
main().catch(error=>{console.error(error.code??error.message);process.exitCode=1})
