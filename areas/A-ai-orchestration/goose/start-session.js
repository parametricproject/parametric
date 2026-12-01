import {harnessExecutable} from '../../../tools/launcher/harness-executable.js'
import {sessionNode} from '../../../tools/launcher/installed-nodes.js'
// Dedicated Goose session. Only the selected inference declaration crosses into its provider config.
import {mkdirSync,mkdtempSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
import {spawnSync,execFileSync} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import {engineConnectorEnvironment,inspectEngineSelection} from '../engine-selection.js'
import {readInference} from '../opencode/provider-declaration.js'

async function start(){
  const [ipc,profile,...extra]=process.argv.slice(2)
  if(!ipc||!profile||![0,2].includes(extra.length))throw Error('Use the Goose connection command from the Launcher')
  const declaration=readInference(profile)
  const [provider,alias]=declaration.model.split('/')
  const p=declaration.provider[provider], m=p.models[alias]
  const connector=fileURLToPath(new URL('../../../tools/engine/connect.js',import.meta.url))
  const node=sessionNode(ipc)
  try {
    const s=await inspectEngineSelection(ipc)
    if(s.primary?.agent_id!==(node?.agent.pkg.id??'designer')||s.primary.definition_version!==(node?.agent.pkg.version??'r1')||(node&&s.moduleId!==node.application.pkg.id))throw Error()
  } catch {throw Error('Independent Engine unavailable or Designer assignment incompatible')}
  const root=mkdtempSync(join(process.env.XDG_RUNTIME_DIR,'parametric-goose-'))
  const dir=join(root,'config','custom_providers')
  mkdirSync(dir,{recursive:true,mode:0o700})
  const name='custom_parametric'
  const auth=p.options.apiKey?.slice(5,-1)
  const env={PATH:process.env.PATH,HOME:root,XDG_CONFIG_HOME:join(root,'xdg'),XDG_DATA_HOME:join(root,'data'),XDG_STATE_HOME:join(root,'state'),XDG_CACHE_HOME:join(root,'cache'),
    XDG_RUNTIME_DIR:root,GOOSE_PATH_ROOT:root,GOOSE_PROVIDER:name,GOOSE_MODEL:m.id||alias,
    GOOSE_CONTEXT_LIMIT:String(m.limit.context),GOOSE_MAX_TOKENS:String(m.limit.output),GOOSE_DISABLE_SESSION_NAMING:'1',GOOSE_TELEMETRY_ENABLED:'false'}
  if(auth){if(!process.env[auth])throw Error('Selected provider authentication reference unavailable');env[auth]=process.env[auth]}
  const configuration={name,display_name:provider,engine:'openai',base_url:p.options.baseURL.replace(/\/$/,'')+'/chat/completions',
    requires_auth:Boolean(auth),...(auth&&{api_key_env:auth}),dynamic_models:false,
    models:[{name:env.GOOSE_MODEL,context_limit:m.limit.context,supports_vision:m.modalities.input.includes('image')}]}
  writeFileSync(join(dir,name+'.json'),JSON.stringify(configuration),{flag:'wx',mode:0o600})
  const instructions=node?[node.primary.definition.behavior.instructions,node.primary.instructions,node.primary.knowledge].filter(Boolean).join('\n\n'):execFileSync(process.execPath,[fileURLToPath(new URL('./designer-context.js',import.meta.url))],{encoding:'utf8',env})
  const quote=s=>"'"+s.replaceAll("'","'\\''")+"'"
  const locations=Object.entries(engineConnectorEnvironment(ipc)).map(([name,value])=>name+'='+value)
  const extension='parametric:'+['/usr/bin/env','-i',...locations,process.execPath,connector].map(quote).join(' ')
  const child=spawnSync(harnessExecutable('goose',...extra)[0],['session','--no-profile','--with-extension',extension,'--system',instructions],{env,cwd:root,stdio:'inherit'})
  if(child.error)throw Error('Cannot start the selected Goose executable or its interpreter')
  process.exitCode=child.status??1
}
start().catch(e=>{console.error(e.code??e.message);process.exitCode=1})
