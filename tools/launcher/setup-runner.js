import {fork} from 'node:child_process'
import {realpathSync,statSync} from 'node:fs'
import {dirname,isAbsolute,join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {acquireComponentOwner,assertCurrentComponent,componentOwnerPresent} from '../engine/component-gate.js'
import {instanceDirectory} from '../engine/state.js'

function directoryIssue(path){
  if(!isAbsolute(path))return 'Use an absolute executable directory.'
  try{
    for(let dir=realpathSync(path);;dir=dirname(dir)){
      const st=statSync(dir)
      const label=dir.replace(/[\p{Cc}\p{Cf}\u2028\u2029]/gu,'?').slice(-240)
      if(!st.isDirectory())return 'Expected a directory at '+label
      if(![0,process.getuid()].includes(st.uid))return 'Use a root- or operator-owned directory. Check '+label
      if(st.mode&0o022)return 'Remove group/other write permission on '+label
      if(dir===dirname(dir))return
    }
  }catch{return 'Use an accessible executable directory.'}
}
export function dependencyHint(name){
  for(const dir of (process.env.PATH??'').split(':').filter(isAbsolute)){
    try{
      if(statSync(join(dir,name)).isFile()){
        const issue=directoryIssue(dir)
        if(issue)return issue
      }
    }catch{}
  }
  return 'Install '+name+' in an executable directory trusted by your account.'
}
export function setupEnvironment(env,desktop=false){
  const keys=['HOME','XDG_CONFIG_HOME','XDG_DATA_HOME','XDG_STATE_HOME','XDG_CACHE_HOME','XDG_RUNTIME_DIR','TMPDIR',
    'LANG','LC_ALL','PARAMETRIC_ROBUST_INSTALL_ROOT','PARAMETRIC_ROBUST_LEGACY_CHECKOUT']
  if(desktop)keys.push('DISPLAY','XAUTHORITY','WAYLAND_DISPLAY','DBUS_SESSION_BUS_ADDRESS','XDG_SESSION_TYPE','XDG_CURRENT_DESKTOP')
  const result=Object.fromEntries(keys.filter(k=>env[k]!==undefined).map(k=>[k,env[k]]))
  result.PATH=(env.PATH??'/usr/bin:/bin').split(':').filter(dir=>!directoryIssue(dir)).map(path=>realpathSync(path)).join(':') || '/dev/null'
  return result
}

const installationRoot=fileURLToPath(new URL('../../',import.meta.url)).replace(/\/$/,'')

export function requireStopped(){
  const instance=instanceDirectory()
  assertCurrentComponent(instance,installationRoot)
  if(componentOwnerPresent(instance))throw Error('Stop the Engine before changing setup. An existing ownership lock requires operator review.')
}
export async function whileStopped(action){
  const owner=acquireComponentOwner(instanceDirectory(),{root:installationRoot,role:'setup'})
  try{return await action()}
  finally{owner.close()}
}

// The helper and its children get a separate process group. Native launches detach explicitly.
function invoke(node,action,values,expected,signal){
  signal.throwIfAborted()
  return new Promise((resolve,reject)=>{
    const worker=fork(new URL('./setup-worker.js',import.meta.url),[],{execArgv:[],detached:true,
      env:setupEnvironment(process.env,action==='start'),stdio:['ignore','ignore','ignore','ipc']})
    let reply,interrupted,grace
    const kill=sig=>{if(worker.pid)try{process.kill(-worker.pid,sig)}catch(e){if(e.code!=='ESRCH')throw e}}
    const cancel=()=>{
      if(interrupted)return
      interrupted=true
      kill('SIGTERM')
      grace=new Promise(done=>setTimeout(()=>{kill('SIGKILL');done()},500))
    }
    const timer=setTimeout(cancel,action==='enroll'?300000:45000)
    signal.addEventListener('abort',cancel,{once:true})
    worker.on('message',message=>{reply=message})
    worker.on('error',()=>{reply=undefined})
    worker.once('close',async(code,endedBy)=>{
      clearTimeout(timer)
      signal.removeEventListener('abort',cancel)
      if(interrupted){
        await grace
        reject(Error(['enroll','start'].includes(action)
          ?'Setup interrupted. Changes may be incomplete. Inspect with 2 before deciding whether to continue.'
          :'Check interrupted. Use 2 to inspect again.'))
      }else if(code===0 && !endedBy && reply?.result)resolve(reply.result)
      else reject(Error(reply?.reason??'Setup helper stopped without a result. Inspect with 2 and check the reviewed Node installation.'))
    })
    worker.send({id:node.id,binding:node.binding,domain:node.domain,receipt:node.receipt,head:node.head,action,values,expected},error=>{if(error)cancel()})
  })
}
export function runSetup(node,action,values,expected,signal){
  return invoke(node,action,values,expected,signal)
}
