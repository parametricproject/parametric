import {accessSync,constants} from 'node:fs'
import {spawn} from 'node:child_process'
import {readInference} from '../../areas/A-ai-orchestration/opencode/provider-declaration.js'
import {setupEnvironment} from './setup-runner.js'

export function desktopTerminal(env=process.env,available=path=>{
  try{accessSync(path,constants.X_OK);return true}catch{return false}
}){
  if(!env.DISPLAY && !env.WAYLAND_DISPLAY)return
  const candidates=[['/usr/bin/xdg-terminal-exec','--']]
  if(env.WAYLAND_DISPLAY)candidates.push(['/usr/bin/foot','--'])
  if(env.DISPLAY)candidates.push(['/usr/bin/xterm','-e'])
  return candidates.find(([path])=>available(path))
}
export function openClient(argv){
  const terminal=desktopTerminal()
  if(!terminal)throw Error('No supported desktop terminal here. Use 1 copy in another terminal.')
  const declaration=readInference(argv[3])
  const auth=Object.values(declaration.provider)[0].options.apiKey?.slice(5,-1)
  const env=setupEnvironment(process.env,true)
  if(auth){
    if(!process.env[auth])throw Error('Set the selected provider authentication variable in the launching terminal, then reconnect.')
    env[auth]=process.env[auth]
  }
  const [exe,...options]=terminal
  const child=spawn(exe,[...options,...argv],{env,detached:true,stdio:'ignore'})
  child.on('error',()=>console.error('Desktop terminal unavailable. Use 1 copy.'))
  child.once('exit',code=>{if(code)console.error('Client terminal exited unsuccessfully. Use 1 copy to inspect the harness in a terminal.')})
  child.unref()
  console.log('Requested the selected client terminal. Review governed requests in the Launcher. Use 1 copy for diagnostics.')
}
