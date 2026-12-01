import {spawn} from 'node:child_process'
import {fileURLToPath} from 'node:url'
const helper = fileURLToPath(new URL('./runtime.py',import.meta.url))
export const environment = ()=>Object.fromEntries(['HOME','XDG_DATA_HOME','XDG_STATE_HOME','DISPLAY','WAYLAND_DISPLAY','XDG_RUNTIME_DIR','XAUTHORITY','DBUS_SESSION_BUS_ADDRESS']
  .filter(k=>process.env[k]).map(k=>[k,process.env[k]]))
export function run(action,args=[],input){
  return new Promise((resolve,reject)=>{
    const child=spawn('/usr/bin/python3',['-I','-B',helper,action,...args],{env:environment(),stdio:['pipe','pipe','pipe']})
    const timer=setTimeout(()=>child.kill(),action==='enroll'?240000:32000)
    let output='',error=''
    child.stdout.on('data',s=>{output+=s;if(output.length>131072)child.kill()})
    child.stderr.on('data',s=>{error=(error+s).slice(-1024)})
    child.stdin.on('error',()=>{})
    child.stdin.end(input===undefined?'':JSON.stringify(input))
    child.on('error',reject)
    child.on('close',code=>{
      clearTimeout(timer)
      if(code===0)resolve(output.trim())
      else reject(Error(error.trim().split('\n').at(-1)?.slice(0,180)||'KiCad worker terminated'))
    })
  })
}
