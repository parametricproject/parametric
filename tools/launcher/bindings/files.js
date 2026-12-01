import {openSync,closeSync,readSync,accessSync,constants,createReadStream,lstatSync,realpathSync,statSync} from 'node:fs'
import {createHash} from 'node:crypto'
import {dirname,isAbsolute,join,normalize} from 'node:path'
import {spawn,spawnSync} from 'node:child_process'

export const blocked=(detail,next)=>({state:'blocked',detail,next})
export const entry=path=>lstatSync(path,{throwIfNoEntry:false})
function pathIssue(path){
  if(!isAbsolute(path) || path!==normalize(path) || /[\p{Cc}\p{Cf}]/u.test(path))return 'Choose an absolute, normalized path without control characters.'
  for(let p=path;;p=dirname(p)){
    const st=entry(p)
    const label=p.slice(-240)
    if(st?.isSymbolicLink())return 'Select the canonical path. Check '+label
    if(st && ![0,process.getuid()].includes(st.uid))return 'Use a root- or operator-owned path. Check '+label
    if(st && st.mode&0o022 && !(p!==path && st.isDirectory() && st.uid===0 && st.mode&0o1000))
      return 'Remove group/other write permission on '+label
    if(p===dirname(p))return
  }
}
export const safePath=path=>!pathIssue(path)
export function executable(path){
  try{
    const target=realpathSync(path)
    accessSync(target,constants.X_OK)
    return safePath(target) && statSync(target).isFile()?target:undefined
  }catch{return undefined}
}
// Explain the existing AppImage path checks before computing its reviewed digest.
export function applicationIssue(path){
  if(!isAbsolute(path) || /[\p{Cc}\p{Cf}]/u.test(path))return 'Select an absolute executable path without control characters.'
  let target
  try{target=realpathSync(path)}catch{return 'Executable missing or inaccessible. Check the selected path and its parents.'}
  const issue=pathIssue(target)
  if(issue)return issue
  if(!executable(path))return 'Select a regular file with execute permission for your account.'
  let fd
  try{fd=openSync(target,'r')}catch{return 'Grant your account read access to the selected executable.'}
  try{
    const header=Buffer.alloc(4)
    readSync(fd,header,0,4,0)
    if(!header.equals(Buffer.from([127,69,76,70])))return 'Invalid executable format. Select the Linux x86-64 AppImage.'
  }finally{closeSync(fd)}
}
export function command(name){
  return process.env.PATH.split(':').filter(isAbsolute).map(dir=>executable(join(dir,name))).find(Boolean)
}
export async function sha(path){
  const hash=createHash('sha256')
  for await(const chunk of createReadStream(path))hash.update(chunk)
  return hash.digest('hex')
}
export function helper(exe,args){
  return Boolean(exe) && spawnSync(exe,args,{stdio:'ignore',timeout:240000}).status===0
}
export function setupPythonAvailable(){
  return helper(command('python3'),['-I','-B','-c','import sys; sys.exit(sys.version_info < (3, 11))'])
}
export function startNative(exe,args,env){
  return new Promise(resolve=>{
    const child=spawn(exe,args,{stdio:'ignore',env,detached:true})
    child.once('error',()=>resolve(false))
    child.once('spawn',()=>{
      const timer=setTimeout(()=>{child.unref();resolve(true)},500)
      child.once('exit',code=>{clearTimeout(timer);resolve(code===0)})
    })
  })
}
