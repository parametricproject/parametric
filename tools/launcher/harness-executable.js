import {accessSync,constants,closeSync,openSync,readSync,lstatSync,realpathSync,statSync} from 'node:fs'
import {dirname,isAbsolute,join} from 'node:path'

function trusted(path, directory){
  const st=statSync(path,{bigint:true})
  const label=path.replace(/[\p{Cc}\p{Cf}]/gu,'?').slice(-240)
  if(directory?!st.isDirectory():!st.isFile())throw Error('Expected '+(directory?'directory':'regular executable')+' at '+label)
  if(st.uid!==0n && st.uid!==BigInt(process.getuid()))throw Error('Use a root- or operator-owned path. Check '+label)
  if(st.mode&0o022n)throw Error('Remove group/other write permission on '+label)
  return st
}
function parents(path){
  for(let dir=dirname(path);;dir=dirname(dir)){
    trusted(dir,true)
    if(dir===dirname(dir))return
  }
}
export function harnessExecutable(name,path,identity){
  if(!path){
    path=(process.env.PATH??'').split(':').filter(isAbsolute).map(dir=>join(dir,name)).find(p=>lstatSync(p,{throwIfNoEntry:false}))
    if(!path)throw Error(name+' executable absent from PATH. Install '+name+' independently in a trusted executable directory, add it to your login PATH, reopen the Launcher and retry 1 open or 1 copy.')
  }
  if(!isAbsolute(path))throw Error('Select an absolute harness executable.')
  if(/[\p{Cc}\p{Cf}\u2028\u2029]/u.test(path))throw Error('Select a harness path without control characters.')
  parents(path)
  let target
  try{target=realpathSync(path)}catch{throw Error(name+' executable missing. Repair the selected client installation.')}
  if(/[\p{Cc}\p{Cf}\u2028\u2029]/u.test(target))throw Error('Select a harness target without control characters.')
  parents(target)
  const st=trusted(target,false)
  try{accessSync(target,constants.X_OK)}catch{throw Error('Enable execute permission on the selected '+name+' executable.')}
  const fd=openSync(target,'r')
  try{
    const header=Buffer.alloc(4)
    readSync(fd,header,0,4,0)
    if(!header.equals(Buffer.from([127,69,76,70])) && header.toString('ascii',0,2)!=='#!')
      throw Error('Unsupported '+name+' executable format. Install a Linux binary or a script with an interpreter directive.')
  }finally{closeSync(fd)}
  const token=[st.dev,st.ino,st.size,st.ctimeNs].join('-')
  if(identity!==undefined && token!==identity)throw Error('Selected '+name+' executable changed. Reconnect from the Launcher.')
  return [target,token]
}
