import {existsSync,lstatSync,mkdirSync,readFileSync,readdirSync,renameSync,rmSync,writeFileSync} from 'node:fs'
import {dirname,isAbsolute,join,resolve} from 'node:path'
import {randomUUID} from 'node:crypto'
import {homedir} from 'node:os'
import {harnessExecutable} from './harness-executable.js'
import {readInference,validateInference} from '../../areas/A-ai-orchestration/opencode/provider-declaration.js'

const defaults={harness:'opencode',profile:null,seconds:60,presenter:'desktop'}
const validName=s=>typeof s==='string' && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/.test(s)
export function harnesses(){
  return ['opencode','goose'].map(id=>{
    try{return {id,executable:harnessExecutable(id)[0]}}
    catch(error){return {id,issue:error.message}}
  })
}
function secureDir(path,create){
  const parent=dirname(path)
  if(parent!==path) secureDir(parent,create)
  if(!existsSync(path)&&create)mkdirSync(path,{mode:0o700})
  const stat=lstatSync(path)
  if(!stat.isDirectory()||![0,process.getuid()].includes(stat.uid)||((stat.mode&0o022)&&!(stat.uid===0 && stat.mode&0o1000)))
    throw Error('Unsafe operator configuration directory')
}
export function operatorProfiles(config=process.env.XDG_CONFIG_HOME||join(homedir(),'.config')){
  if(!isAbsolute(config))throw Error('Absolute configuration directory required')
  const dir=resolve(config,'parametric-platform','launcher')
  const settingsPath=join(dir,'settings.json')
  function ready(){
    secureDir(dir,true)
    const st=lstatSync(dir)
    if(st.uid!==process.getuid()||(st.mode&0o077))throw Error('Launcher configuration requires private ownership and mode 0700')
  }
  function nodeSelection(id){
    const file=join(dir,'selected-node')
    if(id===undefined){
      const st=lstatSync(file,{throwIfNoEntry:false})
      if(!st)return
      ready()
      if(!st.isFile() || st.uid!==process.getuid() || st.mode&0o077 || st.size>256)
        throw Error('Unsafe saved Node selection')
      const selected=readFileSync(file,'utf8')
      if(!/^[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+$/.test(selected))throw Error('Invalid saved Node selection')
      return selected
    }
    if(!/^[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+$/.test(id) || id.length>256)throw Error('Invalid Node selection')
    ready()
    const temp=join(dir,randomUUID())
    try{writeFileSync(temp,id,{mode:0o600,flag:'wx'});renameSync(temp,file)}
    finally{rmSync(temp,{force:true})}
  }
  function path(name){
    if(!validName(name))throw Error('Choose a profile name of 1–48 letters, digits, hyphens or underscores')
    return join(dir,'profile-'+name+'.json')
  }
  function validate(s){
    if(!['goose','opencode'].includes(s.harness)||!(s.profile===null||validName(s.profile))||
       ![15,30,60,'indefinite'].includes(s.seconds)||!['desktop','terminal'].includes(s.presenter))throw Error('Invalid operator settings')
    return s
  }
  function settings(){
    if(!existsSync(settingsPath))return {...defaults}
    ready()
    const st=lstatSync(settingsPath)
    if(!st.isFile()||st.uid!==process.getuid()||(st.mode&0o077)||st.size>2048)throw Error('Unsafe operator settings')
    try{return validate(JSON.parse(readFileSync(settingsPath,'utf8')))}catch{throw Error('Invalid operator settings')}
  }
  function save(change){
    ready()
    const next=validate({...settings(),...change})
    const tmp=join(dir,randomUUID())
    try{writeFileSync(tmp,JSON.stringify(next),{flag:'wx',mode:0o600});renameSync(tmp,settingsPath)}
    finally{rmSync(tmp,{force:true})}
    return next
  }
  function add(name,declaration,harness){
    const output=path(name)
    validateInference(declaration)
    validate({...defaults,harness,profile:name})
    ready()
    writeFileSync(output,JSON.stringify(declaration,null,2)+'\n',{flag:'wx',mode:0o600})
    return save({profile:name,harness})
  }
  function inspect(name){
    const file=path(name)
    const revision=()=>{
      const stat=lstatSync(file,{bigint:true,throwIfNoEntry:false})
      if(!stat)throw Error('Profile unavailable. Use a to list saved profiles.')
      return [stat.dev,stat.ino,stat.ctimeNs].join('-')
    }
    const before=revision()
    const declaration=readInference(file)
    if(before!==revision())throw Error('Profile changed during inspection. Review again.')
    return {declaration,revision:before}
  }
  function requireRevision(name,expected){
    if(inspect(name).revision!==expected)throw Error('Profile changed. Open its current details and review again.')
  }
  function edit(name,expected,declaration){
    validateInference(declaration)
    ready()
    requireRevision(name,expected)
    const temp=join(dir,randomUUID())
    try{
      writeFileSync(temp,JSON.stringify(declaration,null,2)+'\n',{mode:0o600,flag:'wx'})
      renameSync(temp,path(name))
    }finally{rmSync(temp,{force:true})}
    return settings()
  }
  function remove(name,expected){
    ready()
    requireRevision(name,expected)
    const current=settings()
    // Clearing selection first also leaves an interrupted delete safe to resume.
    if(current.profile===name)save({profile:null})
    rmSync(path(name))
    return settings()
  }
  return {settings,save,add,path,nodeSelection,inspect,edit,remove, names:()=>{if(!existsSync(dir))return [];ready();return readdirSync(dir).filter(f=>/^profile-[A-Za-z0-9_-]+\.json$/.test(f)).map(f=>f.slice(8,-5))},
    select(name,harness){readInference(path(name));return save({profile:name,harness})},
    import(name,source,harness){return add(name,readInference(source),harness)},
  }
}
export function declaration([provider,endpoint,model,alias,context,output,input,auth]){
  if(!['text','vision'].includes(input))throw Error('Choose text or vision')
  return validateInference({model:provider+'/'+model,provider:{[provider]:{npm:'@ai-sdk/openai-compatible',
    options:{baseURL:endpoint,...(auth && auth!=='-' && {apiKey:'{env:'+auth+'}'})},
    models:{[model]:{id:alias||model,limit:{context:Number(context),output:Number(output)},
      modalities:{input:input==='vision'?['text','image']:['text'],output:['text']}}}}}})
}
