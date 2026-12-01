import {chmodSync,mkdirSync,mkdtempSync,realpathSync,statSync,writeFileSync} from 'node:fs'
import {homedir} from 'node:os'
import {isAbsolute,join} from 'node:path'

const types=new Set(['launcher','stage','connection','application','maintenance','engine'])
const details={
  opened:'Launcher opened.', prepared:'Verified preparation completed. Review component inventory.',
  activated:'Component selection changed. Reopen the stable Launcher.',
  blocked:'Operation blocked. Inspect the current action or maintenance status.',
  cancelled:'Operation cancelled. Check current state before retrying.',
  ready:'Provider reachable and selected model listed.',
  unverified:'Provider model-list support unavailable. Model readiness is uncertain.',
  authentication:'Provider authentication needs attention. Check the selected Area A key.',
  endpoint:'Provider endpoint needs attention. Check the Area A URL and service.',
  model:'Selected model missing. Check the Area A model ID.',
  unreachable:'Provider unreachable. Check its endpoint and service.',
  refused:'Provider refused the connection. Check whether the inference service is running.',
  timeout:'Provider readiness timed out. Check the inference service.',
  selected:'Application setup required. Use 2 setup.',
  configured:'Application setup plan ready for review.',
  enrolled:'Application enrolled. Use 2 live to check readiness.',
  running:'Native application running. Use 2 live to check identity.',
  qualified:'Application qualification passed.',
  checked:'Review current maintenance status before continuing.',
  stopped:'Engine stop requested.',
  requested:'Operator requested the action.',
}
export function diagnosticBuffer(){
  const events=[]
  return {
    record(type,state){
      if(!types.has(type) || !Object.hasOwn(details,state))return
      events.push({time:new Date().toISOString(),type,state,detail:details[state]})
      if(events.length>80)events.shift()
    },
    render(){return events.map(event=>event.time+' · '+event.type+' · '+event.detail).join('\n')},
    export(){
      const parent=process.env.XDG_STATE_HOME||join(homedir(),'.local','state')
      if(!isAbsolute(parent))throw Error('Diagnostics require an absolute XDG state path.')
      const directory=join(parent,'parametric-platform','diagnostics')
      mkdirSync(directory,{recursive:true,mode:0o700})
      const stat=statSync(directory)
      if(realpathSync(directory)!==directory || stat.uid!==process.getuid() || stat.mode&0o077)
        throw Error('Diagnostics require a private state directory.')
      const exportDir=mkdtempSync(join(directory,'launcher-'))
      chmodSync(exportDir,0o700)
      const file=join(exportDir,'events.json')
      writeFileSync(file,JSON.stringify({version:1,events},null,2)+'\n',{mode:0o600,flag:'wx'})
      return file
    },
  }
}
