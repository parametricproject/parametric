// Offline coordinator. EOF without an explicit completion retains the owner record.
import {join} from 'node:path'
import {createInterface} from 'node:readline'
import {admissionRefusal,openAdmission} from './component-admission.js'
import {instanceDirectory} from './state.js'
import {acquireComponentOwner,establishProvenance,outerMaintenance,components,componentSelection,installationAuthority} from './component-gate.js'

const [mode,action,expected,...extra]=process.argv.slice(2)
// Never echo packet fields, paths or untrusted exceptions on this private RPC.
function pendingResult(generation,revision,fields){
  const refused=code=>({state:'refused',code,effect:'indeterminate',head:null})
  const pin=/^[0-9a-f]{64}$/
  const [basePin,statusPin,signaturePin]=fields
  if(fields.length!==3 || ![generation,statusPin,signaturePin].every(x=>typeof x==='string' && pin.test(x)))return refused('ADMISSION_INVALID')
  let base=null
  if(revision!=='0' || basePin!=='-'){
    if(!/^[1-9][0-9]*$/.test(revision) || !Number.isSafeInteger(Number(revision)) || !pin.test(basePin))return refused('ADMISSION_INVALID')
    base={revision:Number(revision),sha256:basePin}
  }
  try{
    const stateDirectory=instanceDirectory({create:false})
    const owner=acquireComponentOwner(stateDirectory,{role:'repair',expected:generation,requireExisting:true})
    try{return openAdmission({stateDirectory,owner}).promotePending(base,statusPin,signaturePin)}
    finally{owner.close()}
  }catch(error){
    const known=['ADMISSION_BUSY','ADMISSION_RECOVERY','ADMISSION_AUTHORITY','ADMISSION_STALE']
    return refused(known.includes(error.code)?error.code:'ADMISSION_UNAVAILABLE')
  }
}
const path=mode==='promote-pending'?undefined:instanceDirectory({create:mode==='gate' && action==='enroll'})
if(mode==='promote-pending'){
  console.log(JSON.stringify(pendingResult(action,expected,extra)))
}else if(['local-enroll','local-promote','local-disable','local-status'].includes(mode)){
  let owner
  try{
    const stateDirectory=instanceDirectory({create:false})
    if(mode==='local-status' && action===undefined){
      console.log(JSON.stringify(openAdmission({stateDirectory,requiredDomain:'local-operator'}).localStatus()))
    }else{
      const [base,...pins]=extra
      owner=acquireComponentOwner(stateDirectory,{role:'setup',requireExisting:true})
      const reader=openAdmission({stateDirectory,owner,requiredDomain:'local-operator'})
      console.log(JSON.stringify(reader.changeLocal(mode,action,expected,base,pins)))
    }
  }catch(error){console.log(JSON.stringify(error.code==='ADMISSION_BUSY'?{error:error.code}:admissionRefusal(error)))}
  finally{owner?.close()}
}else if(mode==='admission-reader-info' && action===undefined){
  const a=installationAuthority(path)
  console.log(JSON.stringify({admission_reader:2,authority_sha256:a.sha256}))
}else if(mode==='authority-info' && action===undefined){
  const a=installationAuthority(path)
  console.log(JSON.stringify({protocol:1,authority_sha256:a.sha256}))
}else if(mode==='offers' && /^[0-9a-f]{64}$/.test(action) && expected===undefined){
  try{console.log(JSON.stringify(openAdmission({stateDirectory:path,requiredDomain:'official-pnap'}).offers(action)))}
  catch(error){console.log(JSON.stringify(admissionRefusal(error)))}
}else if(mode==='establish-provenance' && /^[0-9a-f]{64}$/.test(action) && /^[1-9][0-9]*$/.test(expected) &&
  extra.length===1 && /^[0-9a-f]{64}$/.test(extra[0])){
  const owner=acquireComponentOwner(path,{role:'provenance',expected:action,requireExisting:true})
  let publishing=false
  try{
    const reader=openAdmission({stateDirectory:path,owner})
    const result=establishProvenance(path,owner,{current:action,policy:{revision:Number(expected),sha256:extra[0]}},
      reader.historySource,()=>{publishing=true})
    publishing=false
    console.log(JSON.stringify(result))
  }finally{if(publishing)owner.abandon();else owner.close()}
}else if(mode==='refresh-policy' && action && !expected){
  const owner=acquireComponentOwner(path,{role:'repair',expected:action,requireExisting:true})
  try{console.log(JSON.stringify(openAdmission({stateDirectory:path,owner}).refresh()))}finally{owner.close()}
}else if(mode==='gate'){
  if(!['activate','enroll','rollback','repair'].includes(action) || !expected || extra.length)throw Error('Invalid component gate request')
  const owner=acquireComponentOwner(path,{role:action,expected})
  let complete=false
  try{
    const initial=componentSelection(path)
    const repairReader=action==='repair' && [2,3,4].includes(initial?.format) ? openAdmission({stateDirectory:path,owner}) : null
    console.log(JSON.stringify({ready:true,installation:owner.id,current:owner.generation,reader:owner.reader,
      ...([2,3,4].includes(initial?.format) && {selection:initial,...(action==='repair'?{repair_confirmation:true}:{target_confirmation:true})})}))
    let validated
    for await(const line of createInterface({input:process.stdin})){
      const [command,target,...rest]=line.split(' ')
      if(['validate-target','confirm-target','confirm-repair'].includes(command) && [2,3,4].includes(initial?.format)){
        try{
          if(rest.length || !/^[a-f0-9]{64}$/.test(target) || (command==='confirm-target' && validated?.target!==target)){
            validated=undefined
            console.log(JSON.stringify({error:'ADMISSION_STALE'}))
          }else if((action==='repair')!==(command==='confirm-repair')){
            validated=undefined
            console.log(JSON.stringify({error:'ADMISSION_CALLER'}))
          }else if(command==='confirm-repair'){
            console.log(JSON.stringify(repairReader.confirmRepair(target,initial)))
          }else if(command==='validate-target'){
            validated=undefined
            const reader=openAdmission({stateDirectory:path,root:join(components(),'generations',target),owner})
            const result=await reader.validateTarget(initial)
            validated={target,reader}
            console.log(JSON.stringify(result))
          }else{
            console.log(JSON.stringify(validated.reader.confirmTarget(initial)))
          }
        }catch(error){validated=undefined;console.log(JSON.stringify(admissionRefusal(error)))}
        continue
      }
      if(line!=='done')throw Error('Unexpected completion message')
      complete=true
      break
    }
  }finally{if(complete)owner.close();else owner.abandon()}
  if(!complete)process.exitCode=2
}else if(mode==='outer' && action===undefined || mode==='resolve-outer' && action && expected && !extra.length){
  try{console.log(JSON.stringify(outerMaintenance(path,action,expected)))}
  catch(error){
    if(mode!=='outer')throw error
    console.log(JSON.stringify({state:error.message==='Component ownership busy'?'active':'indeterminate',detail:error.message}))
  }
}else throw Error('Expected gate ACTION EXPECTED, outer, or resolve-outer TOKEN CONFIRM-LOCAL-QUIESCENCE')
