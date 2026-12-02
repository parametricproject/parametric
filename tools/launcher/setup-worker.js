import {fileURLToPath} from 'node:url'
import {nodeReader,withNodeAdmission} from './official-admission.js'
import {isDeepStrictEqual} from 'node:util'
import {installedNode} from './installed-nodes.js'
import {decorateKiCad} from './bindings/kicad.js'
import {compatibilityPanel} from './bindings/index.js'

const states=['selected','configured','enrolled','running','qualified','blocked']
const actions=['inspect','plan','enroll','check','start']
function plain(value,limit){
  if(typeof value!=='string' || value.length>limit || /[\p{Cc}\p{Cf}\u2028\u2029]/u.test(value.replaceAll('\n','')))throw Error()
  return value
}
function result(raw,action){
  if(!states.includes(raw?.state) || (raw.state==='qualified' && action!=='check'))throw Error()
  const view={state:raw.state,detail:plain(raw.detail,4096),next:plain(raw.next,2048)}
  if(raw.canEnroll===true)view.canEnroll=true
  if(raw.canStart===true)view.canStart=true
  if(raw.fields!==undefined){
    if(!Array.isArray(raw.fields) || raw.fields.length>8)throw Error()
    const seen=new Set()
    view.fields=raw.fields.map(({id,label,value})=>{
      if(typeof id!=='string' || !/^[a-zA-Z][a-zA-Z0-9_]{0,47}$/.test(id) || seen.has(id) || ['constructor','prototype','__proto__'].includes(id))throw Error()
      seen.add(id)
      return {id,label:plain(label,160),...(value!==undefined && {value:plain(value,4096)})}
    })
  }
  return view
}
process.umask(0o077)
process.once('message',async({id,binding,domain,receipt,head,action,values,expected})=>{
  let response
  try{
    const node=installedNode(id)
    if(node.binding!==binding || node.domain!==(domain??'official-pnap') || node.receipt!==receipt || !isDeepStrictEqual(node.head,head) || !actions.includes(action))throw Error()
    const caller=fileURLToPath(node.panel)
    await withNodeAdmission(node,{edition:id,action:'worker',caller:fileURLToPath(import.meta.url)},async recheck=>{
      const stamp=recheck()
      const reader=nodeReader(node)
      const verify=(action,path=caller)=>reader.check({edition:id,action,caller:path},stamp)
      const {policyHead,...reviewed}=expected??{}
      if(['start','enroll'].includes(action)){
        if(!policyHead)throw Error('Missing reviewed policy')
        reader.check({edition:id,action:'panel',caller},policyHead)
      }
      verify('panel')
      const panel=await import(node.panel)
      const base=panel.setupVersion===1?panel:await compatibilityPanel(node,panel,(path,action='connect')=>verify(action,path))
      const api=node.domain==='local-operator'?base:base&&decorateKiCad(node,base,path=>verify('connect',path))
      if(!api){
        response={result:{legacy:true}}
      }else{
        const call=async(name,args)=>result(await api.applicationAction('setup.'+name,args),name)
        if(action==='enroll' || action==='start'){
          const current=await call('inspect',{})
          const plan=action==='enroll' && current.canEnroll?await call('plan',values):current
          if(!isDeepStrictEqual(plan,reviewed) ||
            (action==='enroll'?plan.state!=='configured' || !plan.canEnroll:!plan.canStart)){
            response={reason:'The setup conditions changed. Use 2 to inspect and review the current action.'}
          }
        }
        if(!response){
          recheck()
          verify(action==='start'?'launch':action==='enroll'?'enroll':'panel')
          response={result:{...await call(action,values),policyHead:{revision:stamp.revision,sha256:stamp.sha256}}}
        }
      }
    })
  }catch(error){
    if(/^ADMISSION_[A-Z_]+$/.test(error.code??''))response={reason:'Component admission refused ('+error.code+'). Use t to inspect security evidence.'}
    else response={reason:'Unable to verify the installed setup or its result. Inspect with 2. If files changed, reimport the same reviewed Node to repair.'}
  }
  if(process.connected)process.send(response,()=>process.disconnect())
})
