import {randomUUID,createHash} from 'node:crypto'
import {isDeepStrictEqual} from 'node:util'

const modes=['Ask','Block']
const uuid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i
const flights=value=>Array.isArray(value) && value.every(id=>typeof id==='string' && uuid.test(id))
const inFlight=ids=>ids.length?'Already committed or in flight: '+ids.join(', ')+'. Inspect invocation evidence in Maintenance.':'No in-flight IDs reported at this observation.'

// One instance per owned child. A reply on another channel cannot satisfy a pending request.
export function createSessionPolicy({write,reviewer,notify=console.log,timeout=5000}){
  const operator=createHash('sha256').update(Buffer.from(reviewer.publicKey,'base64')).digest('hex')
  const pending=new Map()
  let inspected,submitted,closed=false
  function request(payload){
    if(closed)return Promise.reject(Error('Policy channel closed.'))
    const id=randomUUID()
    return new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{pending.delete(id);reject(Error('Policy reply unavailable. Inspect session policy.'))},timeout)
      pending.set(id,{resolve,reject,timer})
      try{write({policy:{id,...payload}})}catch(error){clearTimeout(timer);pending.delete(id);reject(error)}
    })
  }
  function matches(ack,challenge){
    return ack?.session===challenge.session && ack.nonce===challenge.nonce && ack.mode===challenge.mode &&
      ack.revision===challenge.revision+1 && isDeepStrictEqual(ack.members,challenge.members.map(row=>row.id)) && flights(ack.in_flight)
  }
  async function confirm(challenge,signature){
    submitted=challenge
    notify('Policy change pending.')
    try{
      const {ack}=await request({op:'confirm',nonce:challenge.nonce,signature})
      if(!matches(ack,challenge))throw Error('Acknowledgement does not match the reviewed change.')
      submitted=undefined
      notify('Engine confirmed '+ack.mode+' for '+ack.members.join(', ')+' at session policy revision '+ack.revision+'. '+inFlight(ack.in_flight))
    }catch(error){notify(error.message+' Inspect session policy before taking further action.')}
  }
  return {
    reply(frame){
      const item=pending.get(frame?.id)
      if(!item)return
      clearTimeout(item.timer);pending.delete(frame.id)
      if(frame.error)item.reject(Error(/^\w{1,80}$/.test(frame.error)?'Engine refused policy request: '+frame.error:'Engine refused policy request.'))
      else item.resolve(frame)
    },
    dismiss(){inspected=undefined;reviewer.cancelPolicy()},
    close(){
      closed=true;inspected=undefined;reviewer.cancelPolicy()
      for(const item of pending.values()){clearTimeout(item.timer);item.reject(Error('Owned Engine channel closed.'))}
      pending.clear()
    },
    async inspect(node,selection){
      inspected=undefined
      const {status}=await request({op:'inspect'})
      const bulk=selection==='--all'
      const members=status?.members?.filter(row=>bulk || row.id===selection)
      const ids=members?.map(row=>row.id)
      const valid=members?.length && (bulk || members.length===1) && new Set(ids).size===ids.length &&
        isDeepStrictEqual(ids,[...ids].sort()) && members.every(row=>modes.includes(row.mode) && row.human_approval==='always' &&
          (!bulk || node.spec.capabilities.includes(row.id)))
      if(closed || !valid ||
        status.scope?.edition!==node.id || status.scope.binding_sha256!==node.binding || status.scope.operator_sha256!==operator ||
        !Number.isSafeInteger(status.revision) || !status.session || !flights(status.in_flight))throw Error('Effective policy unavailable for this selection.')
      inspected=structuredClone({status,members,selection})
      const recovered=submitted && status.session===submitted.session && matches(status.last_ack,submitted)
      if(recovered)submitted=undefined
      const summary=bulk?members.map(row=>row.id+' — effective '+row.mode).join('\n'):'Effective '+members[0].mode
      return [summary+' | session policy revision '+status.revision,
        recovered?'Previous policy change durably acknowledged. '+inFlight(status.last_ack.in_flight):submitted?'Previous policy change acknowledgement unavailable.':'',
        inFlight(status.in_flight),'Session '+status.session,JSON.stringify(status.scope,null,2),...members.map(row=>JSON.stringify(row,null,2))].filter(Boolean).join('\n')
    },
    async draft(node,selection,mode){
      const view=inspected
      inspected=undefined
      if(!view || view.selection!==selection || view.status.scope.edition!==node.id || view.status.scope.binding_sha256!==node.binding ||
        !modes.includes(mode))throw Error('Inspect the current session policy for this capability first.')
      const {session,revision,scope}=view.status
      const {challenge}=await request({op:'draft',session,revision,mode,members:view.members.map(row=>row.id)})
      if(closed || challenge?.purpose!=='session-ask-block/v1' || challenge.session!==session || challenge.revision!==revision ||
        challenge.mode!==mode || !isDeepStrictEqual(challenge.scope,scope) || !isDeepStrictEqual(challenge.members,view.members) ||
        typeof challenge.nonce!=='string' || !challenge.nonce || !Number.isFinite(Date.parse(challenge.expires_at)))
        throw Error('Policy challenge differs from the inspected proposal. Inspect again.')
      reviewer.displayPolicy(challenge,signature=>void confirm(challenge,signature))
    }
  }
}
