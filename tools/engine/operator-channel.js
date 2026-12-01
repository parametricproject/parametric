import { createInterface } from 'node:readline'

const invalid = () => Object.assign(new Error('Approval channel unavailable'), {code:'APPROVAL_CHANNEL_UNAVAILABLE'})

export function operatorChannel(input, emit, backend, policyCommand) {
  const lines = createInterface({input})
  let pending
  let closed = false
  function finish(value) {
    const active = pending
    pending = undefined
    if (!active) return
    active.signal?.removeEventListener('abort',active.abort)
    if (value) active.resolve(value)
    else active.reject(invalid())
  }
  lines.on('line', line => {
    try {
      const message = JSON.parse(line)
      if (Object.hasOwn(message,'policy')) {
        const {id}=message.policy??{}
        if (typeof id!=='string' || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(id)) return
        let reply
        try{
          if(Object.keys(message).length!==1 || !policyCommand)throw Error()
          reply=policyCommand(message.policy)
        }catch(error){
          const code=error?.code
          reply={error:typeof code==='string' && /^(POLICY|ADMISSION)_[A-Z_]{1,48}$/.test(code)?code:'POLICY_UNAVAILABLE'}
        }
        emit({policyReply:{id,...reply}})
        return
      }
      if (message.backendReply) { backend?.receive(message.backendReply); return }
      if (!pending || (pending.digest && message.decision?.challenge_digest !== pending.digest)) return
      finish(message)
    } catch { finish() }
  })
  lines.on('close', () => {closed = true; backend?.close(); finish()})
  return {
    requiresIdentityBinding:true,
    isOpen: () => !closed,
    requestDecision(challenge,{signal} = {}) {
      if (closed || pending || signal?.aborted) throw invalid()
      return new Promise((resolve,reject) => {
        const abort = () => {
          finish()
          if (challenge.challenge_version === 4 && !closed) emit({cancelReview:challenge.challenge_digest})
        }
        pending = {signal, abort, resolve, reject, digest: challenge.challenge_version === 4 ? challenge.challenge_digest : null}
        signal?.addEventListener('abort',abort,{once:true})
        try { emit({review:challenge}) } catch { finish() }
      })
    },
    close() { closed = true; backend?.close(); finish(); lines.close() },
  }
}
