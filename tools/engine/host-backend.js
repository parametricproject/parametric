// A private attachment for the selected host backend. The Engine's execution
// host has already journaled dispatch before invoking this transport.
import { randomUUID } from 'node:crypto'

export function attachedTransport(emit) {
  let pending
  function finish(error,result) {
    if (!pending) return
    const {signal,cancel,resolve,reject} = pending
    pending = undefined
    signal.removeEventListener('abort',cancel)
    if (error) reject(Error('Host backend outcome unavailable'))
    else resolve(result)
  }
  return {
    invoke(toolName,args,{signal,timeoutMs,identity}) {
      if (pending || signal.aborted) throw Error('Host backend unavailable')
      return new Promise((resolve,reject) => {
        const id = randomUUID()
        const cancel = () => { try { emit({cancelDispatch:id}) } finally { finish(true) } }
        pending = {id,signal,cancel,resolve,reject}
        signal.addEventListener('abort',cancel,{once:true})
        try { emit({dispatch:{id,toolName,args,timeoutMs,identity}}) } catch { finish(true) }
      })
    },
    receive(reply) {
      if (pending && reply?.id === pending.id) finish(!Object.hasOwn(reply,'result'),reply.result)
    },
    close() { finish(true) },
  }
}

export function hostBackend(client) {
  let approved
  let active
  let closed = false
  return {
    bind(challenge, decision) {
      approved = undefined
      if (!challenge) return
      let expiresAt = challenge.expires_at
      let grantDeadline
      if (challenge.challenge_version === 4) {
        const issued = Date.parse(decision?.decided_at)
        if (decision?.decision !== 'approved' || decision.challenge_digest !== challenge.challenge_digest
          || !Number.isFinite(issued) || issued > Date.now() || challenge.grant_ttl_ms !== 15000) throw Error('Invalid host grant')
        const remaining = issued + challenge.grant_ttl_ms - Date.now()
        if (!(remaining > 0 && remaining <= challenge.grant_ttl_ms)) throw Error('Expired host grant')
        grantDeadline = performance.now() + remaining
        expiresAt = new Date(issued + challenge.grant_ttl_ms).toISOString()
      }
      approved = {challenge, expiresAt, grantDeadline}
    },
    cancel(id) { if (active?.id === id) active.controller.abort() },
    async forward(request) {
      const {challenge, expiresAt, grantDeadline} = approved ?? {}
      approved = undefined  // Consume before any asynchronous I/O.
      const call = challenge?.arguments.calls[0]
      const identity = request.identity
      if (closed || active || !challenge || !call || challenge.arguments.calls.length !== 1 ||
          identity.operationId !== challenge.invocation_id || identity.correlationId !== challenge.request_id ||
          identity.requestDigest !== challenge.arguments_digest || identity.coreNodeId !== challenge.core_node_id ||
          identity.capabilityId !== challenge.capability_id || identity.capabilityVersion !== challenge.capability_version ||
          identity.expiresAt !== expiresAt || !(Date.parse(expiresAt) > Date.now()) ||
          (challenge.challenge_version === 4 && (identity.challengeDigest !== challenge.challenge_digest || performance.now() >= grantDeadline)) ||
          request.toolName !== call.toolName || JSON.stringify(request.args) !== JSON.stringify(call.arguments) ||
          !Number.isInteger(request.timeoutMs) || request.timeoutMs < 1 || request.timeoutMs > 60000) {
        throw Error('Dispatch does not match approved plan')
      }
      const controller = new AbortController()
      active = {id:request.id,controller}
      const options = {identity,signal:controller.signal,timeoutMs:request.timeoutMs}
      const deadline = setTimeout(()=>controller.abort(),challenge.challenge_version === 4 ? request.timeoutMs : Math.min(request.timeoutMs,Date.parse(expiresAt)-Date.now()))
      try {
        await client.start(options)
        if (controller.signal.aborted || Date.now() >= Date.parse(identity.expiresAt)
          || (grantDeadline !== undefined && performance.now() >= grantDeadline)) throw Error('Host dispatch cancelled')
        return await client.invoke(request.toolName,request.args,options)
      } finally {clearTimeout(deadline);active = undefined}
    },
    async close() { closed = true; approved = undefined; active?.controller.abort(); await client.close() },
  }
}
