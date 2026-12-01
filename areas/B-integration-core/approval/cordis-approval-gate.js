/**
 * Small lifecycle facade over the existing Cordis execution path.
 * The reviewer adapter can return a decision tuple, but only the composed
 * Cordis approval service validates it and the execution host can dispatch.
 */
export function createCordisApprovalGate({ reviewer, executeThroughCordis, inspectInvocationState } = {}) {
  if (typeof reviewer?.requestDecision !== 'function'
    || typeof executeThroughCordis !== 'function'
    || typeof inspectInvocationState !== 'function') {
    throw new TypeError('Cordis approval gate requires the existing reviewer channel, executor, and read-only inspection.')
  }

  let activeRun = null

  const cordisReviewer = Object.freeze({
    requestDecision(challenge, options) {
      const run = activeRun
      if (!run) return reviewer.requestDecision(challenge, options)
      run.invocationId = challenge.invocation_id
      run.transitions.push(Object.freeze({
        stage: 'REVIEW', status: 'reviewed',
        request_id: challenge.request_id,
        invocation_id: challenge.invocation_id,
        module_id: challenge.module_id,
        capability_id: challenge.capability_id,
        capability_version: challenge.capability_version,
        identity_binding: challenge.identity_binding ?? null,
        arguments_digest: challenge.arguments_digest,
        prepared_plan_digest: challenge.prepared_plan_digest,
        challenge_digest: challenge.challenge_digest,
        declared_effects: challenge.declared_effects,
        disclosed_effects: challenge.disclosed_effects,
      }))
      return Promise.resolve().then(() => reviewer.requestDecision(challenge, options)).then((decision) => {
        run.decision = decision?.decision ?? null
        run.transitions.push(Object.freeze({ stage: 'DECIDE', status: run.decision ?? 'invalid' }))
        return decision
      }, (error) => {
        run.errorCode = typeof error?.code === 'string' ? error.code : 'APPROVAL_CHANNEL_UNAVAILABLE'
        run.transitions.push(Object.freeze({ stage: 'DECIDE', status: 'failed', code: run.errorCode }))
        throw error
      })
    },
  })

  return Object.freeze({
    cordisReviewer,
    async execute(proposal, { signal } = {}) {
      if (activeRun) throw Object.assign(new Error('APPROVAL_GATE_BUSY'), { code: 'APPROVAL_GATE_BUSY' })
      const run = {
        invocationId: null,
        decision: null,
        errorCode: null,
        transitions: [Object.freeze({ stage: 'PREPARE', status: 'submitted' })],
      }
      activeRun = run
      try {
        const result = await executeThroughCordis(proposal, { signal })
        const invocationId = result?.operation_id ?? run.invocationId
        let journal = null
        try { journal = inspectInvocationState().records.find((record) => record.invocation_id === invocationId) ?? null } catch {}
        const dispatched = Boolean(journal && journal.dispatch_count > 0)
        run.transitions.push(Object.freeze({
          stage: 'EXECUTE',
          status: dispatched ? 'dispatched' : 'blocked',
          invocation_id: invocationId ?? null,
          execution_state: journal?.execution_state ?? null,
          dispatch_count: journal?.dispatch_count ?? 0,
        }))
        return Object.freeze({ result, lifecycle: Object.freeze([...run.transitions]) })
      } catch (error) {
        run.errorCode = typeof error?.code === 'string' ? error.code : 'APPROVAL_GATE_FAILED'
        run.transitions.push(Object.freeze({ stage: 'EXECUTE', status: 'blocked', code: run.errorCode }))
        throw error
      } finally {
        activeRun = null
      }
    },
  })
}
