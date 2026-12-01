import { createHash } from 'node:crypto'
import { lstatSync } from 'node:fs'
import { dirname } from 'node:path'
import { createInvocationAttemptBudget } from './invocation-attempt-budget.js'
import { isValidApprovalIdentityBinding } from './area-d-requester-identity.js'

const CHALLENGE_FIELDS = [
  'challenge_version', 'request_id', 'invocation_id', 'attempt_budget_id', 'core_node_id', 'module_id', 'capability_id',
  'capability_version', 'input_schema_reference', 'output_schema_reference', 'arguments',
  'arguments_digest', 'prepared_plan_digest', 'declared_effects', 'disclosed_effects', 'challenge_digest', 'expires_at',
]

function exactKeys(value, keys) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value)
    && Reflect.ownKeys(value).length === keys.length
    && Reflect.ownKeys(value).every((key) => typeof key === 'string' && keys.includes(key)))
}

function digest(value) {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex')
}

function validEffects(value) {
  return Array.isArray(value)
    && value.every((effect) => typeof effect === 'string' && effect.length > 0)
    && new Set(value).size === value.length
    && value.every((effect, index) => index === 0 || value[index - 1] < effect)
}

/**
 * Area B's Cordis-owned approval authority. The operator channel only returns
 * a decision for a frozen challenge; it cannot register capabilities or
 * release execution. Production channel adapters are a separate future slice.
 */
export function createCordisApprovalService({
  coreNodeId,
  resolveCapabilityBinding,
  operatorChannel,
  stateFile,
  resolveAttemptBudget,
  requireIdentityBinding = false,
  indefiniteReview = false,
  approvalTimeoutMs = 30_000,
  now = () => Date.now(),
} = {}) {
  if (typeof coreNodeId !== 'string' || !coreNodeId
    || typeof resolveCapabilityBinding !== 'function'
    || typeof operatorChannel?.requestDecision !== 'function'
    || (typeof stateFile !== 'string' && typeof resolveAttemptBudget !== 'function')
    || (stateFile !== undefined && (typeof stateFile !== 'string' || !stateFile))
    || (resolveAttemptBudget !== undefined && typeof resolveAttemptBudget !== 'function')
    || typeof requireIdentityBinding !== 'boolean'
    || typeof now !== 'function'
    || !Number.isInteger(approvalTimeoutMs) || approvalTimeoutMs < 1 || approvalTimeoutMs > 60_000) {
    throw new TypeError('Trusted approval service dependencies are required.')
  }

  if (stateFile !== undefined) {
    let directory
    try { directory = lstatSync(dirname(stateFile)) } catch { throw new Error('APPROVAL_STATE_DIRECTORY_UNSAFE') }
    if (!directory.isDirectory() || directory.isSymbolicLink()
      || (typeof process.getuid === 'function' && directory.uid !== process.getuid())
      || (directory.mode & 0o077) !== 0) throw new Error('APPROVAL_STATE_DIRECTORY_UNSAFE')
  }

  const budget = stateFile === undefined ? null : createInvocationAttemptBudget({ stateFile, recoverExisting: true })
  const usedChallenges = new Set()
  let cancelReview
  let pending = false
  let closed = false

  async function requestOperationApproval(challenge, { signal } = {}) {
    let attemptBudget = budget
    try { if (!attemptBudget) attemptBudget = resolveAttemptBudget(challenge?.attempt_budget_id, challenge?.invocation_id) } catch {}
    let consumed = false
    try {
      consumed = !closed && !pending && Boolean(attemptBudget)
        && attemptBudget.consume({
          requestId: typeof challenge?.request_id === 'string' ? challenge.request_id : null,
          invocationId: typeof challenge?.invocation_id === 'string' ? challenge.invocation_id : null,
        })
    } catch {}
    if (!consumed) throw Object.assign(new Error('INVOCATION_BUDGET_EXHAUSTED'), { code: 'INVOCATION_BUDGET_EXHAUSTED' })
    pending = true
    try {
      const startedAt = now()
      const challengeFields = challenge?.identity_binding === undefined ? [...CHALLENGE_FIELDS] : [...CHALLENGE_FIELDS, 'identity_binding']
      const liveReview = indefiniteReview && challenge?.challenge_version === 4
      if (liveReview) challengeFields.push('review_target', 'grant_ttl_ms')
      if (!Number.isFinite(startedAt) || !exactKeys(challenge, challengeFields)
        || (requireIdentityBinding && challenge?.identity_binding === undefined)
        || (liveReview ? (!requireIdentityBinding || challenge.expires_at !== null || challenge.grant_ttl_ms !== 15000
          || typeof challenge.review_target !== 'string' || !challenge.review_target.trim() || challenge.review_target.length > 512)
          : challenge.challenge_version !== 3) || challenge.core_node_id !== coreNodeId
        || typeof challenge.request_id !== 'string' || !challenge.request_id
        || typeof challenge.invocation_id !== 'string' || !challenge.invocation_id
        || challenge.attempt_budget_id !== attemptBudget.invocationId
        || typeof challenge.module_id !== 'string' || !challenge.module_id
        || typeof challenge.capability_id !== 'string' || !challenge.capability_id
        || typeof challenge.capability_version !== 'string' || !challenge.capability_version
        || typeof challenge.input_schema_reference !== 'string' || !challenge.input_schema_reference
        || typeof challenge.output_schema_reference !== 'string' || !challenge.output_schema_reference
        || !challenge.arguments || typeof challenge.arguments !== 'object' || Array.isArray(challenge.arguments)
        || !/^[a-f0-9]{64}$/.test(challenge.arguments_digest)
        || !/^[a-f0-9]{64}$/.test(challenge.prepared_plan_digest)
        || !validEffects(challenge.declared_effects) || !validEffects(challenge.disclosed_effects)) {
        throw Object.assign(new Error('APPROVAL_INVALID_REQUEST'), { code: 'APPROVAL_INVALID_REQUEST' })
      }
      const expiresAt = Date.parse(challenge.expires_at)
      const binding = resolveCapabilityBinding(challenge.core_node_id, challenge.module_id, challenge.capability_id)
      if (!binding || binding.coreNodeId !== coreNodeId || binding.moduleId !== challenge.module_id
        || binding.capabilityId !== challenge.capability_id || binding.capabilityVersion !== challenge.capability_version
        || binding.inputSchemaReference !== challenge.input_schema_reference
        || binding.outputSchemaReference !== challenge.output_schema_reference
        || typeof binding.validateHostOperation !== 'function' || binding.validateHostOperation(challenge) !== true
        || (requireIdentityBinding && (!isValidApprovalIdentityBinding(challenge.identity_binding)
          || !isValidApprovalIdentityBinding(binding.identityBinding)
          || JSON.stringify(challenge.identity_binding) !== JSON.stringify(binding.identityBinding)))
        || (!requireIdentityBinding && challenge.identity_binding !== undefined
          && (!isValidApprovalIdentityBinding(binding.identityBinding)
            || JSON.stringify(challenge.identity_binding) !== JSON.stringify(binding.identityBinding)))
        || (!liveReview && (!Number.isFinite(expiresAt) || new Date(expiresAt).toISOString() !== challenge.expires_at
          || expiresAt <= startedAt || expiresAt > startedAt + approvalTimeoutMs))
        || challenge.arguments_digest !== digest(challenge.arguments)
        || challenge.prepared_plan_digest !== digest({ calls: challenge.arguments.calls, approval_notes: challenge.arguments.approval_notes })
        || digest(challenge.declared_effects) !== digest(binding.declaredEffects)
        || digest(challenge.disclosed_effects) !== digest(binding.disclosedEffects(challenge))) {
        throw Object.assign(new Error('APPROVAL_INVALID_REQUEST'), { code: 'APPROVAL_INVALID_REQUEST' })
      }
      const unsignedChallenge = { ...challenge }
      delete unsignedChallenge.challenge_digest
      const challengeDigest = digest(unsignedChallenge)
      if (challenge.challenge_digest !== challengeDigest) {
        throw Object.assign(new Error('APPROVAL_INVALID_REQUEST'), { code: 'APPROVAL_INVALID_REQUEST' })
      }
      if (usedChallenges.has(challengeDigest)) throw Object.assign(new Error('APPROVAL_REPLAY'), { code: 'APPROVAL_REPLAY' })
      usedChallenges.add(challengeDigest)
      if (signal?.aborted) throw Object.assign(new Error('APPROVAL_CANCELLED'), { code: 'APPROVAL_CANCELLED' })
      const channelController = new AbortController()
      let timer
      let decision
      let rejectWait
      const interrupted = new Promise((_, reject) => { rejectWait = reject })
      const interrupt = code => {
        rejectWait(Object.assign(new Error(code), { code }))
        channelController.abort(code)
      }
      cancelReview = () => interrupt('APPROVAL_CANCELLED')
      signal?.addEventListener('abort', cancelReview, { once: true })
      try {
        if (signal?.aborted || closed) cancelReview()
        if (!liveReview) {
          timer = setTimeout(() => interrupt('APPROVAL_TIMEOUT'), Math.max(1, expiresAt - now()))
        }
        decision = await Promise.race([interrupted,
          operatorChannel.requestDecision(Object.freeze(structuredClone(challenge)), { signal: channelController.signal }),
        ])
      } finally {
        clearTimeout(timer)
        signal?.removeEventListener('abort', cancelReview)
        cancelReview = undefined
      }
      const decidedAt = typeof decision?.decided_at === 'string' ? Date.parse(decision.decided_at) : Number.NaN
      const grantDeadline = liveReview ? decidedAt + challenge.grant_ttl_ms : expiresAt
      const receivedAt = now()
      if (closed || signal?.aborted || !Number.isFinite(receivedAt) || !exactKeys(decision, ['challenge_digest', 'decision', 'decided_at'])
        || decision.challenge_digest !== challengeDigest
        || !['approved', 'rejected', 'escalated'].includes(decision.decision)
        || !Number.isFinite(decidedAt) || new Date(decidedAt).toISOString() !== decision.decided_at
        || decidedAt < startedAt || decidedAt > receivedAt || receivedAt >= grantDeadline) {
        throw Object.assign(new Error('APPROVAL_INVALID_OR_EXPIRED'), { code: 'APPROVAL_INVALID_OR_EXPIRED' })
      }
      return Object.freeze({
        request_id: challenge.request_id,
        invocation_id: challenge.invocation_id,
        attempt_budget_id: challenge.attempt_budget_id,
        core_node_id: challenge.core_node_id,
        module_id: challenge.module_id,
        capability_id: challenge.capability_id,
        capability_version: challenge.capability_version,
        input_schema_reference: challenge.input_schema_reference,
        output_schema_reference: challenge.output_schema_reference,
        arguments_digest: challenge.arguments_digest,
        prepared_plan_digest: challenge.prepared_plan_digest,
        declared_effects: challenge.declared_effects,
        disclosed_effects: challenge.disclosed_effects,
        ...(challenge.identity_binding !== undefined ? { identity_binding: challenge.identity_binding } : {}),
        challenge_digest: challengeDigest,
        decision: decision.decision,
        decided_at: decision.decided_at,
        expires_at: new Date(grantDeadline).toISOString(),
      })
    } catch (error) {
      if (error?.code) throw error
      throw Object.assign(new Error('APPROVAL_CHANNEL_UNAVAILABLE'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' })
    } finally {
      pending = false
    }
  }

  return Object.freeze({
    invocationId: budget?.invocationId ?? null,
    requestOperationApproval,
    close() {
      if (closed) return
      closed = true
      cancelReview?.()
      budget?.close()
    },
  })
}
