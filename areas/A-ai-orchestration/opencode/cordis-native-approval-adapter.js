import { createHash } from 'node:crypto'

export const OPENCODE_PARAMETRIC_APPROVAL_ACTION = 'parametric_operation'
export const OPENCODE_PARAMETRIC_APPROVAL_RESOURCE_LIMIT = 48 * 1024

function fail(code) {
  throw Object.assign(new Error(code), { code })
}

function digest(value) {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex')
}

function validChallenge(challenge, now) {
  if (!challenge || typeof challenge !== 'object' || Array.isArray(challenge)
    || challenge.challenge_version !== 3
    || !['request_id', 'invocation_id', 'attempt_budget_id', 'core_node_id', 'module_id', 'capability_id',
      'capability_version', 'input_schema_reference', 'output_schema_reference', 'arguments', 'arguments_digest',
      'prepared_plan_digest', 'declared_effects', 'disclosed_effects', 'challenge_digest', 'expires_at']
      .every((key) => Object.hasOwn(challenge, key))
    || typeof challenge.request_id !== 'string' || !challenge.request_id
    || typeof challenge.invocation_id !== 'string' || !challenge.invocation_id
    || typeof challenge.attempt_budget_id !== 'string' || !challenge.attempt_budget_id
    || typeof challenge.core_node_id !== 'string' || !challenge.core_node_id
    || typeof challenge.module_id !== 'string' || !challenge.module_id
    || typeof challenge.capability_id !== 'string' || !challenge.capability_id
    || typeof challenge.capability_version !== 'string' || !challenge.capability_version
    || typeof challenge.input_schema_reference !== 'string' || !challenge.input_schema_reference
    || typeof challenge.output_schema_reference !== 'string' || !challenge.output_schema_reference
    || !challenge.arguments || typeof challenge.arguments !== 'object' || Array.isArray(challenge.arguments)
    || !/^[a-f0-9]{64}$/.test(challenge.arguments_digest)
    || !/^[a-f0-9]{64}$/.test(challenge.prepared_plan_digest)
    || !Array.isArray(challenge.declared_effects) || !Array.isArray(challenge.disclosed_effects)
    || !/^[a-f0-9]{64}$/.test(challenge.challenge_digest)
    || typeof challenge.expires_at !== 'string') return false
  const expiresAt = Date.parse(challenge.expires_at)
  if (!Number.isFinite(expiresAt) || new Date(expiresAt).toISOString() !== challenge.expires_at || expiresAt <= now) return false
  const unsigned = { ...challenge }
  delete unsigned.challenge_digest
  return digest(unsigned) === challenge.challenge_digest
}

function operationLabel(challenge) {
  const calls = challenge.arguments.calls
  const call = Array.isArray(calls) && calls.length === 1 ? calls[0] : null
  if (!call || typeof call.toolName !== 'string') return `${challenge.module_id} / ${challenge.capability_id}`
  return `${challenge.module_id} / ${challenge.capability_id} → ${call.toolName}`
}

/**
 * Binds one Cordis challenge to OpenCode's native, session-scoped permission
 * prompt. This adapter does not authorize by itself: Cordis validates the
 * returned digest, identity, expiry and attempt budget before dispatch.
 */
export function createOpenCodeCordisApprovalAdapter({ getInvocationContext, now = () => Date.now() } = {}) {
  if (typeof getInvocationContext !== 'function' || typeof now !== 'function') {
    throw new TypeError('OpenCode invocation context and clock are required.')
  }

  return Object.freeze({
    requiresIdentityBinding: true,
    async requestDecision(challenge) {
      const clock = now()
      const nowMs = clock instanceof Date ? clock.getTime() : clock
      if (!Number.isFinite(nowMs) || !validChallenge(challenge, nowMs)) fail('APPROVAL_INVALID_REQUEST')
      const serialized = JSON.stringify(challenge)
      if (Buffer.byteLength(serialized, 'utf8') > OPENCODE_PARAMETRIC_APPROVAL_RESOURCE_LIMIT) {
        fail('APPROVAL_CHALLENGE_TOO_LARGE')
      }
      const invocation = getInvocationContext()
      if (!invocation || typeof invocation.permission?.assert !== 'function'
        || typeof invocation.context?.sessionID !== 'string' || !invocation.context.sessionID
        || typeof invocation.context?.messageID !== 'string' || !invocation.context.messageID
        || typeof invocation.context?.id !== 'string' || !invocation.context.id
        || typeof invocation.context?.agent !== 'string' || !invocation.context.agent) {
        fail('APPROVAL_CHANNEL_UNAVAILABLE')
      }

      let decision = 'approved'
      try {
        await invocation.permission.assert({
          sessionID: invocation.context.sessionID,
          agent: invocation.context.agent,
          source: { type: 'tool', messageID: invocation.context.messageID, id: invocation.context.id },
          action: OPENCODE_PARAMETRIC_APPROVAL_ACTION,
          // Carry the complete canonical challenge as the reviewed resource.
          // This ensures the UI is not showing an unrelated summary or digest.
          resources: [serialized],
          // No reusable "always allow" scope is stored by this integration.
          save: [],
          metadata: {
            title: 'Parametric operation approval',
            operation: operationLabel(challenge),
            request_id: challenge.request_id,
            invocation_id: challenge.invocation_id,
            challenge_digest: challenge.challenge_digest,
            expires_at: challenge.expires_at,
          },
        })
      } catch {
        // OpenCode rejection, cancellation, or permission API failure is a
        // consumed negative decision. It can never turn into approval.
        decision = 'rejected'
      }

      const decided = now()
      const decidedAt = decided instanceof Date ? decided.getTime() : decided
      if (!Number.isFinite(decidedAt)) fail('APPROVAL_CHANNEL_UNAVAILABLE')
      return Object.freeze({
        challenge_digest: challenge.challenge_digest,
        decision,
        decided_at: new Date(decidedAt).toISOString(),
      })
    },
  })
}

/** OpenCode permission hook: keep every Parametric challenge on the native prompt. */
export function enforceOpenCodeParametricApproval(event) {
  if (event?.action !== OPENCODE_PARAMETRIC_APPROVAL_ACTION) return
  // OpenCode does not invoke evaluation hooks for a final explicit deny.
  // For every other rule result, force a prompt even if a saved allow exists.
  if (event.effect !== 'deny') event.effect = 'ask'
}

export function isExactCordisChallenge(challenge, now = Date.now()) {
  return validChallenge(challenge, now)
}
