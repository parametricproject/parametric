import { createHash, randomUUID } from 'node:crypto'
import {
  CAD_SESSION_CAPABILITIES, CAD_SESSION_LIFETIME_MS, CAD_SESSION_MAX_ATTEMPTS,
  canonicalCadJson, createMountingPlateWorkflow, digestCadWorkflow,
} from './cad-session-policy.js'
import { createCadSessionStateStore } from './cad-session-state-store.js'
import { createTerminalCadSessionApprovalProvider } from './terminal-cad-session-approval.js'

const MAX_APPROVAL_AGE_MS = 5 * 60 * 1000
const reservationRecords = new WeakMap()

export function isCadSessionReservation(value) {
  return Boolean(value && typeof value === 'object' && reservationRecords.has(value))
}

export function readCadSessionReservation(value) {
  return reservationRecords.get(value)?.identity ?? null
}

export function getCadSessionReservationSignal(value) {
  return reservationRecords.get(value)?.signal ?? null
}

export function validateCadSessionReservation(value, request) {
  const record = reservationRecords.get(value)
  if (!record || record.signal.aborted) return false
  try { return record.validate(request) === true } catch { return false }
}

function digestJson(value) {
  return createHash('sha256').update(canonicalCadJson(value)).digest('hex')
}

function readClock(now) {
  const value = now()
  const ms = value instanceof Date ? value.getTime() : value
  if (!Number.isFinite(ms)) throw new Error('CAD_SESSION_CLOCK_UNAVAILABLE')
  return ms
}

function trustedSessionIdFrom(value) {
  try {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return null
    const descriptor = Object.getOwnPropertyDescriptor(value, 'session_id')
    return descriptor?.enumerable && Object.hasOwn(descriptor, 'value')
      && typeof descriptor.value === 'string' && descriptor.value.length <= 128
      ? descriptor.value : null
  } catch { return null }
}

function safeResult(outcome, code, sessionId = undefined, attempt = undefined) {
  return Object.freeze({ outcome, code, ...(sessionId ? { session_id: sessionId } : {}), ...(attempt ? { attempt } : {}) })
}

function clonePlainJson(value, ancestors = new Set()) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (!value || typeof value !== 'object' || ancestors.has(value)) throw new TypeError('Invalid JSON data.')
  const next = new Set(ancestors).add(value)
  if (Array.isArray(value)) {
    if (Object.getPrototypeOf(value) !== Array.prototype || Reflect.ownKeys(value).length !== value.length + 1) throw new TypeError('Invalid JSON array.')
    const result = []
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index))
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Invalid JSON array element.')
      result.push(clonePlainJson(descriptor.value, next))
    }
    return result
  }
  if (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) throw new TypeError('Invalid JSON object.')
  const result = {}
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string') throw new TypeError('Invalid JSON key.')
    const descriptor = Object.getOwnPropertyDescriptor(value, key)
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Invalid JSON property.')
    Object.defineProperty(result, key, { value: clonePlainJson(descriptor.value, next), enumerable: true, configurable: true, writable: true })
  }
  return result
}

function approvalMatches(approval, challenge, nowMs) {
  if (!approval || typeof approval !== 'object' || Array.isArray(approval)) return false
  const expected = ['request_id', 'session_id', 'core_node_id', 'workflow_digest', 'decision', 'decided_at']
  const keys = Reflect.ownKeys(approval)
  if (keys.length !== expected.length || keys.some((key) => typeof key !== 'string' || !expected.includes(key))) return false
  const decided = typeof approval.decided_at === 'string' ? Date.parse(approval.decided_at) : Number.NaN
  return approval.request_id === challenge.request_id
    && approval.session_id === challenge.session_id
    && approval.core_node_id === challenge.core_node_id
    && approval.workflow_digest === challenge.workflow_digest
    && approval.decision === 'approved'
    && Number.isFinite(decided)
    && new Date(decided).toISOString() === approval.decided_at
    && decided <= nowMs
    && nowMs - decided <= MAX_APPROVAL_AGE_MS
    && nowMs < Date.parse(challenge.expires_at)
}

/**
 * Area B-owned host API. Grant creation is intentionally absent from MCP; the
 * trusted operator host calls requestGrant(), which requires a separate TTY
 * approval provider. Each step still passes through executeCapability, whose
 * existing request-bound authorization and human approval remain in force.
 */
export function createBoundedCadSessionManager({
  stateDirectory,
  coreNodeId,
  outputDestination,
  approveWorkflow = createTerminalCadSessionApprovalProvider(),
  executeCapability,
  validateCapabilityResult,
  now = () => Date.now(),
  sessionLifetimeMs = CAD_SESSION_LIFETIME_MS,
  maxAttempts = CAD_SESSION_MAX_ATTEMPTS,
} = {}) {
  if (typeof coreNodeId !== 'string' || coreNodeId.length < 1 || coreNodeId.length > 256) throw new TypeError('A trusted Core Node ID is required.')
  if (typeof approveWorkflow !== 'function') throw new TypeError('A trusted operator workflow approval provider is required.')
  if (typeof executeCapability !== 'function') throw new TypeError('The Area B governed capability executor is required.')
  if (typeof validateCapabilityResult !== 'function') throw new TypeError('A capability result validator is required.')
  if (typeof now !== 'function') throw new TypeError('A clock is required.')
  if (!Number.isInteger(sessionLifetimeMs) || sessionLifetimeMs < 1 || sessionLifetimeMs > CAD_SESSION_LIFETIME_MS) throw new TypeError('Session lifetime is outside the supported bound.')
  if (maxAttempts !== CAD_SESSION_MAX_ATTEMPTS) throw new TypeError('The fixed CAD workflow attempt budget cannot be changed.')

  const store = createCadSessionStateStore({ stateDirectory })
  const releaseBrokerLease = store.acquireBrokerLease()
  let activeOperations = 0
  const activeSessionControllers = new Map()

  function cancelInFlightOnRestart() {
    store.transact((state) => {
      for (const session of Object.values(state.sessions)) {
        if (session.status === 'active' && session.in_flight) {
          session.status = 'cancelled'
          session.cancel_reason = 'broker_restart_during_attempt'
          session.in_flight = null
        }
      }
    })
  }
  try { cancelInFlightOnRestart() } catch (error) {
    releaseBrokerLease()
    throw error
  }

  async function requestGrantCore() {
    const createdAtMs = readClock(now)
    const expiresAtMs = createdAtMs + sessionLifetimeMs
    const sessionId = randomUUID()
    const workflow = createMountingPlateWorkflow({ outputDestination })
    const workflowDigest = digestCadWorkflow(workflow)
    const challenge = Object.freeze({
      request_id: randomUUID(),
      session_id: sessionId,
      core_node_id: coreNodeId,
      workflow_digest: workflowDigest,
      workflow,
      max_attempts: maxAttempts,
      expires_at: new Date(expiresAtMs).toISOString(),
    })
    let approval
    try { approval = await approveWorkflow(challenge) } catch { return safeResult('approval_required', 'CAD_SESSION_APPROVAL_UNAVAILABLE') }
    const decidedAtMs = readClock(now)
    if (!approvalMatches(approval, challenge, decidedAtMs)) return safeResult('approval_required', 'CAD_SESSION_APPROVAL_INVALID', sessionId)

    const record = {
      session_id: sessionId,
      core_node_id: coreNodeId,
      status: 'active',
      created_at: new Date(createdAtMs).toISOString(),
      expires_at: challenge.expires_at,
      workflow_digest: workflowDigest,
      workflow,
      max_attempts: maxAttempts,
      attempts: 0,
      next_step: 0,
      request_ids: [],
      in_flight: null,
      approval: { request_id: approval.request_id, workflow_digest: approval.workflow_digest, decided_at: approval.decided_at },
    }
    store.transact((state) => {
      if (Object.hasOwn(state.sessions, sessionId)) throw new Error('CAD_SESSION_ID_COLLISION')
      state.sessions[sessionId] = record
    })
    return Object.freeze({ outcome: 'grant_active', session_id: sessionId, core_node_id: coreNodeId, max_attempts: maxAttempts, expires_at: challenge.expires_at, workflow_digest: workflowDigest })
  }

  async function requestGrant() {
    activeOperations += 1
    try { return await requestGrantCore() } finally { activeOperations -= 1 }
  }

  function reserveAttempt(sessionId, requestId) {
    return store.transact((state) => {
      const session = state.sessions[sessionId]
      if (!session) return { error: 'CAD_SESSION_UNKNOWN' }
      if (session.status !== 'active') return { error: session.attempts >= session.max_attempts ? 'CAD_SESSION_BUDGET_EXHAUSTED' : 'CAD_SESSION_NOT_ACTIVE' }
      if (session.attempts >= session.max_attempts) {
        session.status = 'cancelled'
        session.cancel_reason = 'attempt_budget_exhausted'
        session.in_flight = null
        return { error: 'CAD_SESSION_BUDGET_EXHAUSTED' }
      }
      session.attempts += 1
      const currentMs = readClock(now)
      if (currentMs >= Date.parse(session.expires_at)) {
        session.status = 'cancelled'
        session.cancel_reason = 'expired'
        return { error: 'CAD_SESSION_EXPIRED' }
      }
      if (session.in_flight) {
        // Reject and charge the competing attempt without invalidating the
        // operation already inside the unchanged per-request executor.
        return { error: 'CAD_SESSION_CONCURRENT_ATTEMPT' }
      }
      if (typeof requestId !== 'string' || requestId.length < 1 || requestId.length > 128) {
        session.status = 'cancelled'
        session.cancel_reason = 'malformed_attempt'
        return { error: 'CAD_SESSION_INVALID_ATTEMPT' }
      }
      if (session.request_ids.includes(requestId)) {
        session.status = 'cancelled'
        session.cancel_reason = 'request_replay'
        return { error: 'CAD_SESSION_REPLAY' }
      }
      session.request_ids.push(requestId)
      session.in_flight = { request_id: requestId, step: session.next_step }
      return { step: session.next_step, workflow: session.workflow[session.next_step], attempt: session.attempts }
    })
  }

  function cancel(sessionId, reason) {
    activeSessionControllers.get(sessionId)?.controller.abort(reason)
    store.transact((state) => {
      const session = state.sessions[sessionId]
      if (session?.status === 'active') {
        session.status = 'cancelled'
        session.cancel_reason = reason
        session.in_flight = null
      }
    })
  }

  async function executeAttemptCore(input) {
    const sessionId = trustedSessionIdFrom(input)
    if (!sessionId) return safeResult('denied', 'CAD_SESSION_ID_REQUIRED')
    let request
    try {
      request = clonePlainJson(input)
    } catch {
      // The id is trusted only for selecting an existing broker-owned record;
      // malformed data can never create or alter a grant.
      let reservation
      try { reservation = reserveAttempt(sessionId, null) } catch { return safeResult('denied', 'CAD_SESSION_STATE_UNAVAILABLE', sessionId) }
      return safeResult('cancelled', reservation.error ?? 'CAD_SESSION_INVALID_ATTEMPT', sessionId)
    }

    let reservation
    try { reservation = reserveAttempt(sessionId, request.request_id) } catch (error) {
      return safeResult('denied', error?.message === 'CAD_SESSION_STATE_BUSY' ? 'CAD_SESSION_STATE_BUSY' : 'CAD_SESSION_STATE_UNAVAILABLE', sessionId)
    }
    if (reservation.error) return safeResult(
      reservation.error === 'CAD_SESSION_INVALID_ATTEMPT' || reservation.error === 'CAD_SESSION_EXPIRED' || reservation.error === 'CAD_SESSION_BUDGET_EXHAUSTED'
        ? 'cancelled' : 'denied',
      reservation.error,
      sessionId,
    )

    const expectedKeys = ['session_id', 'core_node_id', 'request_id', 'capability_id', 'arguments']
    const keys = Reflect.ownKeys(request)
    const validShape = keys.length === expectedKeys.length && keys.every((key) => typeof key === 'string' && expectedKeys.includes(key))
    if (!validShape || request.session_id !== sessionId || request.core_node_id !== coreNodeId
      || request.capability_id !== reservation.workflow.capability_id
      || canonicalCadJson(request.arguments) !== canonicalCadJson(reservation.workflow.arguments)) {
      cancel(sessionId, 'request_did_not_match_approved_step')
      return safeResult('cancelled', request.core_node_id !== coreNodeId ? 'CAD_SESSION_CORE_NODE_MISMATCH' : 'CAD_SESSION_STEP_MISMATCH', sessionId, reservation.attempt)
    }

    const executionRequest = Object.freeze({
      request_id: request.request_id,
      capability_id: reservation.workflow.capability_id,
      arguments: structuredClone(reservation.workflow.arguments),
    })
    let persistedSession
    try { persistedSession = store.inspect().sessions[sessionId] } catch {
      try { cancel(sessionId, 'session_state_unavailable') } catch {}
      return safeResult('cancelled', 'CAD_SESSION_STATE_UNAVAILABLE', sessionId, reservation.attempt)
    }
    const controller = new AbortController()
    const operationIdentity = Object.freeze({
      session_id: sessionId,
      core_node_id: coreNodeId,
      request_id: request.request_id,
      capability_id: reservation.workflow.capability_id,
      arguments_digest: digestJson(executionRequest.arguments),
      workflow_digest: persistedSession.workflow_digest,
      step: reservation.step,
      attempt: reservation.attempt,
      expires_at: persistedSession.expires_at,
    })
    const sessionReservation = Object.freeze({})
    reservationRecords.set(sessionReservation, {
      identity: operationIdentity,
      signal: controller.signal,
      validate: (candidate) => {
        if (!candidate || candidate.request_id !== operationIdentity.request_id
          || candidate.capability_id !== operationIdentity.capability_id
          || canonicalCadJson(candidate.arguments) !== canonicalCadJson(executionRequest.arguments)) return false
        return store.transact((state) => {
          const session = state.sessions[sessionId]
          return Boolean(session && session.status === 'active'
            && session.core_node_id === coreNodeId
            && session.workflow_digest === operationIdentity.workflow_digest
            && session.next_step === reservation.step
            && session.in_flight?.request_id === request.request_id
            && session.in_flight.step === reservation.step
            && readClock(now) < Date.parse(session.expires_at))
        })
      },
    })
    activeSessionControllers.set(sessionId, { requestId: request.request_id, controller })

    try {
      let execution
      let failureCode = 'CAD_SESSION_EXECUTION_FAILED'
      try {
        execution = await executeCapability(executionRequest, sessionReservation)
        const hostVerified = execution?.outcome === 'verified' && execution.verification?.verified === true
        if (!hostVerified) {
          if (typeof execution?.code === 'string' && /^[A-Z][A-Z0-9_]{1,95}$/.test(execution.code)) failureCode = execution.code
          throw new Error('unverified_result')
        }
        if (await validateCapabilityResult(reservation.workflow.capability_id, execution.result) !== true) {
          failureCode = 'CAD_SESSION_RESULT_VALIDATION_FAILED'
          throw new Error('unverified_result')
        }
      } catch {
        try { cancel(sessionId, 'execution_or_verification_failure') } catch {}
        return safeResult('cancelled', failureCode, sessionId, reservation.attempt)
      }

      try {
        const completion = store.transact((state) => {
          const session = state.sessions[sessionId]
          if (!session || session.status !== 'active' || session.in_flight?.request_id !== request.request_id
            || session.in_flight.step !== reservation.step || controller.signal.aborted) return { error: 'CAD_SESSION_CANCELLED_DURING_EXECUTION' }
          if (readClock(now) >= Date.parse(session.expires_at)) {
            session.status = 'cancelled'
            session.cancel_reason = 'expired_during_attempt'
            session.in_flight = null
            return { error: 'CAD_SESSION_EXPIRED' }
          }
          session.next_step += 1
          session.in_flight = null
          if (session.next_step === session.workflow.length) session.status = 'completed'
          return { next_step: session.next_step, status: session.status }
        })
        if (completion.error) return safeResult('cancelled', completion.error, sessionId, reservation.attempt)
        return Object.freeze({ outcome: 'verified_step', code: 'OK', session_id: sessionId, attempt: reservation.attempt, next_step: completion.next_step, session_status: completion.status, result: execution.result })
      } catch {
        return safeResult('cancelled', 'CAD_SESSION_STATE_UNAVAILABLE', sessionId, reservation.attempt)
      }
    } finally {
      if (activeSessionControllers.get(sessionId)?.controller === controller) activeSessionControllers.delete(sessionId)
    }
  }

  async function executeAttempt(input) {
    activeOperations += 1
    try { return await executeAttemptCore(input) } finally { activeOperations -= 1 }
  }

  function cancelSession(sessionId, reason = 'operator_cancelled') {
    if (typeof sessionId !== 'string' || !sessionId) return false
    cancel(sessionId, reason)
    return true
  }

  function inspectSession(sessionId) {
    const session = store.inspect().sessions[sessionId]
    if (!session) return null
    return Object.freeze({
      session_id: session.session_id,
      core_node_id: session.core_node_id,
      status: session.status,
      expires_at: session.expires_at,
      max_attempts: session.max_attempts,
      attempts: session.attempts,
      next_step: session.next_step,
      cancel_reason: session.cancel_reason ?? null,
    })
  }

  function validateOperationChallenge(challenge) {
    if (!challenge || typeof challenge !== 'object' || Array.isArray(challenge)) return false
    try {
      const session = store.inspect().sessions[challenge.session_id]
      if (!session || session.status !== 'active' || session.core_node_id !== coreNodeId
        || session.workflow_digest !== challenge.workflow_digest
        || session.in_flight?.step !== session.next_step
        || readClock(now) >= Date.parse(session.expires_at)
        || challenge.core_node_id !== coreNodeId
        || typeof challenge.request_id !== 'string' || challenge.request_id.length < 1 || challenge.request_id.length > 128
        || !/^[a-f0-9]{64}$/.test(challenge.arguments_digest ?? '')
        || !/^[a-f0-9]{64}$/.test(challenge.prepared_plan_digest ?? '')
        || Date.parse(challenge.expires_at) > Date.parse(session.expires_at)) return false
      const expected = session.workflow[session.next_step]
      return Boolean(expected && expected.capability_id === challenge.capability_id)
    } catch { return false }
  }

  function close() {
    if (activeOperations !== 0) throw new Error('CAD_SESSION_ATTEMPT_IN_PROGRESS')
    releaseBrokerLease()
  }

  return Object.freeze({ requestGrant, executeAttempt, cancelSession, inspectSession, validateOperationChallenge, close, allowedCapabilities: CAD_SESSION_CAPABILITIES })
}
