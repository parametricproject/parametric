import { createHash, randomUUID } from 'node:crypto'
import { isValidApprovalIdentityBinding } from '../approval/area-d-requester-identity.js'
import { performance } from 'node:perf_hooks'
import Ajv2020 from 'ajv/dist/2020.js'
import addFormats from 'ajv-formats'
import { CAD_SESSION_CAPABILITIES } from '../approval/cad-session-policy.js'
import { getCadSessionReservationSignal, isCadSessionReservation, readCadSessionReservation, validateCadSessionReservation } from '../approval/bounded-cad-session.js'
import { createExecutionDiagnosticReporter } from './execution-diagnostics.js'

const MAX_POLICY_CALLS = 32
const MAX_EXECUTION_MS = 15 * 60 * 1000
const MAX_REPLAY_RECORDS = 4096
const MAX_APPROVAL_AGE_MS = 60_000
const MAX_APPROVAL_TIMEOUT_MS = 60_000
const MAX_CONCURRENT_OPERATIONS = 1
const ERROR_CODES = new Set([
  'SESSION_POLICY_BLOCKED',
  'POLICY_STALE',
  'POLICY_UNAVAILABLE',
  'BACKEND_UNAVAILABLE',
  'BACKEND_TIMEOUT',
  'BACKEND_CANCELLED',
  'BACKEND_PROTOCOL_ERROR',
  'BACKEND_TOOL_ERROR',
  'BACKEND_RESULT_INVALID',
  'DOCUMENT_CONTINUITY_INVALID',
  'BACKEND_CALL_FAILED',
  'BACKEND_INCOMPATIBLE',
  'INVOCATION_NOT_PERMITTED',
  'INVOCATION_ARGUMENTS_INVALID',
  'INVOCATION_BUDGET_EXHAUSTED',
  'INVOCATION_OUT_OF_ORDER',
  'EXECUTION_EXPIRED',
  'EXECUTION_CANCELLED',
  'APPROVAL_CHANNEL_UNAVAILABLE',
  'APPROVAL_CHANNEL_FAILED',
  'APPROVAL_TIMEOUT',
  'APPROVAL_CANCELLED',
  'APPROVAL_INVALID_OR_EXPIRED',
  'APPROVAL_INVALID_REQUEST',
  'APPROVAL_REPLAY',
  'INVOCATION_REQUIRED',
  'INVOCATION_STATE_UNAVAILABLE',
  'INVOCATION_JOURNAL_TRANSITION_INVALID',
  'INVOCATION_JOURNAL_WRITE_FAILED',
  'EXECUTION_OUTCOME_UNKNOWN',
])

export class AreaCExecutionError extends Error {
  constructor(code) {
    super(code)
    this.name = 'AreaCExecutionError'
    this.code = code
  }
}

function cloneJson(value, ancestors = new Set()) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value !== 'object' || ancestors.has(value)) throw new TypeError('Expected plain JSON data')
  const prototype = Object.getPrototypeOf(value)
  if (Array.isArray(value)) {
    const keys = Reflect.ownKeys(value)
    if (prototype !== Array.prototype || keys.length !== value.length + 1
      || keys.some((key) => key !== 'length' && (typeof key !== 'string' || !/^(0|[1-9]\d*)$/.test(key) || Number(key) >= value.length))) {
      throw new TypeError('Expected plain JSON data')
    }
    const next = new Set(ancestors).add(value)
    const result = []
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index))
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Expected plain JSON data')
      result.push(cloneJson(descriptor.value, next))
    }
    return result
  }
  if (prototype !== Object.prototype && prototype !== null) throw new TypeError('Expected plain JSON data')
  const result = {}
  const next = new Set(ancestors).add(value)
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string') throw new TypeError('Expected plain JSON data')
    const descriptor = Object.getOwnPropertyDescriptor(value, key)
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Expected plain JSON data')
    Object.defineProperty(result, key, {
      value: cloneJson(descriptor.value, next), enumerable: true, configurable: true, writable: true,
    })
  }
  return result
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child)
    Object.freeze(value)
  }
  return value
}

function frozenJson(value) {
  return deepFreeze(cloneJson(value))
}

function abortError(signal) {
  const codes = {
    expired: 'EXECUTION_EXPIRED',
    'budget-exhausted': 'INVOCATION_BUDGET_EXHAUSTED',
    'concurrent-invocation': 'INVOCATION_BUDGET_EXHAUSTED',
    'invocation-plan-mismatch': 'INVOCATION_OUT_OF_ORDER',
    'tool-not-permitted': 'INVOCATION_NOT_PERMITTED',
    'tool-arguments-invalid': 'INVOCATION_ARGUMENTS_INVALID',
    'policy-changed': 'SESSION_POLICY_CHANGED',
    'policy-blocked': 'SESSION_POLICY_BLOCKED',
    'policy-stale': 'POLICY_STALE',
    'admission-stale': 'ADMISSION_STALE',
    'admission-expired': 'ADMISSION_EXPIRED',
    'backend-failure': 'BACKEND_CALL_FAILED',
  }
  return new AreaCExecutionError(codes[signal.reason] ?? 'EXECUTION_CANCELLED')
}

function raceAbort(value, signal) {
  if (signal.aborted) {
    // An invoked async function may abort synchronously before returning its rejection.
    Promise.resolve(value).catch(() => {})
    return Promise.reject(abortError(signal))
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(abortError(signal))
    signal.addEventListener('abort', onAbort, { once: true })
    Promise.resolve(value).then(
      (result) => { signal.removeEventListener('abort', onAbort); resolve(result) },
      (error) => { signal.removeEventListener('abort', onAbort); reject(error) },
    )
  })
}

function digest(value) {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex')
}

function exactKeys(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const ownKeys = Reflect.ownKeys(value)
  return ownKeys.length === keys.length && ownKeys.every((key) => typeof key === 'string' && keys.includes(key))
    && keys.every((key) => {
      const descriptor = Object.getOwnPropertyDescriptor(value, key)
      return descriptor?.enumerable && Object.hasOwn(descriptor, 'value')
    })
}

function errorOutcome(code, operationId, correlationId, capabilityId) {
  return Object.freeze({
    outcome: 'failed',
    code,
    operation_id: operationId,
    correlation_id: correlationId,
    capability_id: capabilityId,
  })
}

function normalizePolicy(capabilityPolicies, areaCCapabilityMappings) {
  if (!capabilityPolicies || typeof capabilityPolicies !== 'object' || Array.isArray(capabilityPolicies)) {
    throw new TypeError('Trusted Area C capability policies are required.')
  }
  const ajv = new Ajv2020({ allErrors: true, strict: true })
  addFormats(ajv)
  const policies = new Map()
  for (const [capabilityId, input] of Object.entries(capabilityPolicies)) {
    if (!capabilityId || !input || typeof input !== 'object'
      || typeof input.version !== 'string' || input.version.length === 0
      || typeof input.inputSchemaReference !== 'string' || input.inputSchemaReference.length === 0
      || typeof input.resultSchemaReference !== 'string' || input.resultSchemaReference.length === 0
      || !Number.isInteger(input.maxCalls) || input.maxCalls < 1 || input.maxCalls > MAX_POLICY_CALLS
      || !Number.isInteger(input.maxExecutionMs) || input.maxExecutionMs < 1 || input.maxExecutionMs > MAX_EXECUTION_MS
      || !input.inputSchema || !input.resultSchema || !input.verificationSchema) {
      throw new TypeError(`Invalid trusted policy for capability ${capabilityId}.`)
    }
    const mapping = areaCCapabilityMappings?.[capabilityId]
    if (!mapping || mapping.version !== input.version || !mapping.tools || typeof mapping.tools !== 'object' || Array.isArray(mapping.tools)) {
      throw new TypeError(`Area C capability mapping is missing or incompatible for ${capabilityId}.`)
    }
    const tools = new Map()
    for (const [toolName, toolPolicy] of Object.entries(mapping.tools)) {
      if (!toolName || !toolPolicy || typeof toolPolicy !== 'object' || !toolPolicy.argumentsSchema) {
        throw new TypeError(`Invalid tool policy for capability ${capabilityId}.`)
      }
      tools.set(toolName, Object.freeze({ validateArguments: ajv.compile(toolPolicy.argumentsSchema) }))
    }
    policies.set(capabilityId, Object.freeze({
      version: input.version,
      inputSchemaReference: input.inputSchemaReference,
      resultSchemaReference: input.resultSchemaReference,
      maxCalls: input.maxCalls,
      maxExecutionMs: input.maxExecutionMs,
      validateInput: ajv.compile(input.inputSchema),
      validateResult: ajv.compile(input.resultSchema),
      validateVerification: ajv.compile(input.verificationSchema),
      tools,
    }))
  }
  if (policies.size === 0) throw new TypeError('At least one trusted capability policy is required.')
  return policies
}

function validApproval(approval, challenge, now) {
  if (challenge.challenge_version === 3 || challenge.challenge_version === 4) {
    const fields = [
      'request_id', 'invocation_id', 'core_node_id', 'module_id', 'capability_id', 'capability_version',
      'attempt_budget_id',
      'input_schema_reference', 'output_schema_reference', 'arguments_digest', 'prepared_plan_digest',
      'declared_effects', 'disclosed_effects', 'challenge_digest', 'decision', 'decided_at', 'expires_at',
      ...(challenge.identity_binding !== undefined ? ['identity_binding'] : []),
    ]
    if (!exactKeys(approval, fields) || fields.some((field) => field !== 'decision' && field !== 'decided_at' && field !== 'expires_at'
      && JSON.stringify(approval[field]) !== JSON.stringify(challenge[field]))
      || !['approved', 'rejected', 'escalated'].includes(approval.decision)) return false
    const decidedAt = typeof approval.decided_at === 'string' ? Date.parse(approval.decided_at) : Number.NaN
    return Number.isFinite(decidedAt) && new Date(decidedAt).toISOString() === approval.decided_at
      && (challenge.challenge_version === 4
        ? Date.parse(approval.expires_at) === decidedAt + challenge.grant_ttl_ms
        : approval.expires_at === challenge.expires_at)
      && decidedAt <= now && now < Date.parse(approval.expires_at)
      && now - decidedAt <= MAX_APPROVAL_AGE_MS
  }
  const sessionBound = challenge.session_id !== undefined
  const fields = [
    'request_id', ...(sessionBound ? ['session_id'] : []), 'core_node_id', 'capability_id', 'arguments_digest',
    'prepared_plan_digest', ...(sessionBound ? ['workflow_digest'] : []), 'decision', 'decided_at', 'expires_at',
  ]
  if (!exactKeys(approval, fields)) return false
  if (approval.request_id !== challenge.request_id
    || (sessionBound && approval.session_id !== challenge.session_id)
    || approval.core_node_id !== challenge.core_node_id
    || approval.capability_id !== challenge.capability_id
    || approval.arguments_digest !== challenge.arguments_digest
    || approval.prepared_plan_digest !== challenge.prepared_plan_digest
    || (sessionBound && approval.workflow_digest !== challenge.workflow_digest)
    || approval.expires_at !== challenge.expires_at
    || approval.decision !== 'approved') return false
  const decidedAt = typeof approval.decided_at === 'string' ? Date.parse(approval.decided_at) : Number.NaN
  return Number.isFinite(decidedAt)
    && new Date(decidedAt).toISOString() === approval.decided_at
    && decidedAt <= now
    && now - decidedAt <= MAX_APPROVAL_AGE_MS
    && now < Date.parse(challenge.expires_at)
}

/**
 * Area B-owned authorization and request-scoped adapter boundary for a trusted
 * Area C module. Backend transport and module functions are injected by Layer 2.
 */
export function createAreaCExecutionHost({
  coreNodeId,
  capabilityPolicies,
  module,
  transport,
  authorizeRequest,
  requestHumanApproval,
  approvalChallengeVersion = 2,
  approvalTimeoutMs = 30_000,
  approvalAttemptBudgetId,
  createInvocationState,
  indefiniteReview = false,
  recheckReview,
  checkAdmission,
  sessionPolicy,
  resolveApprovalIdentity,
  requireApprovalIdentityBinding = false,
  reserveRequest,
  resolveCapability,
  now = () => Date.now(),
  monotonicNow = () => performance.now(),
  createOperationId = randomUUID,
  shutdownDrainMs = 5000,
  onDiagnostic,
} = {}) {
  if (typeof coreNodeId !== 'string' || coreNodeId.length < 1 || coreNodeId.length > 256) throw new TypeError('Trusted Core Node identity is required.')
  if (typeof module?.prepare !== 'function' || typeof module?.execute !== 'function' || typeof module?.verify !== 'function') {
    throw new TypeError('Area C module must provide prepare, execute, and verify operations.')
  }
  if (typeof transport?.invoke !== 'function') throw new TypeError('An injected backend transport is required.')
  if (typeof authorizeRequest !== 'function' || typeof requestHumanApproval !== 'function'
    || typeof resolveCapability !== 'function') {
    throw new TypeError('Capability resolution, authorization, and human approval are required.')
  }
  if (![2, 3].includes(approvalChallengeVersion)) throw new TypeError('Unsupported approval challenge version.')
  if (!Number.isInteger(approvalTimeoutMs) || approvalTimeoutMs < 1 || approvalTimeoutMs > MAX_APPROVAL_TIMEOUT_MS) {
    throw new TypeError('Approval timeout must be an integer between 1 and 60000 milliseconds.')
  }
  if (typeof requireApprovalIdentityBinding !== 'boolean'
    || (resolveApprovalIdentity !== undefined && typeof resolveApprovalIdentity !== 'function')) {
    throw new TypeError('Approval identity resolution settings are invalid.')
  }
  if (approvalChallengeVersion === 3 && (typeof approvalAttemptBudgetId !== 'string' || !approvalAttemptBudgetId)
    && typeof createInvocationState !== 'function') {
    throw new TypeError('The composed broker attempt budget identity is required.')
  }
  if (typeof now !== 'function' || typeof monotonicNow !== 'function' || typeof createOperationId !== 'function') {
    throw new TypeError('Clock and operation identity providers must be functions.')
  }
  if (!Number.isInteger(shutdownDrainMs) || shutdownDrainMs < 1 || shutdownDrainMs > 30_000) {
    throw new TypeError('shutdownDrainMs must be an integer between 1 and 30000.')
  }

  const policies = normalizePolicy(capabilityPolicies, module.capabilityMappings)
  const reportDiagnostic = createExecutionDiagnosticReporter(onDiagnostic)
  const consumedRequests = new Set()
  const active = new Map()
  let isClosed = false

  function ensureOpen() {
    if (isClosed) throw new Error('Area C execution host is shut down.')
  }

  function start(request, sessionReservation) {
    ensureOpen()
    const operationId = createOperationId()
    if (typeof operationId !== 'string' || operationId.length < 1 || operationId.length > 128 || active.has(operationId)) {
      throw new Error('Server operation identity generation failed.')
    }
    if (active.size >= MAX_CONCURRENT_OPERATIONS) {
      return Object.freeze({
        operationId,
        completion: Promise.resolve(errorOutcome('MAX_CONCURRENT_EXECUTIONS', operationId)),
      })
    }
    const controller = new AbortController()
    const record = { controller, state: 'preparing', operationId, invocationState: null }
    const reservationSignal = getCadSessionReservationSignal(sessionReservation)
    const abortFromReservation = () => controller.abort('session-cancelled')
    reservationSignal?.addEventListener('abort', abortFromReservation, { once: true })
    active.set(operationId, record)
    const completion = run(request, record, sessionReservation).then((outcome) => {
      return finalizeInvocationJournal(record, outcome)
    }, (error) => {
      const journalOutcome = finalizeInvocationJournal(record, null)
      if (journalOutcome?.outcome === 'unknown') return journalOutcome
      throw error
    }).finally(() => {
      reservationSignal?.removeEventListener('abort', abortFromReservation)
      if (record.timer) clearTimeout(record.timer)
      record.invocationState?.journal.close()
      sessionPolicy?.finish(operationId)
      active.delete(operationId)
      record.state = 'closed'
    })
    record.completion = completion
    return Object.freeze({ operationId, completion })
  }

  function finalizeInvocationJournal(record, outcome) {
    const journal = record.invocationState?.journal
    if (!journal) return outcome
    try {
      const state = journal.record.state
      if (state === 'prepared') journal.markFailure(outcome?.code ?? 'INVOCATION_TERMINATED')
      else if (state === 'dispatch_started') {
        journal.markUnknown(outcome?.code ?? 'EXECUTION_OUTCOME_UNKNOWN')
        return Object.freeze({
          outcome: 'unknown', code: 'EXECUTION_OUTCOME_UNKNOWN', operation_id: record.operationId,
          correlation_id: journal.record.request_id, core_node_id: journal.record.core_node_id,
          capability_id: journal.record.capability_id,
        })
      } else if (state === 'unknown') {
        return Object.freeze({
          outcome: 'unknown', code: 'EXECUTION_OUTCOME_UNKNOWN', operation_id: record.operationId,
          correlation_id: journal.record.request_id, core_node_id: journal.record.core_node_id,
          capability_id: journal.record.capability_id,
        })
      }
    } catch {
      // The last durable state remains authoritative; recovery treats a
      // dispatch_started record as unknown and never resumes it.
      if (['dispatch_started', 'unknown'].includes(journal.record.state)) {
        return Object.freeze({
          outcome: 'unknown', code: 'EXECUTION_OUTCOME_UNKNOWN', operation_id: record.operationId,
          correlation_id: journal.record.request_id, core_node_id: journal.record.core_node_id,
          capability_id: journal.record.capability_id,
        })
      }
    }
    return outcome
  }

  async function run(input, record, sessionReservation) {
    let request
    try {
      request = cloneJson(input)
    } catch {
      return errorOutcome('INVALID_REQUEST', record.operationId, undefined, undefined)
    }
    if (!exactKeys(request, ['request_id', 'capability_id', 'arguments'])
      || typeof request.request_id !== 'string' || request.request_id.length < 1 || request.request_id.length > 128
      || typeof request.capability_id !== 'string' || !request.arguments || typeof request.arguments !== 'object' || Array.isArray(request.arguments)) {
      return errorOutcome('INVALID_REQUEST', record.operationId, request?.request_id, request?.capability_id)
    }
    const correlationId = request.request_id
    const sessionOperation = CAD_SESSION_CAPABILITIES.includes(request.capability_id)
    if (sessionOperation && (!isCadSessionReservation(sessionReservation) || !validateCadSessionReservation(sessionReservation, request))) {
      return errorOutcome('CAD_SESSION_RESERVATION_INVALID', record.operationId, correlationId, request.capability_id)
    }
    if (!sessionOperation && sessionReservation !== undefined) {
      return errorOutcome('CAD_SESSION_RESERVATION_INVALID', record.operationId, correlationId, request.capability_id)
    }
    const policy = policies.get(request.capability_id)
    if (!policy) return errorOutcome('CAPABILITY_NOT_ALLOWLISTED', record.operationId, correlationId, request.capability_id)
    if (sessionOperation && !validateCadSessionReservation(sessionReservation, request)) {
      return errorOutcome('CAD_SESSION_RESERVATION_INVALID', record.operationId, correlationId, request.capability_id)
    }
    const sessionIdentity = sessionOperation ? readCadSessionReservation(sessionReservation) : null
    const startedAt = monotonicNow()
    if (!Number.isFinite(startedAt)) return errorOutcome('CLOCK_UNAVAILABLE', record.operationId, correlationId, request.capability_id)
    const liveReview = indefiniteReview && !sessionOperation
    let deadlineMs = startedAt + policy.maxExecutionMs
    let expiresAt
    try { expiresAt = new Date(now() + policy.maxExecutionMs).toISOString() } catch {
      return errorOutcome('CLOCK_UNAVAILABLE', record.operationId, correlationId, request.capability_id)
    }
    record.deadlineMs = deadlineMs
    record.timer = setTimeout(() => record.controller.abort('expired'), policy.maxExecutionMs)
    record.timer.unref?.()
    let registeredCapability
    try { registeredCapability = await raceAbort(resolveCapability(request.capability_id, request.module_id), record.controller.signal) } catch { registeredCapability = null }
    if (record.controller.signal.aborted) return errorOutcome(abortError(record.controller.signal).code, record.operationId, correlationId, request.capability_id)
    if (!registeredCapability || registeredCapability.version !== policy.version
      || registeredCapability.input_schema?.reference !== policy.inputSchemaReference
      || registeredCapability.output_schema?.reference !== policy.resultSchemaReference) {
      return errorOutcome('CAPABILITY_NOT_DISCOVERABLE', record.operationId, correlationId, request.capability_id)
    }
    let identityBinding = null
    if (approvalChallengeVersion === 3 && resolveApprovalIdentity) {
      try { identityBinding = resolveApprovalIdentity(registeredCapability) } catch { identityBinding = null }
    }
    if (requireApprovalIdentityBinding && !isValidApprovalIdentityBinding(identityBinding)) {
      return errorOutcome('APPROVAL_IDENTITY_UNAVAILABLE', record.operationId, correlationId, request.capability_id)
    }
    if (identityBinding !== null && !isValidApprovalIdentityBinding(identityBinding)) {
      return errorOutcome('APPROVAL_IDENTITY_UNAVAILABLE', record.operationId, correlationId, request.capability_id)
    }
    if (!policy.validateInput(request.arguments)) return errorOutcome('INVALID_ARGUMENTS', record.operationId, correlationId, request.capability_id)
    const replayKey = `${coreNodeId}\0${request.capability_id}\0${correlationId}`
    if (consumedRequests.has(replayKey)) return errorOutcome('REQUEST_REPLAYED', record.operationId, correlationId, request.capability_id)
    if (consumedRequests.size >= MAX_REPLAY_RECORDS) return errorOutcome('REPLAY_STATE_FULL', record.operationId, correlationId, request.capability_id)
    consumedRequests.add(replayKey)
    if (createInvocationState) {
      try {
        record.invocationState = createInvocationState({
          invocationId: record.operationId,
          requestId: correlationId,
          coreNodeId,
          capabilityId: request.capability_id,
        })
      } catch (error) {
        if (error?.code === 'INVOCATION_REQUEST_REPLAYED') return errorOutcome('REQUEST_REPLAYED', record.operationId, correlationId, request.capability_id)
        return errorOutcome('INVOCATION_STATE_UNAVAILABLE', record.operationId, correlationId, request.capability_id)
      }
    }
    record.state = 'reserved'

    if(sessionPolicy){
      try{
        sessionPolicy.register(record.operationId,request.capability_id,
          ()=>record.invocationState?.journal.record.state==='dispatch_started',
          mode=>record.controller.abort(mode==='Block'?'policy-blocked':'policy-changed'))
      }catch(error){return errorOutcome(error.code??'POLICY_UNAVAILABLE',record.operationId,correlationId,request.capability_id)}
    }
    let prepared
    try {
      checkAdmission?.('review')
      prepared = frozenJson(await raceAbort(module.prepare(frozenJson(request), record.controller.signal), record.controller.signal))
    } catch {
      return errorOutcome(record.controller.signal.aborted ? abortError(record.controller.signal).code : 'PREPARATION_FAILED', record.operationId, correlationId, request.capability_id)
    }
    if (!prepared || !Array.isArray(prepared.calls) || prepared.calls.length < 1 || prepared.calls.length > policy.maxCalls
      || (prepared.approvalNotes !== undefined && (!Array.isArray(prepared.approvalNotes)
        || prepared.approvalNotes.length > 8
        || prepared.approvalNotes.some((note) => typeof note !== 'string' || note.length < 1 || note.length > 512)))) {
      return errorOutcome('PREPARATION_INVALID', record.operationId, correlationId, request.capability_id)
    }
    const preparedCalls = []
    for (const call of prepared.calls) {
      if (!exactKeys(call, ['toolName', 'arguments']) || typeof call.toolName !== 'string' || !call.arguments || typeof call.arguments !== 'object' || Array.isArray(call.arguments)) {
        return errorOutcome('PREPARATION_INVALID', record.operationId, correlationId, request.capability_id)
      }
      const tool = policy.tools.get(call.toolName)
      if (!tool) return errorOutcome('TOOL_NOT_ALLOWLISTED', record.operationId, correlationId, request.capability_id)
      if (!tool.validateArguments(call.arguments)) return errorOutcome('TOOL_ARGUMENTS_INVALID', record.operationId, correlationId, request.capability_id)
      preparedCalls.push(frozenJson(call))
    }
    if (!sessionOperation) {
      if (typeof reserveRequest !== 'function') return errorOutcome('REQUEST_RESERVATION_UNAVAILABLE', record.operationId, correlationId, request.capability_id)
      let reserved = false
      try { reserved = await raceAbort(reserveRequest(frozenJson({ core_node_id: coreNodeId, capability_id: request.capability_id, request_id: correlationId })), record.controller.signal) === true } catch {}
      if (!reserved) return errorOutcome('REQUEST_REPLAYED', record.operationId, correlationId, request.capability_id)
    }
    if (record.controller.signal.aborted) return errorOutcome('EXECUTION_CANCELLED', record.operationId, correlationId, request.capability_id)

    const approvalNotes = prepared.approvalNotes ?? []
    const approvedPlan = frozenJson({ calls: preparedCalls, approval_notes: approvalNotes })
    const approvalArguments = frozenJson({ request: request.arguments, calls: preparedCalls, approval_notes: approvalNotes })
    const argumentsDigest = digest(approvalArguments)
    const preparedPlanDigest = digest(approvedPlan)
    const approvalStartedAt = now()
    if (!Number.isFinite(approvalStartedAt)) return errorOutcome('CLOCK_UNAVAILABLE', record.operationId, correlationId, request.capability_id)
    const approvalDeadline = Math.min(
      Date.parse(expiresAt),
      approvalStartedAt + approvalTimeoutMs,
      sessionIdentity ? Date.parse(sessionIdentity.expires_at) : Number.POSITIVE_INFINITY,
    )
    if (!Number.isFinite(approvalDeadline) || approvalDeadline <= approvalStartedAt) {
      return errorOutcome('APPROVAL_INVALID_OR_EXPIRED', record.operationId, correlationId, request.capability_id)
    }
    if (liveReview && (approvalChallengeVersion !== 3 || !requireApprovalIdentityBinding || policy.maxCalls !== 1
      || typeof recheckReview !== 'function' || typeof prepared.review_target !== 'string'
      || !prepared.review_target.trim() || prepared.review_target.length > 512)) {
      return errorOutcome('PREPARATION_INVALID', record.operationId, correlationId, request.capability_id)
    }
    const approvalExpiresAt = liveReview ? null : new Date(approvalDeadline).toISOString()
    const declaredEffects = [...(module.capabilityMappings?.[request.capability_id]?.effects ?? [])].sort()
    const disclosedEffects = [...new Set(preparedCalls.flatMap((call) => module.capabilityMappings?.[request.capability_id]?.tools?.[call.toolName]?.effects ?? []))].sort()
    const challengeVersion = approvalChallengeVersion === 3 && !sessionIdentity ? 3 : 2
    const attemptBudgetId = record.invocationState?.attemptBudgetId ?? approvalAttemptBudgetId
    const challengePayload = {
      challenge_version: liveReview ? 4 : challengeVersion,
      ...(liveReview && { review_target: prepared.review_target, grant_ttl_ms: 15000 }),
      request_id: challengeVersion === 3 ? correlationId : record.operationId,
      ...(sessionIdentity ? { session_id: sessionIdentity.session_id } : {}),
      core_node_id: coreNodeId,
      ...(challengeVersion === 3 ? {
        invocation_id: record.operationId,
        attempt_budget_id: attemptBudgetId,
        module_id: registeredCapability.module_id,
        capability_version: registeredCapability.version,
        input_schema_reference: registeredCapability.input_schema.reference,
        output_schema_reference: registeredCapability.output_schema.reference,
        declared_effects: declaredEffects,
        disclosed_effects: disclosedEffects,
        ...(identityBinding ? { identity_binding: identityBinding } : {}),
      } : {}),
      capability_id: request.capability_id,
      arguments: approvalArguments,
      arguments_digest: argumentsDigest,
      prepared_plan_digest: preparedPlanDigest,
      ...(sessionIdentity ? { workflow_digest: sessionIdentity.workflow_digest } : {}),
      expires_at: approvalExpiresAt,
    }
    if (challengeVersion === 3) challengePayload.challenge_digest = digest(challengePayload)
    const challenge = frozenJson(challengePayload)
    if (record.invocationState) {
      try {
        record.invocationState.journal.bindOperation({
          attemptBudgetId,
          moduleId: registeredCapability.module_id,
          capabilityVersion: registeredCapability.version,
          inputSchemaReference: registeredCapability.input_schema.reference,
          outputSchemaReference: registeredCapability.output_schema.reference,
          argumentsDigest,
          preparedPlanDigest,
          challengeDigest: challenge.challenge_digest ?? digest(challenge),
          expiresAt: challenge.expires_at,
          pendingReview: liveReview,
          declaredEffects,
          disclosedEffects,
        })
      } catch {
        return errorOutcome('INVOCATION_JOURNAL_WRITE_FAILED', record.operationId, correlationId, request.capability_id)
      }
    }
    const authorizationRequest = frozenJson({
      request_id: correlationId,
      operation_id: record.operationId,
      core_node_id: coreNodeId,
      capability_id: request.capability_id,
      capability_version: policy.version,
      ...(sessionIdentity ? { session_id: sessionIdentity.session_id, workflow_digest: sessionIdentity.workflow_digest, session_step: sessionIdentity.step, session_attempt: sessionIdentity.attempt } : {}),
      arguments: request.arguments,
      prepared_plan: preparedCalls,
      ...(identityBinding ? { identity_binding: identityBinding } : {}),
      arguments_digest: argumentsDigest,
      expires_at: approvalExpiresAt,
    })
    const authorize = (current = authorizationRequest) => raceAbort(authorizeRequest(current, record.controller.signal), record.controller.signal)
    let authorized = false
    try {
      authorized = await authorize() === true
    } catch {
      authorized = false
    }
    if (record.controller.signal.aborted) return errorOutcome(abortError(record.controller.signal).code, record.operationId, correlationId, request.capability_id)
    if (!authorized) return errorOutcome('AUTHORIZATION_DENIED', record.operationId, correlationId, request.capability_id)

    let approval
    let approvalFailureCode = null
    try {
      if (liveReview) {
        if (!(monotonicNow() < deadlineMs) || !(now() < Date.parse(expiresAt))) {
          return errorOutcome('EXECUTION_EXPIRED', record.operationId, correlationId, request.capability_id)
        }
        clearTimeout(record.timer)
      }
      checkAdmission?.('review')
      sessionPolicy?.check(request.capability_id)
      approval = await raceAbort(requestHumanApproval(challenge, { signal: record.controller.signal }), record.controller.signal)
    } catch (error) {
      approval = null
      if (ERROR_CODES.has(error?.code)) approvalFailureCode = error.code
    }
    if (record.controller.signal.aborted) return errorOutcome(abortError(record.controller.signal).code, record.operationId, correlationId, request.capability_id)
    let approvalIsValid = false
    try { approvalIsValid = validApproval(approval, challenge, now()) } catch { approvalIsValid = false }
    if (!approvalIsValid) return errorOutcome(approvalFailureCode ?? 'APPROVAL_REQUIRED_OR_INVALID', record.operationId, correlationId, request.capability_id)
    if (approval.decision === 'rejected') {
      try { record.invocationState?.journal.setApproval('rejected') } catch {}
      return Object.freeze({
        outcome: 'approval_rejected', code: 'APPROVAL_REJECTED',
        operation_id: record.operationId, correlation_id: correlationId, capability_id: request.capability_id,
      })
    }
    if (approval.decision === 'escalated') {
      try { record.invocationState?.journal.setApproval('escalated') } catch {
        return errorOutcome('INVOCATION_JOURNAL_WRITE_FAILED', record.operationId, correlationId, request.capability_id)
      }
      return errorOutcome('APPROVAL_ESCALATED', record.operationId, correlationId, request.capability_id)
    }
    async function revalidate() {
      const signal = record.controller.signal
      const refreshed = await raceAbort(module.prepare(frozenJson(request), signal), signal)
      if (digest(frozenJson(refreshed)) !== digest(prepared)
        || await authorize(frozenJson({ ...authorizationRequest, expires_at: approval.expires_at })) !== true) throw new Error('Stale review')
      recheckReview(challenge, record.invocationState.journal.record)
      if (signal.aborted || !(now() < Date.parse(approval.expires_at)) || !(monotonicNow() < deadlineMs)) {
        throw new Error('Expired review')
      }
    }
    if (liveReview) {
      // The decision signs its own issuance time and the challenge binds its lifetime.
      expiresAt = approval.expires_at
      const remaining = Date.parse(expiresAt) - now()
      if (!(remaining > 0 && remaining <= challenge.grant_ttl_ms)) return errorOutcome('APPROVAL_INVALID_OR_EXPIRED', record.operationId, correlationId, request.capability_id)
      deadlineMs = monotonicNow() + remaining
      record.timer = setTimeout(() => record.controller.abort('expired'), Math.max(1, remaining))
      try { await revalidate() } catch {
        return errorOutcome('APPROVAL_INVALID_OR_EXPIRED', record.operationId, correlationId, request.capability_id)
      }
    }
    try { record.invocationState?.journal.setApproval('approved', liveReview ? expiresAt : undefined) } catch {
      return errorOutcome('INVOCATION_JOURNAL_WRITE_FAILED', record.operationId, correlationId, request.capability_id)
    }
    let deadlineStillValid = false
    try { deadlineStillValid = monotonicNow() < deadlineMs && Date.parse(expiresAt) > now() } catch { deadlineStillValid = false }
    if (!deadlineStillValid) {
      record.controller.abort('expired')
      return errorOutcome('EXECUTION_EXPIRED', record.operationId, correlationId, request.capability_id)
    }
    if (sessionOperation && !validateCadSessionReservation(sessionReservation, request)) {
      return errorOutcome('CAD_SESSION_RESERVATION_INVALID', record.operationId, correlationId, request.capability_id)
    }

    // This is the sole point where a request-scoped invocation authority is created.
    record.state = 'authorized'
    const identity = frozenJson({
      operationId: record.operationId,
      correlationId,
      requestDigest: argumentsDigest,
      ...(liveReview && {challengeDigest: challenge.challenge_digest}),
      ...(sessionIdentity ? { sessionId: sessionIdentity.session_id } : {}),
      coreNodeId,
      capabilityId: request.capability_id,
      capabilityVersion: policy.version,
      ...(sessionIdentity ? { workflowDigest: sessionIdentity.workflow_digest, sessionStep: sessionIdentity.step, sessionAttempt: sessionIdentity.attempt } : {}),
      expiresAt: approval.expires_at,
    })
    let reservedCalls = 0
    let nextCall = 0
    let inFlight = false
    let terminalFailure = false
    const executionController = record.controller
    const scope = Object.freeze({
      identity,
      signal: executionController.signal,
      reportDiagnostic: (stage, outcome, code, context = {}) => reportDiagnostic(stage, outcome, code, {
        ...context,
        request_id: correlationId,
        invocation_id: record.operationId,
        core_node_id: coreNodeId,
        capability_id: request.capability_id,
      }),
      invoke: async (toolName, argumentsValue, options = {}) => {
        if (!['authorized', 'executing'].includes(record.state) || terminalFailure || isClosed) throw new AreaCExecutionError('EXECUTION_CANCELLED')
        if (executionController.signal.aborted) throw new AreaCExecutionError('EXECUTION_CANCELLED')
        if (sessionOperation && !validateCadSessionReservation(sessionReservation, request)) {
          terminalFailure = true
          executionController.abort('session-cancelled')
          throw new AreaCExecutionError('EXECUTION_CANCELLED')
        }
        if (monotonicNow() >= deadlineMs || Date.parse(expiresAt) <= now()) {
          executionController.abort('expired')
          terminalFailure = true
          throw new AreaCExecutionError('EXECUTION_EXPIRED')
        }
        reservedCalls += 1
        if (reservedCalls > policy.maxCalls) {
          terminalFailure = true
          executionController.abort('budget-exhausted')
          throw new AreaCExecutionError('INVOCATION_BUDGET_EXHAUSTED')
        }
        if (inFlight) {
          terminalFailure = true
          executionController.abort('concurrent-invocation')
          throw new AreaCExecutionError('INVOCATION_BUDGET_EXHAUSTED')
        }
        const expected = preparedCalls[nextCall]
        let safeArguments
        try { safeArguments = frozenJson(argumentsValue) } catch {
          terminalFailure = true
          executionController.abort('tool-arguments-invalid')
          throw new AreaCExecutionError('INVOCATION_ARGUMENTS_INVALID')
        }
        const tool = policy.tools.get(toolName)
        if (!tool) {
          terminalFailure = true
          executionController.abort('tool-not-permitted')
          throw new AreaCExecutionError('INVOCATION_NOT_PERMITTED')
        }
        if (!tool.validateArguments(safeArguments)) {
          terminalFailure = true
          executionController.abort('tool-arguments-invalid')
          throw new AreaCExecutionError('INVOCATION_ARGUMENTS_INVALID')
        }
        if (!expected || expected.toolName !== toolName || JSON.stringify(expected.arguments) !== JSON.stringify(safeArguments)) {
          terminalFailure = true
          executionController.abort('invocation-plan-mismatch')
          throw new AreaCExecutionError('INVOCATION_OUT_OF_ORDER')
        }
        inFlight = true
        try {
          if (liveReview) {
            try { await revalidate() } catch { throw new AreaCExecutionError('APPROVAL_INVALID_OR_EXPIRED') }
          }
          const remainingMs = liveReview ? policy.maxExecutionMs : Math.floor(deadlineMs - monotonicNow())
          const timeoutMs = options.timeoutMs ?? Math.min(30_000, remainingMs)
          if (remainingMs < 1 || !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > remainingMs) {
            throw new AreaCExecutionError('EXECUTION_EXPIRED')
          }
          if (executionController.signal.aborted || isClosed) throw new AreaCExecutionError('EXECUTION_CANCELLED')
          try {
            checkAdmission?.('dispatch')
            sessionPolicy?.check(request.capability_id)
          } catch (error) {
            // Preserve the trusted fence's reason across the outer abort race.
            if (sessionPolicy && error?.code?.startsWith('POLICY_')) executionController.abort('policy-stale')
            if (error?.code === 'SESSION_POLICY_BLOCKED') executionController.abort('policy-blocked')
            if (error?.code === 'ADMISSION_STALE') executionController.abort('admission-stale')
            if (error?.code === 'ADMISSION_EXPIRED') executionController.abort('admission-expired')
            throw error
          }
          try { record.invocationState?.journal.beginDispatch() } catch {
            throw new AreaCExecutionError('INVOCATION_JOURNAL_WRITE_FAILED')
          }
          if (liveReview) {
            // A synchronous durability barrier can itself take us past the grant deadline.
            if (monotonicNow() >= deadlineMs || now() >= Date.parse(expiresAt)) throw new AreaCExecutionError('EXECUTION_EXPIRED')
            clearTimeout(record.timer)
            record.timer = setTimeout(() => executionController.abort('expired'), policy.maxExecutionMs)
          }
          const result = await raceAbort(transport.invoke(toolName, safeArguments, {
            signal: executionController.signal,
            timeoutMs,
            identity,
          }), executionController.signal)
          const safeResult = frozenJson(result)
          nextCall += 1
          return safeResult
        } catch (error) {
          terminalFailure = true
          if (executionController.signal.reason === 'admission-stale') throw abortError(executionController.signal)
          executionController.abort('backend-failure')
          if (executionController.signal.aborted && executionController.signal.reason !== 'backend-failure') {
            const code = executionController.signal.reason === 'expired' ? 'EXECUTION_EXPIRED' : 'EXECUTION_CANCELLED'
            throw new AreaCExecutionError(code)
          }
          const code = ERROR_CODES.has(error?.code) ? error.code : 'BACKEND_CALL_FAILED'
          throw new AreaCExecutionError(code)
        } finally {
          inFlight = false
        }
      },
    })

    record.state = 'executing'
    let result
    try {
      result = frozenJson(await raceAbort(module.execute(prepared, scope), record.controller.signal))
    } catch (error) {
      const code = record.controller.signal.aborted && record.controller.signal.reason === 'backend-failure'
        ? (ERROR_CODES.has(error?.code) ? error.code : 'BACKEND_CALL_FAILED')
        : record.controller.signal.aborted
          ? abortError(record.controller.signal).code
        : ERROR_CODES.has(error?.code) ? error.code : 'AREA_C_EXECUTION_FAILED'
      return errorOutcome(code, record.operationId, correlationId, request.capability_id)
    }
    if (record.controller.signal.aborted) {
      return errorOutcome(abortError(record.controller.signal).code, record.operationId, correlationId, request.capability_id)
    }
    if (sessionOperation && !validateCadSessionReservation(sessionReservation, request)) {
      return errorOutcome('CAD_SESSION_RESERVATION_INVALID', record.operationId, correlationId, request.capability_id)
    }
    if (nextCall !== preparedCalls.length || !policy.validateResult(result)) {
      reportDiagnostic('area_c_schema_validation', 'failed', 'EXECUTION_RESULT_INVALID')
      return errorOutcome('EXECUTION_RESULT_INVALID', record.operationId, correlationId, request.capability_id)
    }
    reportDiagnostic('area_c_schema_validation', 'passed')

    record.state = 'verifying'
    let verification
    try {
      verification = frozenJson(await raceAbort(module.verify(prepared, result, scope), record.controller.signal))
    } catch {
      reportDiagnostic('area_c_positive_verification', 'failed', 'VERIFICATION_FAILED')
      return errorOutcome(record.controller.signal.aborted ? abortError(record.controller.signal).code : 'VERIFICATION_FAILED', record.operationId, correlationId, request.capability_id)
    }
    if (!policy.validateVerification(verification) || verification.verified !== true || record.controller.signal.aborted
      || (sessionOperation && !validateCadSessionReservation(sessionReservation, request))) {
      reportDiagnostic('area_c_positive_verification', 'failed', 'VERIFICATION_FAILED')
      return errorOutcome('VERIFICATION_FAILED', record.operationId, correlationId, request.capability_id)
    }
    reportDiagnostic('area_c_positive_verification', 'passed')
    try { record.invocationState?.journal.markVerified(result, verification) } catch {
      return errorOutcome('EXECUTION_OUTCOME_UNKNOWN', record.operationId, correlationId, request.capability_id)
    }
    record.state = 'verified'
    return Object.freeze({
      outcome: 'verified',
      operation_id: record.operationId,
      correlation_id: correlationId,
      core_node_id: coreNodeId,
      ...(sessionIdentity ? { session_id: sessionIdentity.session_id } : {}),
      capability_id: request.capability_id,
      capability_version: policy.version,
      result,
      verification,
    })
  }

  async function cancel(operationId, reason = 'cancelled') {
    const record = active.get(operationId)
    if (!record) return Object.freeze({ outcome: 'unknown', operation_id: operationId })
    if (!record.controller.signal.aborted) record.controller.abort(String(reason).slice(0, 64))
    record.state = 'cancelled'
    return Object.freeze({ outcome: 'requested', operation_id: operationId })
  }

  async function close() {
    if (isClosed) return Object.freeze({ cleanupErrors: [] })
    isClosed = true
    for (const record of active.values()) {
      if (!record.controller.signal.aborted) record.controller.abort('runtime-shutdown')
      record.state = 'cancelled'
    }
    const pending = [...active.values()].map((record) => record.completion).filter(Boolean)
    let timer
    const drained = await Promise.race([
      Promise.allSettled(pending).then(() => true),
      new Promise((resolve) => { timer = setTimeout(() => resolve(false), shutdownDrainMs) }),
    ])
    if (timer) clearTimeout(timer)
    return Object.freeze({ cleanupErrors: drained ? [] : [new Error('Area C execution host shutdown drain timed out.')] })
  }

  function validateResult(capabilityId, result) {
    const policy = policies.get(capabilityId)
    if (!policy) return false
    try { return policy.validateResult(result) === true } catch { return false }
  }

  return Object.freeze({ start, cancel, close, validateResult, status: () => Object.freeze({ closed: isClosed, active: active.size }) })
}
