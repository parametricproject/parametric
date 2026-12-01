import { createHash } from 'node:crypto'
import { performance } from 'node:perf_hooks'
import Ajv2020 from 'ajv/dist/2020.js'

const CAPABILITY = Object.freeze({
  moduleId: 'freecad.application-module',
  capabilityId: 'freecad.application.status',
  version: '1.0.0',
  operation: 'get_application_status',
  inputSchemaReference: 'freecad.application.status.input.v1',
  outputSchemaReference: 'freecad.application.status.output.v1',
})

const requestSchema = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  type: 'object',
  properties: {
    request_id: { type: 'string', minLength: 1, maxLength: 128 },
    core_node_id: { type: 'string', minLength: 1, maxLength: 256 },
    capability_id: { type: 'string', minLength: 1, maxLength: 256 },
    arguments: {
      type: 'object',
      properties: {},
      required: [],
      additionalProperties: false,
    },
  },
  required: ['request_id', 'core_node_id', 'capability_id', 'arguments'],
  additionalProperties: false,
}

const approvalKeys = [
  'request_id',
  'core_node_id',
  'capability_id',
  'arguments_digest',
  'decision',
  'decided_at',
]
const MAX_APPROVAL_AGE_MS = 60_000
const DEFAULT_MAX_CONCURRENT_EXECUTIONS = 1
const MAX_CONCURRENT_EXECUTIONS = 8
const DEFAULT_MAX_REPLAY_ENTRIES = 1024
const MAX_REPLAY_ENTRIES = 4096
const DEFAULT_REPLAY_RETENTION_MS = 10 * 60 * 1000
const MAX_REPLAY_RETENTION_MS = 60 * 60 * 1000
const APPROVAL_CHANNEL_ERROR_CODES = new Set([
  'APPROVAL_TIMEOUT',
  'APPROVAL_CANCELLED',
  'APPROVAL_CHANNEL_UNAVAILABLE',
  'APPROVAL_CHANNEL_BUSY',
  'APPROVAL_CHANNEL_FAILED',
  'APPROVAL_INVALID_RESPONSE',
])

const validateRequest = new Ajv2020({ allErrors: true }).compile(requestSchema)

function cloneJsonData(value, ancestors = new Set()) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value !== 'object' || ancestors.has(value)) throw new TypeError('Expected plain JSON data.')

  const prototype = Object.getPrototypeOf(value)
  if (Array.isArray(value)) {
    if (prototype !== Array.prototype) throw new TypeError('Expected plain JSON data.')
    const result = []
    const next = new Set(ancestors).add(value)
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index))
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Expected plain JSON data.')
      result.push(cloneJsonData(descriptor.value, next))
    }
    if (Reflect.ownKeys(value).length !== value.length + 1) throw new TypeError('Expected plain JSON data.')
    return result
  }
  if (prototype !== Object.prototype && prototype !== null) throw new TypeError('Expected plain JSON data.')

  const result = {}
  const next = new Set(ancestors).add(value)
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string') throw new TypeError('Expected plain JSON data.')
    const descriptor = Object.getOwnPropertyDescriptor(value, key)
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Expected plain JSON data.')
    Object.defineProperty(result, key, {
      value: cloneJsonData(descriptor.value, next),
      enumerable: true,
      configurable: true,
      writable: true,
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

function freezeCopy(value) {
  return deepFreeze(cloneJsonData(value))
}

function safeOutcome(outcome, code, requestId) {
  return Object.freeze({ outcome, code, ...(requestId ? { request_id: requestId } : {}) })
}

function findDiscoverableCapability(discovery) {
  if (!Array.isArray(discovery)) return null
  for (const moduleEntry of discovery) {
    if (moduleEntry?.module_id !== CAPABILITY.moduleId || !Array.isArray(moduleEntry.capabilities)) continue
    const capability = moduleEntry.capabilities.find((candidate) => candidate?.capability_id === CAPABILITY.capabilityId
      && candidate.version === CAPABILITY.version
      && candidate.operation === CAPABILITY.operation
      && candidate.input_schema?.reference === CAPABILITY.inputSchemaReference
      && candidate.output_schema?.reference === CAPABILITY.outputSchemaReference)
    if (capability) return capability
  }
  return null
}

function digestArguments(argumentsValue) {
  return createHash('sha256').update(JSON.stringify(argumentsValue)).digest('hex')
}

function approvalMatches(approval, challenge) {
  if (!approval || typeof approval !== 'object' || Array.isArray(approval)) return false
  const keys = Reflect.ownKeys(approval)
  if (keys.length !== approvalKeys.length || keys.some((key) => typeof key !== 'string' || !approvalKeys.includes(key))) return false
  if (approvalKeys.some((key) => {
    const descriptor = Object.getOwnPropertyDescriptor(approval, key)
    return !descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')
  })) return false
  return approval.request_id === challenge.request_id
    && approval.core_node_id === challenge.core_node_id
    && approval.capability_id === challenge.capability_id
    && approval.arguments_digest === challenge.arguments_digest
    && (approval.decision === 'approved' || approval.decision === 'rejected')
}

/**
 * Creates the Area B-only, in-memory governance path for one mock capability.
 * Authorization and human approval are trusted injected interfaces, never request fields.
 */
export function createGovernedCapabilityExecutor({
  listDiscoverableCapabilities,
  authorizeRequest,
  requestHumanApproval,
  mockStatusHandler,
  validateMockStatusOutput,
  maxConcurrentExecutions = DEFAULT_MAX_CONCURRENT_EXECUTIONS,
  maxReplayEntries = DEFAULT_MAX_REPLAY_ENTRIES,
  replayRetentionMs = DEFAULT_REPLAY_RETENTION_MS,
  now = () => Date.now(),
  monotonicNow = () => performance.now(),
} = {}) {
  if (typeof listDiscoverableCapabilities !== 'function') {
    throw new TypeError('Governed capability execution requires the Area B discovery query.')
  }
  if (typeof now !== 'function') throw new TypeError('now must be a function.')
  if (typeof monotonicNow !== 'function') throw new TypeError('monotonicNow must be a function.')
  if (!Number.isInteger(maxConcurrentExecutions) || maxConcurrentExecutions < 1 || maxConcurrentExecutions > MAX_CONCURRENT_EXECUTIONS) {
    throw new TypeError(`maxConcurrentExecutions must be an integer between 1 and ${MAX_CONCURRENT_EXECUTIONS}.`)
  }
  if (!Number.isInteger(maxReplayEntries) || maxReplayEntries < 1 || maxReplayEntries > MAX_REPLAY_ENTRIES) {
    throw new TypeError(`maxReplayEntries must be an integer between 1 and ${MAX_REPLAY_ENTRIES}.`)
  }
  if (!Number.isInteger(replayRetentionMs) || replayRetentionMs < 1 || replayRetentionMs > MAX_REPLAY_RETENTION_MS) {
    throw new TypeError(`replayRetentionMs must be an integer between 1 and ${MAX_REPLAY_RETENTION_MS}.`)
  }

  const consumedRequestIds = new Map()
  let activeExecutions = 0

  function readWallClockMs() {
    try {
      const value = now()
      const milliseconds = value instanceof Date ? value.getTime() : value
      return Number.isFinite(milliseconds) ? milliseconds : null
    } catch {
      return null
    }
  }

  function readMonotonicMs() {
    try {
      const value = monotonicNow()
      return Number.isFinite(value) ? value : null
    } catch {
      return null
    }
  }

  function pruneExpiredRequestIds(currentTimeMs) {
    for (const [requestId, record] of consumedRequestIds) {
      if (!record.active
        && Number.isFinite(record.completedAtMs)
        && currentTimeMs >= record.completedAtMs
        && currentTimeMs - record.completedAtMs >= replayRetentionMs) {
        consumedRequestIds.delete(requestId)
      }
    }
  }

  async function execute(input) {
    let request
    try {
      request = cloneJsonData(input)
    } catch {
      return safeOutcome('invalid_arguments', 'INVALID_REQUEST_SHAPE')
    }
    if (!validateRequest(request)) return safeOutcome('invalid_arguments', 'INVALID_REQUEST')
    const requestId = request.request_id

    if (request.capability_id !== CAPABILITY.capabilityId) {
      return safeOutcome('unknown_capability', 'CAPABILITY_NOT_ALLOWLISTED', requestId)
    }

    let discovery
    try {
      discovery = listDiscoverableCapabilities()
    } catch {
      return safeOutcome('unknown_capability', 'CAPABILITY_NOT_DISCOVERABLE', requestId)
    }
    const capability = findDiscoverableCapability(discovery)
    if (!capability) {
      return safeOutcome('unknown_capability', 'CAPABILITY_NOT_DISCOVERABLE', requestId)
    }

    const acceptedAtMs = readMonotonicMs()
    if (acceptedAtMs === null) {
      return safeOutcome('replay_protection_unavailable', 'REPLAY_CLOCK_UNAVAILABLE', requestId)
    }
    pruneExpiredRequestIds(acceptedAtMs)

    if (consumedRequestIds.has(requestId)) {
      return safeOutcome('approval_invalid', 'REQUEST_ID_REUSED', requestId)
    }
    if (activeExecutions >= maxConcurrentExecutions) {
      return safeOutcome('concurrency_limit', 'MAX_CONCURRENT_EXECUTIONS', requestId)
    }
    if (consumedRequestIds.size >= maxReplayEntries) {
      return safeOutcome('replay_state_full', 'REPLAY_STATE_CAPACITY_REACHED', requestId)
    }
    consumedRequestIds.set(requestId, { active: true, completedAtMs: null })
    activeExecutions += 1

    try {
      return await executeReserved(request, requestId, capability)
    } finally {
      const record = consumedRequestIds.get(requestId)
      if (record) {
        record.active = false
        record.completedAtMs = readMonotonicMs()
      }
      activeExecutions -= 1
    }
  }

  async function executeReserved(request, requestId, capability) {

    const challenge = deepFreeze({
      request_id: request.request_id,
      core_node_id: request.core_node_id,
      capability_id: request.capability_id,
      arguments: freezeCopy(request.arguments),
      arguments_digest: digestArguments(request.arguments),
    })

    if (typeof authorizeRequest !== 'function') {
      return safeOutcome('authorization_denied', 'AUTHORIZATION_DENIED', requestId)
    }

    let authorized = false
    try {
      authorized = (await authorizeRequest(freezeCopy(request), challenge)) === true
    } catch {
      authorized = false
    }
    if (!authorized) return safeOutcome('authorization_denied', 'AUTHORIZATION_DENIED', requestId)

    if (typeof requestHumanApproval !== 'function') {
      return safeOutcome('approval_required', 'APPROVAL_REQUIRED', requestId)
    }

    let approval
    try {
      approval = await requestHumanApproval(challenge)
    } catch (error) {
      const code = APPROVAL_CHANNEL_ERROR_CODES.has(error?.code) ? error.code : 'APPROVAL_UNAVAILABLE'
      return safeOutcome('approval_required', code, requestId)
    }
    if (approval === undefined || approval === null) {
      return safeOutcome('approval_required', 'APPROVAL_REQUIRED', requestId)
    }
    let matchesChallenge = false
    try {
      matchesChallenge = approvalMatches(approval, challenge)
    } catch {
      matchesChallenge = false
    }
    if (!matchesChallenge) {
      return safeOutcome('approval_invalid', 'APPROVAL_BINDING_MISMATCH', requestId)
    }

    let approvalIsFresh = false
    try {
      const decidedAtMs = typeof approval.decided_at === 'string' ? Date.parse(approval.decided_at) : Number.NaN
      const nowMs = readWallClockMs()
      approvalIsFresh = Number.isFinite(decidedAtMs)
        && new Date(decidedAtMs).toISOString() === approval.decided_at
        && nowMs !== null
        && decidedAtMs <= nowMs
        && nowMs - decidedAtMs <= MAX_APPROVAL_AGE_MS
    } catch {
      approvalIsFresh = false
    }
    if (!approvalIsFresh) {
      return safeOutcome('approval_invalid', 'APPROVAL_STALE_OR_INVALID', requestId)
    }
    if (approval.decision === 'rejected') {
      return safeOutcome('approval_rejected', 'APPROVAL_REJECTED', requestId)
    }

    if (typeof mockStatusHandler !== 'function') {
      return safeOutcome('handler_failure', 'MOCK_HANDLER_UNAVAILABLE', requestId)
    }
    if (typeof validateMockStatusOutput !== 'function') {
      return safeOutcome('handler_failure', 'OUTPUT_VALIDATOR_UNAVAILABLE', requestId)
    }

    let result
    try {
      result = await mockStatusHandler(freezeCopy({
        request_id: request.request_id,
        core_node_id: request.core_node_id,
        arguments: request.arguments,
      }))
      result = freezeCopy(result)
    } catch {
      return safeOutcome('handler_failure', 'HANDLER_FAILED', requestId)
    }

    try {
      if (await validateMockStatusOutput(result, capability.output_schema.reference) !== true) {
        return safeOutcome('handler_failure', 'INVALID_HANDLER_RESULT', requestId)
      }
    } catch {
      return safeOutcome('handler_failure', 'OUTPUT_VALIDATION_FAILED', requestId)
    }

    return Object.freeze({
      outcome: 'dispatched',
      request_id: requestId,
      core_node_id: request.core_node_id,
      capability_id: CAPABILITY.capabilityId,
      result,
    })
  }

  return Object.freeze({ execute })
}
