import { createConnection } from 'node:net'
import { lstatSync } from 'node:fs'

const VERSION = 1
const MAX_FRAME_BYTES = 4096
const DEFAULT_TIMEOUT_MS = 35_000

export class ApprovalBrokerClientError extends Error {
  constructor(code) {
    super(code)
    this.name = 'ApprovalBrokerClientError'
    this.code = code
  }
}

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const keys = Reflect.ownKeys(value)
  return keys.length === expected.length && keys.every((key) => typeof key === 'string' && expected.includes(key))
}

function encode(value) {
  const body = Buffer.from(JSON.stringify(value), 'utf8')
  if (body.length < 1 || body.length > MAX_FRAME_BYTES) throw new ApprovalBrokerClientError('APPROVAL_CHANNEL_FAILED')
  const header = Buffer.allocUnsafe(4)
  header.writeUInt32BE(body.length)
  return Buffer.concat([header, body])
}

function request(socketPath, value, timeoutMs, signal) {
  return new Promise((resolve, reject) => {
    let settled = false
    let buffer = Buffer.alloc(0)
    let expectedLength = null
    const socket = createConnection({ path: socketPath })
    const timer = setTimeout(() => finish(new ApprovalBrokerClientError('APPROVAL_TIMEOUT')), timeoutMs)
    const onAbort = () => finish(new ApprovalBrokerClientError('APPROVAL_CANCELLED'))

    if (signal?.aborted) return onAbort()
    signal?.addEventListener('abort', onAbort, { once: true })

    function finish(error, result) {
      if (settled) return
      settled = true
      clearTimeout(timer)
      signal?.removeEventListener('abort', onAbort)
      socket.destroy()
      if (error) reject(error)
      else resolve(result)
    }

    socket.setTimeout(timeoutMs, () => finish(new ApprovalBrokerClientError('APPROVAL_TIMEOUT')))
    socket.once('connect', () => {
      try { socket.write(encode(value)) } catch { finish(new ApprovalBrokerClientError('APPROVAL_CHANNEL_FAILED')) }
    })
    socket.on('data', (chunk) => {
      if (settled) return
      buffer = Buffer.concat([buffer, chunk])
      if (buffer.length > MAX_FRAME_BYTES + 4) return finish(new ApprovalBrokerClientError('APPROVAL_CHANNEL_FAILED'))
      if (expectedLength === null && buffer.length >= 4) {
        expectedLength = buffer.readUInt32BE(0)
        if (expectedLength < 1 || expectedLength > MAX_FRAME_BYTES) return finish(new ApprovalBrokerClientError('APPROVAL_CHANNEL_FAILED'))
      }
      if (expectedLength !== null && buffer.length >= expectedLength + 4) {
        if (buffer.length !== expectedLength + 4) return finish(new ApprovalBrokerClientError('APPROVAL_CHANNEL_FAILED'))
        let response
        try { response = JSON.parse(buffer.subarray(4).toString('utf8')) } catch { return finish(new ApprovalBrokerClientError('APPROVAL_CHANNEL_FAILED')) }
        finish(null, response)
      }
    })
    socket.once('error', () => finish(new ApprovalBrokerClientError('APPROVAL_CHANNEL_UNAVAILABLE')))
    socket.once('end', () => {
      if (!settled) finish(new ApprovalBrokerClientError('APPROVAL_CHANNEL_FAILED'))
    })
    socket.once('close', () => {
      if (!settled) finish(new ApprovalBrokerClientError('APPROVAL_CHANNEL_FAILED'))
    })
  })
}

function decodeResponse(response) {
  if (!response || typeof response !== 'object' || Array.isArray(response) || response.version !== VERSION) {
    throw new ApprovalBrokerClientError('APPROVAL_CHANNEL_FAILED')
  }
  if (response.ok === false && exactKeys(response, ['version', 'ok', 'code']) && typeof response.code === 'string') {
    const known = new Set([
      'INVOCATION_BUDGET_EXHAUSTED', 'INVOCATION_REQUIRED', 'INVALID_MESSAGE', 'APPROVAL_INVALID_REQUEST',
      'APPROVAL_REPLAY', 'APPROVAL_INVALID_OR_EXPIRED', 'APPROVAL_TIMEOUT', 'APPROVAL_CANCELLED',
      'APPROVAL_CHANNEL_UNAVAILABLE', 'APPROVAL_CHANNEL_FAILED', 'APPROVAL_INVALID_RESPONSE',
    ])
    throw new ApprovalBrokerClientError(known.has(response.code) ? response.code : 'APPROVAL_CHANNEL_FAILED')
  }
  if (response.ok !== true || !exactKeys(response, ['version', 'ok', 'value'])) {
    throw new ApprovalBrokerClientError('APPROVAL_CHANNEL_FAILED')
  }
  return response.value
}

/** Client for the trusted Area B broker; no approval decision is accepted from its caller. */
export function createLocalApprovalBrokerClient({ socketPath, timeoutMs = DEFAULT_TIMEOUT_MS, now = () => Date.now() } = {}) {
  if (typeof socketPath !== 'string' || !socketPath.startsWith('/')) throw new TypeError('An absolute broker socket path is required.')
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60_000) throw new TypeError('timeoutMs is outside the supported bound.')
  if (typeof now !== 'function') throw new TypeError('now must be a function.')

  function verifySocketPath() {
    let stat
    try { stat = lstatSync(socketPath) } catch { throw new ApprovalBrokerClientError('APPROVAL_CHANNEL_UNAVAILABLE') }
    if (!stat.isSocket()
      || (typeof process.getuid === 'function' && stat.uid !== process.getuid())
      || (stat.mode & 0o077) !== 0) throw new ApprovalBrokerClientError('APPROVAL_CHANNEL_UNAVAILABLE')
  }

  return Object.freeze({
    async consumeAttempt() {
      verifySocketPath()
      const value = decodeResponse(await request(socketPath, { version: VERSION, operation: 'consume_attempt' }, timeoutMs))
      if (!exactKeys(value, ['consumed']) || value.consumed !== true) throw new ApprovalBrokerClientError('INVOCATION_BUDGET_EXHAUSTED')
      return true
    },
    async requestHumanApproval(challenge) {
      verifySocketPath()
      const value = decodeResponse(await request(socketPath, { version: VERSION, operation: 'request_approval', challenge }, timeoutMs))
      if (!exactKeys(value, ['approval', 'expires_at']) || !value.approval || typeof value.approval !== 'object') {
        throw new ApprovalBrokerClientError('APPROVAL_CHANNEL_FAILED')
      }
      const expiresAt = typeof value.expires_at === 'string' ? Date.parse(value.expires_at) : Number.NaN
      if (!Number.isFinite(expiresAt) || now() > expiresAt) throw new ApprovalBrokerClientError('APPROVAL_TIMEOUT')
      return value.approval
    },
    async requestOperationApproval(challenge, { signal } = {}) {
      verifySocketPath()
      const value = decodeResponse(await request(socketPath, {
        version: VERSION, operation: 'request_host_approval', challenge,
      }, timeoutMs, signal))
      if (!exactKeys(value, ['approval', 'expires_at']) || !value.approval || typeof value.approval !== 'object') {
        throw new ApprovalBrokerClientError('APPROVAL_CHANNEL_FAILED')
      }
      const sessionBound = challenge?.session_id !== undefined
      const expectedKeys = [
        'request_id', ...(sessionBound ? ['session_id'] : []), 'core_node_id', 'capability_id',
        'arguments_digest', 'prepared_plan_digest', ...(sessionBound ? ['workflow_digest'] : []),
        'decision', 'decided_at', 'expires_at',
      ]
      const approval = value.approval
      if (!exactKeys(approval, expectedKeys)
        || approval.request_id !== challenge.request_id
        || (sessionBound && approval.session_id !== challenge.session_id)
        || approval.core_node_id !== challenge.core_node_id
        || approval.capability_id !== challenge.capability_id
        || approval.arguments_digest !== challenge.arguments_digest
        || approval.prepared_plan_digest !== challenge.prepared_plan_digest
        || (sessionBound && approval.workflow_digest !== challenge.workflow_digest)
        || approval.expires_at !== challenge.expires_at
        || !['approved', 'rejected'].includes(approval.decision)) {
        throw new ApprovalBrokerClientError('APPROVAL_INVALID_OR_EXPIRED')
      }
      const decidedAt = typeof approval.decided_at === 'string' ? Date.parse(approval.decided_at) : Number.NaN
      const expiresAt = typeof value.expires_at === 'string' ? Date.parse(value.expires_at) : Number.NaN
      const current = now()
      if (!Number.isFinite(decidedAt) || !Number.isFinite(expiresAt) || current > expiresAt || decidedAt > expiresAt) {
        throw new ApprovalBrokerClientError('APPROVAL_TIMEOUT')
      }
      return approval
    },
  })
}
