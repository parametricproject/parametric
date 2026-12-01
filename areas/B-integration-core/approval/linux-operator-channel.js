import { createHash } from 'node:crypto'
import { lstat } from 'node:fs/promises'
import { isAbsolute } from 'node:path'
import { isValidApprovalIdentityBinding } from './area-d-requester-identity.js'

const VERSION = 1
const MAX_FRAME_BYTES = 64 * 1024
const DEFAULT_TIMEOUT_MS = 30_000
const CHALLENGE_KEYS = [
  'challenge_version', 'request_id', 'invocation_id', 'attempt_budget_id', 'core_node_id', 'module_id', 'capability_id',
  'capability_version', 'input_schema_reference', 'output_schema_reference', 'arguments', 'arguments_digest',
  'prepared_plan_digest', 'declared_effects', 'disclosed_effects', 'challenge_digest', 'expires_at',
]

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const keys = Reflect.ownKeys(value)
  return keys.length === expected.length && keys.every((key) => typeof key === 'string' && expected.includes(key))
}

function digest(value) {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex')
}

function safeEqualDigest(value) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value)
}

function validateChallenge(challenge, now, timeoutMs) {
  const keys = challenge?.identity_binding === undefined ? CHALLENGE_KEYS : [...CHALLENGE_KEYS, 'identity_binding']
  if (!exactKeys(challenge, keys) || challenge.challenge_version !== 3) return false
  for (const key of ['request_id', 'invocation_id', 'attempt_budget_id', 'core_node_id', 'module_id', 'capability_id',
    'capability_version', 'input_schema_reference', 'output_schema_reference']) {
    if (typeof challenge[key] !== 'string' || challenge[key].length < 1 || challenge[key].length > 512) return false
  }
  if (!challenge.arguments || typeof challenge.arguments !== 'object' || Array.isArray(challenge.arguments)
    || !Array.isArray(challenge.declared_effects) || !Array.isArray(challenge.disclosed_effects)
    || !challenge.declared_effects.every((item) => typeof item === 'string')
    || !challenge.disclosed_effects.every((item) => typeof item === 'string')
    || !safeEqualDigest(challenge.arguments_digest) || !safeEqualDigest(challenge.prepared_plan_digest)
    || !safeEqualDigest(challenge.challenge_digest)
    || challenge.arguments_digest !== digest(challenge.arguments)
    || challenge.prepared_plan_digest !== digest({ calls: challenge.arguments.calls, approval_notes: challenge.arguments.approval_notes })) return false
  if (challenge.identity_binding !== undefined
    && (!isValidApprovalIdentityBinding(challenge.identity_binding)
      || challenge.identity_binding.core_node_id !== challenge.core_node_id
      || challenge.identity_binding.module_id !== challenge.module_id)) return false
  const unsigned = { ...challenge }
  delete unsigned.challenge_digest
  if (digest(unsigned) !== challenge.challenge_digest) return false
  const expires = Date.parse(challenge.expires_at)
  return Number.isFinite(expires) && new Date(expires).toISOString() === challenge.expires_at
    && expires > now && expires <= now + timeoutMs
}

function readFrame(socket, { timeoutMs, maxFrameBytes, signal }) {
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0)
    let expected = null
    let response
    let settled = false
    const finish = (error, value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      signal?.removeEventListener('abort', abort)
      socket.removeListener('data', onData)
      socket.removeListener('error', onError)
      socket.removeListener('end', onEnd)
      if (error) { socket.destroy(); reject(error) } else resolve(value)
    }
    const abort = () => finish(Object.assign(new Error('Operator channel cancelled.'), { code: 'APPROVAL_CANCELLED' }))
    const onError = () => finish(Object.assign(new Error('Operator channel disconnected.'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' }))
    const onEnd = () => response === undefined
      ? finish(Object.assign(new Error('Operator channel ended before a decision.'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' }))
      : finish(null, response)
    const onData = (chunk) => {
      buffer = Buffer.concat([buffer, chunk])
      if (buffer.length > maxFrameBytes + 4) return finish(Object.assign(new Error('Oversized operator frame.'), { code: 'APPROVAL_INVALID_DECISION' }))
      if (expected === null && buffer.length >= 4) {
        expected = buffer.readUInt32BE(0)
        if (expected < 1 || expected > maxFrameBytes) return finish(Object.assign(new Error('Invalid operator frame length.'), { code: 'APPROVAL_INVALID_DECISION' }))
      }
      if (expected !== null && buffer.length >= expected + 4) {
        if (buffer.length !== expected + 4) return finish(Object.assign(new Error('Unexpected trailing operator data.'), { code: 'APPROVAL_INVALID_DECISION' }))
        try { response = JSON.parse(buffer.subarray(4).toString('utf8')) }
        catch { finish(Object.assign(new Error('Malformed operator frame.'), { code: 'APPROVAL_INVALID_DECISION' })) }
      }
    }
    const timer = setTimeout(() => finish(Object.assign(new Error('Operator channel deadline expired.'), { code: 'APPROVAL_TIMEOUT' })), timeoutMs)
    timer.unref?.()
    if (signal?.aborted) return abort()
    signal?.addEventListener('abort', abort, { once: true })
    socket.on('data', onData)
    socket.once('error', onError)
    socket.once('end', onEnd)
  })
}

function encodeFrame(value, maxFrameBytes) {
  const body = Buffer.from(JSON.stringify(value), 'utf8')
  if (body.length < 1 || body.length > maxFrameBytes) throw Object.assign(new Error('Operator challenge is too large.'), { code: 'APPROVAL_INVALID_REQUEST' })
  const header = Buffer.allocUnsafe(4)
  header.writeUInt32BE(body.length)
  return Buffer.concat([header, body])
}

function writeBounded(socket, bytes, { timeoutMs, signal }) {
  return new Promise((resolve, reject) => {
    let settled = false
    const finish = (error) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      signal?.removeEventListener('abort', abort)
      socket.removeListener('error', onError)
      if (error) reject(error)
      else resolve()
    }
    const abort = () => finish(Object.assign(new Error('Operator channel cancelled.'), { code: 'APPROVAL_CANCELLED' }))
    const onError = () => finish(Object.assign(new Error('Operator channel write failed.'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' }))
    const timer = setTimeout(() => finish(Object.assign(new Error('Operator channel write deadline expired.'), { code: 'APPROVAL_TIMEOUT' })), timeoutMs)
    timer.unref?.()
    if (signal?.aborted) return abort()
    signal?.addEventListener('abort', abort, { once: true })
    socket.once('error', onError)
    try {
      socket.write(bytes, (error) => error
        ? finish(Object.assign(new Error('Operator channel write failed.'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' }))
        : finish())
    } catch {
      finish(Object.assign(new Error('Operator channel write failed.'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' }))
    }
  })
}

function connectBounded(connectAuthenticated, options) {
  return new Promise((resolve, reject) => {
    let settled = false
    let abandoned = false
    const finish = (error, value) => {
      if (settled) {
        if (abandoned) value?.socket?.destroy()
        return
      }
      settled = true
      clearTimeout(timer)
      options.signal?.removeEventListener('abort', abort)
      if (error) { abandoned = true; reject(error) } else resolve(value)
    }
    const abort = () => finish(Object.assign(new Error('Operator channel cancelled.'), { code: 'APPROVAL_CANCELLED' }))
    const timer = setTimeout(() => finish(Object.assign(new Error('Operator channel connection deadline expired.'), { code: 'APPROVAL_TIMEOUT' })), options.timeoutMs)
    timer.unref?.()
    if (options.signal?.aborted) return abort()
    options.signal?.addEventListener('abort', abort, { once: true })
    Promise.resolve().then(() => connectAuthenticated(options)).then(
      (connection) => finish(null, connection),
      (error) => finish(error?.code ? error : Object.assign(new Error('Operator channel connection failed.'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' })),
    )
  })
}

/**
 * Area B operator-channel protocol over AF_UNIX. `connectAuthenticated` is a
 * trusted platform adapter boundary: it must return the connected stream and
 * kernel-derived peer credentials bound to that exact connection. Node's
 * public net.Socket API does not provide SO_PEERCRED, so this module has no
 * insecure Node-only fallback. Fake connectors are for tests only.
 */
export function createLinuxOperatorChannel({
  socketPath,
  expectedCompanionUid,
  socketAccessPolicy,
  connectAuthenticated,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxFrameBytes = MAX_FRAME_BYTES,
  now = () => Date.now(),
} = {}) {
  const sharedGid = socketAccessPolicy?.groupGid
  const sharedMode = socketAccessPolicy !== undefined
    && socketAccessPolicy && typeof socketAccessPolicy === 'object' && !Array.isArray(socketAccessPolicy)
    && Reflect.ownKeys(socketAccessPolicy).length === 1 && Number.isInteger(sharedGid) && sharedGid >= 0
  if (process.platform !== 'linux' || typeof socketPath !== 'string' || !isAbsolute(socketPath)
    || !Number.isInteger(expectedCompanionUid) || expectedCompanionUid < 0
    || typeof connectAuthenticated !== 'function'
    || (socketAccessPolicy !== undefined && !sharedMode)
    || !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > DEFAULT_TIMEOUT_MS
    || !Number.isInteger(maxFrameBytes) || maxFrameBytes < 512 || maxFrameBytes > MAX_FRAME_BYTES
    || typeof now !== 'function') throw new TypeError('A Linux socket path and authenticated peer connector are required.')

  let closed = false
  let pending = false
  let activeController = null
  return Object.freeze({
    async requestDecision(challenge, { signal } = {}) {
      if (closed || pending) throw Object.assign(new Error('Operator channel is unavailable.'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' })
      pending = true
      const controller = new AbortController()
      activeController = controller
      const abortFromCaller = () => controller.abort(signal?.reason)
      if (signal?.aborted) abortFromCaller()
      else signal?.addEventListener('abort', abortFromCaller, { once: true })
      const channelSignal = controller.signal
      let connection
      try {
        const started = now()
        if (!Number.isFinite(started) || !validateChallenge(challenge, started, timeoutMs)) {
          throw Object.assign(new Error('Invalid or expired approval challenge.'), { code: 'APPROVAL_INVALID_REQUEST' })
        }
        if (channelSignal.aborted) throw Object.assign(new Error('Operator channel cancelled.'), { code: 'APPROVAL_CANCELLED' })
        const socketStat = await lstat(socketPath).catch(() => null)
        if (!socketStat?.isSocket() || socketStat.isSymbolicLink()
          || socketStat.uid !== expectedCompanionUid
          || (sharedMode
            ? socketStat.gid !== sharedGid || (socketStat.mode & 0o777) !== 0o660
            : (socketStat.mode & 0o077) !== 0)) {
          throw Object.assign(new Error('Operator companion socket is unavailable.'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' })
        }
        const connectDeadlineMs = Math.min(timeoutMs, Date.parse(challenge.expires_at) - now())
        connection = await connectBounded(connectAuthenticated, { socketPath, signal: channelSignal, timeoutMs: connectDeadlineMs })
        // Identity values are returned by the trusted connector, never decoded
        // from the challenge or decision payload. Tests use an explicitly fake
        // connector; production must provide a kernel-authenticated adapter.
        const peer = connection?.peerIdentity
        if (!connection?.socket || typeof connection.socket.write !== 'function'
          || !peer
          || !Number.isInteger(peer.pid) || peer.pid < 1
          || peer.uid !== expectedCompanionUid || !Number.isInteger(peer.gid) || peer.gid < 0) {
          throw Object.assign(new Error('Operator companion identity could not be authenticated.'), { code: 'APPROVAL_PEER_UNVERIFIED' })
        }
        const socket = connection.socket
        const deadlineMs = Math.min(timeoutMs, Date.parse(challenge.expires_at) - now())
        await writeBounded(socket, encodeFrame({ version: VERSION, type: 'challenge', challenge }, maxFrameBytes), { timeoutMs: deadlineMs, signal: channelSignal })
        const response = await readFrame(socket, { timeoutMs: Math.min(timeoutMs, Date.parse(challenge.expires_at) - now()), maxFrameBytes, signal: channelSignal })
        if (!exactKeys(response, ['version', 'type', 'challenge_digest', 'decision', 'decided_at'])
          || response.version !== VERSION || response.type !== 'decision'
          || response.challenge_digest !== challenge.challenge_digest
          || !['approved', 'rejected', 'escalated'].includes(response.decision)
          || typeof response.decided_at !== 'string') {
          throw Object.assign(new Error('Operator response did not match the pending challenge.'), { code: 'APPROVAL_INVALID_DECISION' })
        }
        return Object.freeze({ challenge_digest: response.challenge_digest, decision: response.decision, decided_at: response.decided_at })
      } catch (error) {
        if (error?.code) throw error
        throw Object.assign(new Error('Operator channel is unavailable.'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' })
      } finally {
        try { connection?.socket?.destroy() } catch {}
        try { await connection?.close?.() } catch {}
        signal?.removeEventListener('abort', abortFromCaller)
        activeController = null
        pending = false
      }
    },
    close() {
      closed = true
      activeController?.abort('operator-channel-closed')
    },
  })
}

/** Full challenge rendering for a visible companion; no operation fields are elided. */
export function renderOperatorChallenge(challenge) {
  return JSON.stringify(challenge, null, 2)
}

/** Test companion protocol constants; this is not a production approval UI. */
export const LINUX_OPERATOR_CHANNEL_PROTOCOL = Object.freeze({ version: VERSION, maxFrameBytes: MAX_FRAME_BYTES })
