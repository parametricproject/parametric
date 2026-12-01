import { randomUUID, createHash } from 'node:crypto'
import { chmodSync, lstatSync, unlinkSync } from 'node:fs'
import { createServer } from 'node:net'
import { join, resolve } from 'node:path'
import { createInvocationAttemptBudget } from './invocation-attempt-budget.js'
import { createTerminalHumanApprovalProvider, TerminalApprovalError } from '../execution/terminal-human-approval.js'

const VERSION = 1
const HOST_CHALLENGE_VERSION = 2
const MAX_FRAME_BYTES = 4096
const MAX_CONNECTIONS = 8
const MAX_TIMEOUT_MS = 60_000

function exactKeys(value, expected) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const keys = Reflect.ownKeys(value)
  return keys.length === expected.length && keys.every((key) => typeof key === 'string' && expected.includes(key))
}

function isSafeRuntimeDirectory(directory) {
  let stat
  try {
    stat = lstatSync(directory)
  } catch {
    return false
  }
  return stat.isDirectory()
    && !stat.isSymbolicLink()
    && (typeof process.getuid !== 'function' || stat.uid === process.getuid())
    && (stat.mode & 0o077) === 0
}

function validateChallenge(challenge, coreNodeId, binding) {
  if (!exactKeys(challenge, ['request_id', 'core_node_id', 'capability_id', 'arguments', 'arguments_digest'])) return false
  if (typeof challenge.request_id !== 'string' || challenge.request_id.length < 1 || challenge.request_id.length > 128) return false
  if (challenge.core_node_id !== coreNodeId || !binding
    || binding.coreNodeId !== coreNodeId || binding.capabilityId !== challenge.capability_id
    || binding.allowLegacyChallenge !== true || typeof binding.validateRequestArguments !== 'function') return false
  if (!challenge.arguments || typeof challenge.arguments !== 'object' || Array.isArray(challenge.arguments)) return false
  const digest = createHash('sha256').update(JSON.stringify(challenge.arguments)).digest('hex')
  try { return challenge.arguments_digest === digest && binding.validateRequestArguments(challenge.arguments) === true } catch { return false }
}

function validateHostChallenge(challenge, coreNodeId, binding, now) {
  const sessionBound = challenge?.session_id !== undefined || challenge?.workflow_digest !== undefined
  const fields = [
    'challenge_version', 'request_id', ...(sessionBound ? ['session_id'] : []), 'core_node_id',
    'capability_id', 'arguments', 'arguments_digest', 'prepared_plan_digest',
    ...(sessionBound ? ['workflow_digest'] : []), 'expires_at',
  ]
  if (!exactKeys(challenge, fields) || challenge.challenge_version !== HOST_CHALLENGE_VERSION
    || typeof challenge.request_id !== 'string' || challenge.request_id.length < 1 || challenge.request_id.length > 128
    || (sessionBound && (typeof challenge.session_id !== 'string' || challenge.session_id.length < 1 || challenge.session_id.length > 256
      || typeof challenge.workflow_digest !== 'string' || !/^[a-f0-9]{64}$/.test(challenge.workflow_digest)))
    || challenge.core_node_id !== coreNodeId || !binding
    || binding.coreNodeId !== coreNodeId || binding.capabilityId !== challenge.capability_id
    || typeof binding.validateRequestArguments !== 'function' || typeof binding.validateHostOperation !== 'function'
    || !challenge.arguments || typeof challenge.arguments !== 'object' || Array.isArray(challenge.arguments)
    || !exactKeys(challenge.arguments, ['request', 'calls', 'approval_notes']) || !challenge.arguments.request
    || typeof challenge.arguments.request !== 'object' || Array.isArray(challenge.arguments.request)
    || !Array.isArray(challenge.arguments.calls) || challenge.arguments.calls.length < 1
    || !Array.isArray(challenge.arguments.approval_notes) || challenge.arguments.approval_notes.length > 8
    || challenge.arguments.approval_notes.some((note) => typeof note !== 'string' || note.length < 1 || note.length > 512)
    || ![challenge.arguments_digest, challenge.prepared_plan_digest].every((value) => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value))) return false
  const actualArgumentsDigest = createHash('sha256').update(JSON.stringify(challenge.arguments)).digest('hex')
  const actualPlanDigest = createHash('sha256').update(JSON.stringify({
    calls: challenge.arguments.calls,
    approval_notes: challenge.arguments.approval_notes,
  })).digest('hex')
  const expiresMs = typeof challenge.expires_at === 'string' ? Date.parse(challenge.expires_at) : Number.NaN
  let registeredOperationValid = false
  try {
    registeredOperationValid = binding.validateRequestArguments(challenge.arguments.request) === true
      && binding.validateHostOperation(challenge) === true
  } catch {}
  return registeredOperationValid
    && challenge.arguments_digest === actualArgumentsDigest
    && challenge.prepared_plan_digest === actualPlanDigest
    && Number.isFinite(expiresMs) && new Date(expiresMs).toISOString() === challenge.expires_at && expiresMs > now
}

function frame(value) {
  const body = Buffer.from(JSON.stringify(value), 'utf8')
  if (body.length > MAX_FRAME_BYTES) throw new Error('oversized frame')
  const header = Buffer.allocUnsafe(4)
  header.writeUInt32BE(body.length)
  return Buffer.concat([header, body])
}

function respond(socket, value) {
  if (!socket.destroyed && socket.writable) {
    try { socket.end(frame(value)) } catch { socket.destroy() }
  }
}

function safeError(code) {
  return { version: VERSION, ok: false, code }
}

function decodeRequest(value) {
  if (!exactKeys(value, ['version', 'operation']) && !exactKeys(value, ['version', 'operation', 'challenge'])) return null
  if (value.version !== VERSION || typeof value.operation !== 'string') return null
  if (value.operation === 'consume_attempt' && exactKeys(value, ['version', 'operation'])) return value
  if (value.operation === 'request_approval' && exactKeys(value, ['version', 'operation', 'challenge'])) return value
  if (value.operation === 'request_host_approval' && exactKeys(value, ['version', 'operation', 'challenge'])) return value
  return null
}

function readOneFrame(socket, onFrame, onDisconnect) {
  let buffer = Buffer.alloc(0)
  let expectedLength = null
  let completed = false
  const timer = setTimeout(() => socket.destroy(), 5000)
  socket.on('data', (chunk) => {
    if (completed) return socket.destroy()
    buffer = Buffer.concat([buffer, chunk])
    if (buffer.length > MAX_FRAME_BYTES + 4) return socket.destroy()
    if (expectedLength === null && buffer.length >= 4) {
      expectedLength = buffer.readUInt32BE(0)
      if (expectedLength < 1 || expectedLength > MAX_FRAME_BYTES) return socket.destroy()
    }
    if (expectedLength !== null && buffer.length >= expectedLength + 4) {
      if (buffer.length !== expectedLength + 4) return socket.destroy()
      completed = true
      clearTimeout(timer)
      let parsed
      try { parsed = JSON.parse(buffer.subarray(4).toString('utf8')) } catch { return socket.destroy() }
      void onFrame(parsed)
    }
  })
  socket.once('close', () => {
    clearTimeout(timer)
    onDisconnect()
  })
  socket.once('error', () => {})
}

/**
 * Starts the mock-only Area B broker. The broker owns one invocation budget;
 * the budget file is deliberately retained on shutdown so a restart cannot
 * reset an invocation. A fresh private runtime directory is required per run.
 */
export async function createLocalApprovalBrokerServer({
  runtimeDirectory,
  coreNodeId,
  approvalTimeoutMs = 30_000,
  now = () => Date.now(),
  resolveCapabilityBinding,
  approvalProviderFactory = ({ signal }) => createTerminalHumanApprovalProvider({
    timeoutMs: approvalTimeoutMs,
    signal,
    validateOperationChallenge: (challenge) => validateHostChallenge(challenge, coreNodeId, now()),
  }),
} = {}) {
  if (typeof runtimeDirectory !== 'string' || !runtimeDirectory.startsWith('/')) throw new TypeError('An absolute private runtime directory is required.')
  if (typeof coreNodeId !== 'string' || coreNodeId.length < 1 || coreNodeId.length > 256) throw new TypeError('A trusted Core Node ID is required.')
  if (!Number.isInteger(approvalTimeoutMs) || approvalTimeoutMs < 1 || approvalTimeoutMs > MAX_TIMEOUT_MS) throw new TypeError('approvalTimeoutMs is outside the supported bound.')
  if (typeof now !== 'function' || typeof approvalProviderFactory !== 'function'
    || typeof resolveCapabilityBinding !== 'function') throw new TypeError('Broker clock, trusted capability resolver, and approval provider factory are required.')

  const directory = resolve(runtimeDirectory)
  if (!isSafeRuntimeDirectory(directory)) throw new Error('APPROVAL_RUNTIME_DIRECTORY_UNSAFE')
  const socketPath = join(directory, 'approval.sock')
  const stateFile = join(directory, 'invocation-budget.json')
  if (Buffer.byteLength(socketPath) > 100) throw new Error('APPROVAL_SOCKET_PATH_TOO_LONG')
  try {
    lstatSync(socketPath)
    throw new Error('APPROVAL_SOCKET_PATH_IN_USE')
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error
  }

  const budget = createInvocationAttemptBudget({ stateFile })
  const usedRequestIds = new Set()
  let approvalClaimed = false
  let activeApprovalController = null
  let activeApprovalSocket = null
  let listening = false
  let closed = false
  const connectedSockets = new Set()

  const server = createServer((socket) => {
    if (connectedSockets.size >= MAX_CONNECTIONS) {
      socket.destroy()
      return
    }
    connectedSockets.add(socket)
    socket.once('close', () => connectedSockets.delete(socket))
    readOneFrame(socket, async (raw) => {
      const request = decodeRequest(raw)
      if (!request) return respond(socket, safeError('INVALID_MESSAGE'))

      if (request.operation === 'consume_attempt') {
        const allowed = budget.consume()
        return respond(socket, allowed
          ? { version: VERSION, ok: true, value: { consumed: true } }
          : safeError('INVOCATION_BUDGET_EXHAUSTED'))
      }

      if (request.operation === 'request_host_approval') {
        // The host path consumes its persistent one-attempt grant atomically with
        // the approval request. Invalid, denied, timed-out, and disconnected
        // requests therefore cannot be retried against the same broker run.
        if (approvalClaimed || !budget.consume()) return respond(socket, safeError('INVOCATION_BUDGET_EXHAUSTED'))
        approvalClaimed = true
        let startedAt
        try { startedAt = now() } catch { return respond(socket, safeError('APPROVAL_CHANNEL_FAILED')) }
        let binding = null
        try { binding = resolveCapabilityBinding(coreNodeId, request.challenge?.capability_id) } catch {}
        if (!Number.isFinite(startedAt) || !binding || !validateHostChallenge(request.challenge, coreNodeId, binding, startedAt)) {
          return respond(socket, safeError('APPROVAL_INVALID_REQUEST'))
        }
        const expiresMs = Date.parse(request.challenge.expires_at)
        if (expiresMs > startedAt + approvalTimeoutMs) return respond(socket, safeError('APPROVAL_INVALID_REQUEST'))
        if (usedRequestIds.has(request.challenge.request_id)) return respond(socket, safeError('APPROVAL_REPLAY'))
        usedRequestIds.add(request.challenge.request_id)
        const controller = new AbortController()
        activeApprovalController = controller
        activeApprovalSocket = socket
        try {
          const requestHumanApproval = approvalProviderFactory({ signal: controller.signal })
          if (typeof requestHumanApproval !== 'function') throw new TerminalApprovalError('APPROVAL_CHANNEL_UNAVAILABLE')
          const approval = await requestHumanApproval(Object.freeze(request.challenge))
          const decidedAt = typeof approval?.decided_at === 'string' ? Date.parse(approval.decided_at) : Number.NaN
          const sessionBound = request.challenge.session_id !== undefined
          const expectedApprovalKeys = [
            'request_id', ...(sessionBound ? ['session_id'] : []), 'core_node_id', 'capability_id',
            'arguments_digest', 'prepared_plan_digest', ...(sessionBound ? ['workflow_digest'] : []),
            'decision', 'decided_at', 'expires_at',
          ]
          const bound = exactKeys(approval, expectedApprovalKeys)
            && approval.request_id === request.challenge.request_id
            && (!sessionBound || approval.session_id === request.challenge.session_id)
            && approval.core_node_id === coreNodeId
            && approval.capability_id === request.challenge.capability_id
            && approval.arguments_digest === request.challenge.arguments_digest
            && approval.prepared_plan_digest === request.challenge.prepared_plan_digest
            && (!sessionBound || approval.workflow_digest === request.challenge.workflow_digest)
            && approval.expires_at === request.challenge.expires_at
            && (approval.decision === 'approved' || approval.decision === 'rejected')
            && Number.isFinite(decidedAt) && decidedAt >= startedAt && decidedAt <= expiresMs && now() <= expiresMs
          if (!bound) return respond(socket, safeError('APPROVAL_INVALID_OR_EXPIRED'))
          return respond(socket, { version: VERSION, ok: true, value: { approval, expires_at: request.challenge.expires_at } })
        } catch (error) {
          const code = new Set(['APPROVAL_TIMEOUT', 'APPROVAL_CANCELLED', 'APPROVAL_CHANNEL_UNAVAILABLE', 'APPROVAL_CHANNEL_FAILED', 'APPROVAL_INVALID_RESPONSE'])
            .has(error?.code) ? error.code : 'APPROVAL_CHANNEL_UNAVAILABLE'
          return respond(socket, safeError(code))
        } finally {
          if (activeApprovalSocket === socket) {
            activeApprovalController = null
            activeApprovalSocket = null
          }
        }
      }

      if (!budget.consumed) return respond(socket, safeError('INVOCATION_REQUIRED'))
      if (approvalClaimed) return respond(socket, safeError('INVOCATION_BUDGET_EXHAUSTED'))
      approvalClaimed = true
      let binding = null
      try { binding = resolveCapabilityBinding(coreNodeId, request.challenge?.capability_id) } catch {}
      if (!validateChallenge(request.challenge, coreNodeId, binding)) return respond(socket, safeError('APPROVAL_INVALID_REQUEST'))
      if (usedRequestIds.has(request.challenge.request_id)) return respond(socket, safeError('APPROVAL_REPLAY'))
      usedRequestIds.add(request.challenge.request_id)
      const controller = new AbortController()
      activeApprovalController = controller
      activeApprovalSocket = socket
      let startedAt
      try { startedAt = now() } catch { return respond(socket, safeError('APPROVAL_CHANNEL_FAILED')) }
      if (!Number.isFinite(startedAt)) return respond(socket, safeError('APPROVAL_CHANNEL_FAILED'))
      const expiresMs = startedAt + approvalTimeoutMs
      let expiresAt
      try { expiresAt = new Date(expiresMs).toISOString() } catch { return respond(socket, safeError('APPROVAL_CHANNEL_FAILED')) }
      try {
        const requestHumanApproval = approvalProviderFactory({ signal: controller.signal })
        if (typeof requestHumanApproval !== 'function') throw new TerminalApprovalError('APPROVAL_CHANNEL_UNAVAILABLE')
        const approval = await requestHumanApproval(Object.freeze({ ...request.challenge, expires_at: expiresAt }))
        const decidedAt = typeof approval?.decided_at === 'string' ? Date.parse(approval.decided_at) : Number.NaN
        const current = now()
        const bound = approval?.request_id === request.challenge.request_id
          && approval?.core_node_id === coreNodeId
          && approval?.capability_id === request.challenge.capability_id
          && approval?.arguments_digest === request.challenge.arguments_digest
          && (approval?.decision === 'approved' || approval?.decision === 'rejected')
          && Number.isFinite(decidedAt)
          && decidedAt >= startedAt
          && decidedAt <= expiresMs
          && current <= expiresMs
        if (!bound) return respond(socket, safeError('APPROVAL_INVALID_OR_EXPIRED'))
        respond(socket, { version: VERSION, ok: true, value: { approval, expires_at: expiresAt } })
      } catch (error) {
        const code = new Set(['APPROVAL_TIMEOUT', 'APPROVAL_CANCELLED', 'APPROVAL_CHANNEL_UNAVAILABLE', 'APPROVAL_CHANNEL_FAILED', 'APPROVAL_INVALID_RESPONSE'])
          .has(error?.code) ? error.code : 'APPROVAL_CHANNEL_UNAVAILABLE'
        respond(socket, safeError(code))
      } finally {
        if (activeApprovalSocket === socket) {
          activeApprovalController = null
          activeApprovalSocket = null
        }
      }
    }, () => {
      if (activeApprovalController && activeApprovalSocket === socket) activeApprovalController.abort('client-disconnected')
    })
  })

  try {
    await new Promise((resolveListen, rejectListen) => {
      const onError = (error) => { server.removeListener('listening', onListen); rejectListen(error) }
      const onListen = () => { server.removeListener('error', onError); resolveListen() }
      server.once('error', onError)
      server.once('listening', onListen)
      server.listen(socketPath)
    })
  } catch (error) {
    budget.close()
    try { unlinkSync(stateFile) } catch {}
    throw error
  }
  listening = true
  try {
    chmodSync(socketPath, 0o600)
    const stat = lstatSync(socketPath)
    if (!stat.isSocket() || (typeof process.getuid === 'function' && stat.uid !== process.getuid()) || (stat.mode & 0o077) !== 0) {
      throw new Error('APPROVAL_SOCKET_PERMISSIONS_UNSAFE')
    }
  } catch (error) {
    await new Promise((resolveClose) => server.close(resolveClose))
    try { unlinkSync(socketPath) } catch {}
    budget.close()
    throw error
  }

  return Object.freeze({
    socketPath,
    invocationId: budget.invocationId,
    async close() {
      if (closed) return
      closed = true
      activeApprovalController?.abort('broker-shutdown')
      for (const socket of connectedSockets) socket.destroy()
      if (listening) await new Promise((resolveClose) => server.close(resolveClose))
      try { unlinkSync(socketPath) } catch {}
      budget.close()
      // Keep invocation-budget.json until the operator removes this isolated run directory.
    },
  })
}
