import { createHash } from 'node:crypto'
import { open } from 'node:fs/promises'
import { createInterface } from 'node:readline/promises'
import { isatty } from 'node:tty'

const STATUS_CAPABILITY_ID = 'freecad.application.status'
const MAX_APPROVAL_TIMEOUT_MS = 5 * 60 * 1000

export class TerminalApprovalError extends Error {
  constructor(code) {
    super(code)
    this.name = 'TerminalApprovalError'
    this.code = code
  }
}

async function openControllingTerminal() {
  let handle
  try {
    handle = await open('/dev/tty', 'r+')
    if (!isatty(handle.fd)) {
      await handle.close()
      throw new TerminalApprovalError('APPROVAL_CHANNEL_UNAVAILABLE')
    }
    const input = handle.createReadStream({ autoClose: false })
    const output = handle.createWriteStream({ autoClose: false })
    let closed = false
    return Object.freeze({
      isTerminal: true,
      input,
      output,
      close: async () => {
        if (closed) return
        closed = true
        input.destroy()
        output.destroy()
        await handle.close()
      },
    })
  } catch (error) {
    if (handle) {
      try { await handle.close() } catch {}
    }
    if (error instanceof TerminalApprovalError) throw error
    throw new TerminalApprovalError('APPROVAL_CHANNEL_UNAVAILABLE')
  }
}

function challengeIsValid(challenge) {
  if (!challenge || typeof challenge !== 'object' || Array.isArray(challenge)) return false
  const expectedKeys = ['request_id', 'core_node_id', 'capability_id', 'arguments', 'arguments_digest']
  const keys = Reflect.ownKeys(challenge)
  const hasExpiry = keys.includes('expires_at')
  const allowedKeys = hasExpiry ? [...expectedKeys, 'expires_at'] : expectedKeys
  if (keys.length !== allowedKeys.length || keys.some((key) => typeof key !== 'string' || !allowedKeys.includes(key))) return false
  if (allowedKeys.some((key) => {
    const descriptor = Object.getOwnPropertyDescriptor(challenge, key)
    return !descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')
  })) return false
  if (typeof challenge.request_id !== 'string' || challenge.request_id.length < 1 || challenge.request_id.length > 128) return false
  if (typeof challenge.core_node_id !== 'string' || challenge.core_node_id.length < 1 || challenge.core_node_id.length > 256) return false
  if (challenge.capability_id !== STATUS_CAPABILITY_ID) return false
  if (!challenge.arguments || typeof challenge.arguments !== 'object' || Array.isArray(challenge.arguments)) return false
  if (Reflect.ownKeys(challenge.arguments).length !== 0) return false
  const expectedDigest = createHash('sha256').update(JSON.stringify(challenge.arguments)).digest('hex')
  if (challenge.arguments_digest !== expectedDigest) return false
  if (hasExpiry) {
    const expiryMs = typeof challenge.expires_at === 'string' ? Date.parse(challenge.expires_at) : Number.NaN
    if (!Number.isFinite(expiryMs) || new Date(expiryMs).toISOString() !== challenge.expires_at) return false
  }
  return true
}

function operationChallengeIsValid(challenge, validateOperationChallenge, now) {
  const sessionBound = challenge?.session_id !== undefined || challenge?.workflow_digest !== undefined
  const fields = [
    'challenge_version', 'request_id', ...(sessionBound ? ['session_id'] : []), 'core_node_id', 'capability_id', 'arguments',
    'arguments_digest', 'prepared_plan_digest', ...(sessionBound ? ['workflow_digest'] : []), 'expires_at',
  ]
  if (!challenge || typeof challenge !== 'object' || Array.isArray(challenge)) return false
  const keys = Reflect.ownKeys(challenge)
  if (keys.length !== fields.length || keys.some((key) => typeof key !== 'string' || !fields.includes(key))) return false
  if (challenge.challenge_version !== 2) return false
  if (fields.some((key) => {
    const descriptor = Object.getOwnPropertyDescriptor(challenge, key)
    return !descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')
  })) return false
  if ([challenge.request_id, ...(sessionBound ? [challenge.session_id] : []), challenge.core_node_id, challenge.capability_id].some((value) =>
    typeof value !== 'string' || value.length < 1 || value.length > 256)) return false
  if (sessionBound && typeof challenge.workflow_digest !== 'string') return false
  if (!challenge.arguments || typeof challenge.arguments !== 'object' || Array.isArray(challenge.arguments)) return false
  if (Reflect.ownKeys(challenge.arguments).length !== 3
    || !Object.hasOwn(challenge.arguments, 'request') || !Object.hasOwn(challenge.arguments, 'calls')
    || !Array.isArray(challenge.arguments.calls) || !Array.isArray(challenge.arguments.approval_notes)
    || challenge.arguments.approval_notes.length > 8
    || challenge.arguments.approval_notes.some((note) => typeof note !== 'string' || note.length < 1 || note.length > 512)) return false
  if (![challenge.arguments_digest, challenge.prepared_plan_digest, ...(sessionBound ? [challenge.workflow_digest] : [])].every((value) =>
    typeof value === 'string' && /^[a-f0-9]{64}$/.test(value))) return false
  const actualArgumentsDigest = createHash('sha256').update(JSON.stringify(challenge.arguments)).digest('hex')
  const actualPlanDigest = createHash('sha256').update(JSON.stringify({
    calls: challenge.arguments.calls,
    approval_notes: challenge.arguments.approval_notes,
  })).digest('hex')
  if (actualArgumentsDigest !== challenge.arguments_digest || actualPlanDigest !== challenge.prepared_plan_digest) return false
  const expiresAt = Date.parse(challenge.expires_at)
  if (!Number.isFinite(expiresAt) || new Date(expiresAt).toISOString() !== challenge.expires_at || expiresAt <= now) return false
  if (sessionBound) {
    try { return validateOperationChallenge?.(challenge) === true } catch { return false }
  }
  return true
}

function terminalPrompt(challenge, timeoutMs, operationApproval = false) {
  if (operationApproval) {
    return [
      '', 'PARAMETRIC AREA B — OPERATION APPROVAL REQUIRED',
      `Core Node ID: ${JSON.stringify(challenge.core_node_id)}`,
      ...(challenge.session_id ? [`Session ID: ${JSON.stringify(challenge.session_id)}`] : []),
      `Operation ID: ${JSON.stringify(challenge.request_id)}`,
      `Capability: ${JSON.stringify(challenge.capability_id)}`,
      `Validated arguments, prepared calls, and backend execution notes: ${JSON.stringify(challenge.arguments)}`,
      `Arguments SHA-256: ${challenge.arguments_digest}`,
      `Prepared plan SHA-256: ${challenge.prepared_plan_digest}`,
      ...(challenge.workflow_digest ? [`Approved workflow SHA-256: ${challenge.workflow_digest}`] : []),
      `Expires at: ${challenge.expires_at}`,
      `Type approve or deny within ${Math.ceil(timeoutMs / 1000)} seconds: `,
    ].join('\n')
  }
  return [
    '',
    'PARAMETRIC AREA B — HUMAN APPROVAL REQUIRED',
    `Request ID: ${JSON.stringify(challenge.request_id)}`,
    `Core Node ID: ${JSON.stringify(challenge.core_node_id)}`,
    `Capability: ${STATUS_CAPABILITY_ID}`,
    `Validated arguments: ${JSON.stringify(challenge.arguments)}`,
    `Arguments SHA-256: ${challenge.arguments_digest}`,
    ...(challenge.expires_at ? [`Expires at: ${challenge.expires_at}`] : []),
    `Type approve or deny within ${Math.ceil(timeoutMs / 1000)} seconds: `,
  ].join('\n')
}

function approvalRecord(challenge, decision, now, operationApproval = false) {
  let decidedAt
  try {
    const time = now()
    const date = time instanceof Date ? time : new Date(time)
    if (!Number.isFinite(date.getTime())) throw new Error('invalid clock')
    decidedAt = date.toISOString()
  } catch {
    throw new TerminalApprovalError('APPROVAL_CHANNEL_FAILED')
  }
  const record = {
    request_id: challenge.request_id,
    core_node_id: challenge.core_node_id,
    capability_id: challenge.capability_id,
    arguments_digest: challenge.arguments_digest,
    decision,
    decided_at: decidedAt,
  }
  if (operationApproval) {
    record.prepared_plan_digest = challenge.prepared_plan_digest
    record.expires_at = challenge.expires_at
    if (challenge.session_id !== undefined) {
      record.session_id = challenge.session_id
      record.workflow_digest = challenge.workflow_digest
    }
  }
  return Object.freeze(record)
}

/**
 * Creates a local approval callback that reads only from the controlling TTY.
 * It never consumes the AI/MCP process stdin or writes request data to stdout.
 */
export function createTerminalHumanApprovalProvider({
  timeoutMs = 30_000,
  signal,
  now = () => new Date(),
  openTerminal = openControllingTerminal,
  validateOperationChallenge,
} = {}) {
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_APPROVAL_TIMEOUT_MS) {
    throw new TypeError(`timeoutMs must be an integer between 1 and ${MAX_APPROVAL_TIMEOUT_MS}.`)
  }
  if (signal !== undefined && (typeof signal?.addEventListener !== 'function' || typeof signal?.removeEventListener !== 'function')) {
    throw new TypeError('signal must be an AbortSignal when supplied.')
  }
  if (typeof now !== 'function' || typeof openTerminal !== 'function') {
    throw new TypeError('now and openTerminal must be functions.')
  }

  let promptActive = false

  return async function requestHumanApproval(challenge, callOptions = {}) {
    if (promptActive) throw new TerminalApprovalError('APPROVAL_CHANNEL_BUSY')
    const operationApproval = !challengeIsValid(challenge)
    let currentTime
    try {
      const value = now()
      currentTime = value instanceof Date ? value.getTime() : new Date(value).getTime()
    } catch { currentTime = Number.NaN }
    const validChallenge = operationApproval
      ? operationChallengeIsValid(challenge, validateOperationChallenge, currentTime)
      : challengeIsValid(challenge)
    if (!validChallenge) throw new TerminalApprovalError('APPROVAL_CHANNEL_FAILED')
    const signals = [signal, callOptions.signal].filter(Boolean)
    if (signals.some((candidate) => candidate.aborted)) throw new TerminalApprovalError('APPROVAL_CANCELLED')

    promptActive = true
    let terminal
    let interfaceInstance
    let timer
    let controller
    let inputErrorHandler
    let outputErrorHandler
    const externalAbortHandlers = []
    try {
      try {
        terminal = await openTerminal()
      } catch (error) {
        if (error instanceof TerminalApprovalError) throw error
        throw new TerminalApprovalError('APPROVAL_CHANNEL_UNAVAILABLE')
      }
      if (!terminal?.isTerminal
        || !terminal.input
        || !terminal.output
        || typeof terminal.close !== 'function') {
        throw new TerminalApprovalError('APPROVAL_CHANNEL_UNAVAILABLE')
      }
      if (signals.some((candidate) => candidate.aborted)) throw new TerminalApprovalError('APPROVAL_CANCELLED')

      controller = new AbortController()
      for (const externalSignal of signals) {
        const handler = () => controller.abort('cancelled')
        externalSignal.addEventListener('abort', handler, { once: true })
        externalAbortHandlers.push([externalSignal, handler])
      }
      timer = setTimeout(() => controller.abort('timeout'), timeoutMs)
      interfaceInstance = createInterface({
        input: terminal.input,
        output: terminal.output,
        terminal: true,
        crlfDelay: Infinity,
      })
      interfaceInstance.on('SIGINT', () => controller.abort('cancelled'))
      let rejectChannelFailure
      const channelFailure = new Promise((resolve, reject) => { rejectChannelFailure = reject })
      // readline's question promise does not consistently settle when its
      // streams emit an error. Race it with an explicit failure signal so a
      // broken controlling TTY cannot leave a governed request waiting.
      inputErrorHandler = () => {
        controller.abort('channel')
        rejectChannelFailure(new TerminalApprovalError('APPROVAL_CHANNEL_FAILED'))
      }
      outputErrorHandler = () => {
        controller.abort('channel')
        rejectChannelFailure(new TerminalApprovalError('APPROVAL_CHANNEL_FAILED'))
      }
      terminal.input.once('error', inputErrorHandler)
      terminal.output.once('error', outputErrorHandler)

      let response
      try {
        response = await Promise.race([
        interfaceInstance.question(terminalPrompt(challenge, timeoutMs, operationApproval), { signal: controller.signal }),
          channelFailure,
        ])
      } catch {
        if (controller.signal.reason === undefined) throw new TerminalApprovalError('APPROVAL_CHANNEL_FAILED')
        const reason = controller.signal.reason
        if (reason === 'timeout') throw new TerminalApprovalError('APPROVAL_TIMEOUT')
        if (reason === 'cancelled') throw new TerminalApprovalError('APPROVAL_CANCELLED')
        if (reason === 'channel') throw new TerminalApprovalError('APPROVAL_CHANNEL_FAILED')
        throw new TerminalApprovalError('APPROVAL_CHANNEL_FAILED')
      }

      const decision = response.trim() === 'approve'
        ? 'approved'
        : response.trim() === 'deny' ? 'rejected' : null
      if (!decision) throw new TerminalApprovalError('APPROVAL_INVALID_RESPONSE')
      return approvalRecord(challenge, decision, now, operationApproval)
    } finally {
      if (timer) clearTimeout(timer)
      for (const [externalSignal, handler] of externalAbortHandlers) externalSignal.removeEventListener('abort', handler)
      interfaceInstance?.close()
      try {
        await terminal?.close()
      } catch {
        if (terminal?.input && inputErrorHandler) terminal.input.removeListener('error', inputErrorHandler)
        if (terminal?.output && outputErrorHandler) terminal.output.removeListener('error', outputErrorHandler)
        promptActive = false
        throw new TerminalApprovalError('APPROVAL_CHANNEL_FAILED')
      }
      if (terminal?.input && inputErrorHandler) terminal.input.removeListener('error', inputErrorHandler)
      if (terminal?.output && outputErrorHandler) terminal.output.removeListener('error', outputErrorHandler)
      promptActive = false
    }
  }
}
