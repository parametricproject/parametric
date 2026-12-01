import { createHash } from 'node:crypto'
import { open } from 'node:fs/promises'
import { spawn } from 'node:child_process'
import { createConnection } from 'node:net'
import { fileURLToPath } from 'node:url'
import { createInterface } from 'node:readline/promises'
import { finished } from 'node:stream/promises'
import { isatty } from 'node:tty'
import { startLinuxPeerCredentialEndpoint } from './linux-peercred-helper-runtime.js'
import { createLinuxPeerCredentialConnector } from './linux-peercred-connector.js'
import { createLinuxOperatorChannel } from './linux-operator-channel.js'
import { isValidApprovalIdentityBinding } from './area-d-requester-identity.js'

const VERSION = 1
const MAX_FRAME_BYTES = 64 * 1024
const MAX_TIMEOUT_MS = 5 * 60 * 1000
const CHALLENGE_KEYS = [
  'challenge_version', 'request_id', 'invocation_id', 'attempt_budget_id', 'core_node_id', 'module_id', 'capability_id',
  'capability_version', 'input_schema_reference', 'output_schema_reference', 'arguments', 'arguments_digest',
  'prepared_plan_digest', 'declared_effects', 'disclosed_effects', 'challenge_digest', 'expires_at',
  'identity_binding',
]

export class LinuxTerminalApprovalError extends Error {
  constructor(code) {
    super(code)
    this.name = 'LinuxTerminalApprovalError'
    this.code = code
  }
}

function digest(value) { return createHash('sha256').update(JSON.stringify(value)).digest('hex') }
// Encode only a display copy. JSON quoting distinguishes a literal backslash from an escape.
export function reviewJson(value, space) {
  return JSON.stringify(value, null, space).replace(/[\x7f-\x9f\p{Cf}\u2028\u2029]/gu, character => {
    let escaped = ''
    for (let index = 0; index < character.length; index++) {
      escaped += '\\u' + character.charCodeAt(index).toString(16).padStart(4, '0')
    }
    return escaped
  })
}
function displayString(value) { return reviewJson(String(value)) }

function exactKeys(value, expected) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value)
    && Reflect.ownKeys(value).length === expected.length
    && Reflect.ownKeys(value).every((key) => typeof key === 'string' && expected.includes(key)))
}

function validateChallenge(challenge, now = Date.now(), allowIndefinite = false) {
  const liveReview = allowIndefinite && challenge?.challenge_version === 4
  const keys = liveReview ? [...CHALLENGE_KEYS, 'grant_ttl_ms', 'review_target'] : CHALLENGE_KEYS
  if (!exactKeys(challenge, keys) || (!liveReview && challenge.challenge_version !== 3)) return false
  for (const key of ['request_id', 'invocation_id', 'attempt_budget_id', 'core_node_id', 'module_id', 'capability_id',
    'capability_version', 'input_schema_reference', 'output_schema_reference']) {
    if (typeof challenge[key] !== 'string' || challenge[key].length < 1 || challenge[key].length > 512) return false
  }
  if (!challenge.arguments || typeof challenge.arguments !== 'object' || Array.isArray(challenge.arguments)
    || !Array.isArray(challenge.declared_effects) || !Array.isArray(challenge.disclosed_effects)
    || !challenge.declared_effects.every((item) => typeof item === 'string')
    || !challenge.disclosed_effects.every((item) => typeof item === 'string')
    || !/^[a-f0-9]{64}$/.test(challenge.arguments_digest)
    || !/^[a-f0-9]{64}$/.test(challenge.prepared_plan_digest)
    || !/^[a-f0-9]{64}$/.test(challenge.challenge_digest)
    || !isValidApprovalIdentityBinding(challenge.identity_binding)
    || challenge.identity_binding.core_node_id !== challenge.core_node_id
    || challenge.identity_binding.module_id !== challenge.module_id
    || challenge.arguments_digest !== digest(challenge.arguments)
    || challenge.prepared_plan_digest !== digest({ calls: challenge.arguments.calls, approval_notes: challenge.arguments.approval_notes })) return false
  const unsigned = { ...challenge }
  delete unsigned.challenge_digest
  if (liveReview) return digest(unsigned) === challenge.challenge_digest && challenge.expires_at === null
    && challenge.grant_ttl_ms === 15000 && typeof challenge.review_target === 'string'
    && Boolean(challenge.review_target.trim()) && challenge.review_target.length <= 512
  const expiry = Date.parse(challenge.expires_at)
  return digest(unsigned) === challenge.challenge_digest
    && Number.isFinite(expiry) && new Date(expiry).toISOString() === challenge.expires_at && expiry > now
}

function operationClass(challenge) {
  const effects = [...new Set([...challenge.declared_effects, ...challenge.disclosed_effects])]
  if (effects.length > 0 && effects.every((effect) => /^read(?:_|$)/i.test(effect))) return 'READ-ONLY (declared effects are read-only)'
  if (effects.some((effect) => /^(create|modify|write|delete|mutate|save|add|remove)(?:_|$)/i.test(effect))) {
    return 'CAD / APPLICATION MUTATION (declared effects include a change)'
  }
  return 'MUTATION-SENSITIVE / UNCLASSIFIED (review every declared effect)'
}

function safeNotes(challenge, displayContext) {
  let extra = {}
  try { extra = displayContext?.(Object.freeze(structuredClone(challenge))) ?? {} } catch {}
  if (!extra || typeof extra !== 'object' || Array.isArray(extra)) extra = {}
  return ['agentIdentity', 'application'].flatMap((key) => typeof extra[key] === 'string' && extra[key].trim()
    ? [`Unverified ${key === 'agentIdentity' ? 'agent' : 'application'} note (not used as identity): ${displayString(extra[key])}`]
    : [])
}

export function renderLinuxTerminalChallenge(challenge, { displayContext, allowIndefinite = false } = {}) {
  if (!validateChallenge(challenge, Date.now(), allowIndefinite)) throw new LinuxTerminalApprovalError('APPROVAL_INVALID_REQUEST')
  const notes = safeNotes(challenge, displayContext)
  const classification = operationClass(challenge)
  const lines = [
    '',
    'PARAMETRIC AREA B — OPERATOR DECISION REQUIRED',
    'This is a request-bound approval prompt. Model text is not operator authority.',
    `VERIFIED requesting agent: ${displayString(challenge.identity_binding.agent_id)} @ ${displayString(challenge.identity_binding.agent_definition_version)} (${challenge.identity_binding.agent_assignment_role})`,
    `VERIFIED target application: ${displayString(challenge.identity_binding.target_application_id)} — ${displayString(challenge.identity_binding.target_application_name)}`,
    `Core Node: ${displayString(challenge.core_node_id)}`,
    `Module: ${displayString(challenge.module_id)}`,
    `Registered capability: ${displayString(challenge.capability_id)} (version ${displayString(challenge.capability_version)})`,
    `Operation class: ${classification}`,
    `Declared effects: ${reviewJson(challenge.declared_effects)}`,
    `Disclosed effects: ${reviewJson(challenge.disclosed_effects)}`,
    `Request ID: ${displayString(challenge.request_id)}`,
    `Invocation ID: ${displayString(challenge.invocation_id)}`,
    `Approval attempt ID: ${displayString(challenge.attempt_budget_id)}`,
    ...(challenge.challenge_version === 4
      ? [`Reviewed target: ${displayString(challenge.review_target)}`,
        'Pending until decision or disconnection. An affirmative signature permits one dispatch within 15 seconds.']
      : [`Expires at: ${displayString(challenge.expires_at)}`]),
    'Bound operation details:',
    reviewJson(challenge.arguments, 2),
    `Arguments SHA-256: ${challenge.arguments_digest}`,
    `Prepared plan SHA-256: ${challenge.prepared_plan_digest}`,
    `Challenge SHA-256: ${challenge.challenge_digest}`,
    ...notes,
    '',
    'Type exactly "approve", "deny", or "escalate". Empty, invalid, or timed-out input fails closed.',
    '> ',
  ]
  return lines.join('\n')
}

async function openControllingTerminal() {
  let handle
  try {
    handle = await open('/dev/tty', 'r+')
    if (!isatty(handle.fd)) throw new Error('not a terminal')
    const input = handle.createReadStream({ autoClose: false })
    const output = handle.createWriteStream({ autoClose: false })
    let closePromise
    return Object.freeze({
      input,
      output,
      close: () => {
        if (closePromise) return closePromise
        closePromise = (async () => {
          // Observe completion before destroying either stream. They share one
          // FileHandle, so it must remain open until both stream lifecycles end.
          const inputDone = finished(input).catch(() => {})
          const outputDone = finished(output).catch(() => {})
          input.destroy()
          output.destroy()
          await Promise.all([inputDone, outputDone])
          await handle.close()
        })()
        return closePromise
      },
    })
  } catch {
    await handle?.close().catch(() => {})
    throw new LinuxTerminalApprovalError('APPROVAL_TERMINAL_UNAVAILABLE')
  }
}

function writeTerminalOutput(output, value, signal) {
  return new Promise((resolve, reject) => {
    let settled = false
    const finish = (error) => {
      if (settled) return
      settled = true
      output.removeListener('error', onError)
      signal?.removeEventListener('abort', onAbort)
      error ? reject(error) : resolve()
    }
    const onError = (error) => finish(error)
    const onAbort = () => finish(new LinuxTerminalApprovalError(signal?.reason === 'timeout' ? 'APPROVAL_TIMEOUT' : 'APPROVAL_CANCELLED'))
    output.once('error', onError)
    signal?.addEventListener('abort', onAbort, { once: true })
    if (signal?.aborted) return onAbort()
    try {
      output.write(value, (error) => finish(error ?? null))
    } catch (error) {
      finish(error)
    }
  })
}

export async function requestLinuxTerminalDecision(challenge, {
  timeoutMs = 30_000,
  signal,
  openTerminal = openControllingTerminal,
  displayContext,
  now = () => Date.now(),
} = {}) {
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_TIMEOUT_MS
    || typeof openTerminal !== 'function' || typeof now !== 'function') throw new TypeError('Invalid terminal approval options.')
  if (!validateChallenge(challenge, now())) throw new LinuxTerminalApprovalError('APPROVAL_INVALID_REQUEST')
  if (signal?.aborted) throw new LinuxTerminalApprovalError('APPROVAL_CANCELLED')

  let terminal
  let prompt
  let timer
  let terminalFailure = null
  let answer
  let operationError = null
  const controller = new AbortController()
  const onAbort = () => controller.abort(signal?.reason ?? 'cancelled')
  signal?.addEventListener('abort', onAbort, { once: true })
  let onInputError
  let onOutputError
  try {
    terminal = await openTerminal()
    if (!terminal?.input || !terminal?.output || typeof terminal.close !== 'function') {
      throw new LinuxTerminalApprovalError('APPROVAL_TERMINAL_UNAVAILABLE')
    }
    onInputError = () => {
      terminalFailure ??= new LinuxTerminalApprovalError('APPROVAL_TERMINAL_CLOSED')
      controller.abort('terminal-closed')
    }
    onOutputError = () => {
      terminalFailure ??= new LinuxTerminalApprovalError('APPROVAL_CHANNEL_UNAVAILABLE')
      controller.abort('terminal-output-error')
    }
    // Keep these listeners until stream teardown has completed. In particular,
    // a late WriteStream error must never escape after the input line settles.
    terminal.input.on('error', onInputError)
    terminal.output.on('error', onOutputError)
    prompt = createInterface({ input: terminal.input, output: terminal.output, terminal: true, crlfDelay: Infinity })
    prompt.on('SIGINT', () => controller.abort('cancelled'))
    timer = setTimeout(() => controller.abort('timeout'), Math.min(timeoutMs, Date.parse(challenge.expires_at) - now()))
    const answerPromise = new Promise((resolve, reject) => {
      let settled = false
      const finish = (error, value) => {
        if (settled) return
        settled = true
        prompt.removeListener('line', onLine)
        prompt.removeListener('close', onClose)
        controller.signal.removeEventListener('abort', onPromptAbort)
        error ? reject(error) : resolve(value)
      }
      const onLine = (line) => finish(null, line)
      const onClose = () => finish(new LinuxTerminalApprovalError('APPROVAL_TERMINAL_CLOSED'))
      const onPromptAbort = () => finish(new LinuxTerminalApprovalError(controller.signal.reason === 'timeout'
        ? 'APPROVAL_TIMEOUT' : controller.signal.reason === 'terminal-output-error'
          ? 'APPROVAL_CHANNEL_UNAVAILABLE' : 'APPROVAL_CANCELLED'))
      prompt.once('line', onLine)
      prompt.once('close', onClose)
      controller.signal.addEventListener('abort', onPromptAbort, { once: true })
      if (controller.signal.aborted) onPromptAbort()
    })
    const rendered = renderLinuxTerminalChallenge(challenge, { displayContext })
    const writePromise = writeTerminalOutput(terminal.output, rendered, controller.signal)
    const [, line] = await Promise.all([writePromise, answerPromise])
    answer = line
    // readline may enqueue terminal echo/cursor writes while it processes the
    // final keystrokes. A zero-length write is a FIFO barrier after those
    // writes; don't destroy the stream until its callback completes.
    await writeTerminalOutput(terminal.output, '', controller.signal)
  } catch (error) {
    operationError = error instanceof LinuxTerminalApprovalError
      ? error
      : new LinuxTerminalApprovalError(terminalFailure?.code ?? (terminal ? 'APPROVAL_CHANNEL_UNAVAILABLE' : 'APPROVAL_TERMINAL_CLOSED'))
  } finally {
    clearTimeout(timer)
    signal?.removeEventListener('abort', onAbort)
    try { prompt?.close() } catch { terminalFailure ??= new LinuxTerminalApprovalError('APPROVAL_TERMINAL_CLOSED') }
    try { await terminal?.close() } catch {
      terminalFailure ??= new LinuxTerminalApprovalError('APPROVAL_CHANNEL_UNAVAILABLE')
    }
    terminal?.input?.removeListener('error', onInputError)
    terminal?.output?.removeListener('error', onOutputError)
  }
  if (terminalFailure) throw terminalFailure
  if (operationError) throw operationError
  const normalized = answer.trim()
  const decision = normalized === 'approve' ? 'approved' : normalized === 'escalate' ? 'escalated' : 'rejected'
  const decidedAt = new Date(now()).toISOString()
  return Object.freeze({ challenge_digest: challenge.challenge_digest, decision, decided_at: decidedAt })
}

function encodeFrame(value) {
  const body = Buffer.from(JSON.stringify(value), 'utf8')
  if (body.length < 1 || body.length > MAX_FRAME_BYTES) throw new LinuxTerminalApprovalError('APPROVAL_INVALID_REQUEST')
  const header = Buffer.allocUnsafe(4)
  header.writeUInt32BE(body.length)
  return Buffer.concat([header, body])
}

function writeBounded(socket, bytes, timeoutMs) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => finish(new LinuxTerminalApprovalError('APPROVAL_TIMEOUT')), timeoutMs)
    let settled = false
    function finish(error) {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.removeListener('error', onError)
      error ? reject(error) : resolve()
    }
    function onError() { finish(new LinuxTerminalApprovalError('APPROVAL_CHANNEL_UNAVAILABLE')) }
    socket.once('error', onError)
    socket.write(bytes, (error) => finish(error ? new LinuxTerminalApprovalError('APPROVAL_CHANNEL_UNAVAILABLE') : null))
  })
}

function connectUnix(socketPath, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = createConnection({ path: socketPath })
    const timer = setTimeout(() => finish(new LinuxTerminalApprovalError('APPROVAL_TIMEOUT')), timeoutMs)
    let settled = false
    function finish(error) {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.removeListener('connect', onConnect)
      socket.removeListener('error', onError)
      error ? (socket.destroy(), reject(error)) : resolve(socket)
    }
    function onConnect() { finish() }
    function onError() { finish(new LinuxTerminalApprovalError('APPROVAL_CHANNEL_UNAVAILABLE')) }
    socket.once('connect', onConnect)
    socket.once('error', onError)
  })
}

function endBounded(socket, timeoutMs) {
  return new Promise((resolve, reject) => {
    let settled = false
    const finish = (error) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.removeListener('error', onError)
      error ? reject(error) : resolve()
    }
    const onError = () => finish(new LinuxTerminalApprovalError('APPROVAL_CHANNEL_UNAVAILABLE'))
    const timer = setTimeout(() => finish(new LinuxTerminalApprovalError('APPROVAL_TIMEOUT')), timeoutMs)
    socket.once('error', onError)
    socket.end(() => finish())
  })
}

function identityMatches(actual, expected) {
  return actual && actual.uid === expected.uid && actual.gid === expected.gid
    && (expected.pid === undefined || actual.pid === expected.pid)
}

/**
 * Human terminal companion for the existing Cordis/Linux channel protocol.
 * Peer evidence is supplied by the existing C SO_PEERCRED helper. The UI
 * never decides authorization; it returns only a challenge-bound decision.
 */
export async function startLinuxTerminalOperatorCompanion({
  helperExecutable,
  runtimeBaseDirectory,
  trustedArtifact,
  expectedAreaB,
  socketAccessPolicy,
  timeoutMs = 30_000,
  openTerminal = openControllingTerminal,
  displayContext,
} = {}) {
  if (!expectedAreaB || !Number.isInteger(expectedAreaB.uid) || !Number.isInteger(expectedAreaB.gid)
    || !Number.isInteger(expectedAreaB.pid) || expectedAreaB.pid < 1
    || !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_TIMEOUT_MS) {
    throw new TypeError('Expected Area B kernel identity and a bounded terminal deadline are required.')
  }
  const endpoint = await startLinuxPeerCredentialEndpoint({ helperExecutable, runtimeBaseDirectory, trustedArtifact, socketAccessPolicy })
  const stopController = new AbortController()
  const pendingSockets = new Set()
  let closed = false
  let promptActive = false

  async function handle(incoming) {
    let responseSocket
    try {
      if (!identityMatches(incoming.identity, expectedAreaB) || promptActive) return
      promptActive = true
      const bootstrap = await incoming.readFrame({ maxFrameBytes: 2048, timeoutMs, signal: stopController.signal })
      if (!exactKeys(bootstrap, ['version', 'type', 'nonce', 'callback_socket_path'])
        || bootstrap.version !== VERSION || bootstrap.type !== 'area_b_hello'
        || typeof bootstrap.nonce !== 'string' || !/^[a-f0-9]{64}$/.test(bootstrap.nonce)
        || typeof bootstrap.callback_socket_path !== 'string' || !bootstrap.callback_socket_path.startsWith('/')) return

      responseSocket = await connectUnix(bootstrap.callback_socket_path, timeoutMs)
      responseSocket.on('error', () => {})
      pendingSockets.add(responseSocket)
      await writeBounded(responseSocket, encodeFrame({ version: VERSION, type: 'companion_hello', nonce: bootstrap.nonce }), timeoutMs)
      const message = await incoming.readFrame({ maxFrameBytes: MAX_FRAME_BYTES, timeoutMs, signal: stopController.signal })
      if (!exactKeys(message, ['version', 'type', 'challenge']) || message.version !== VERSION || message.type !== 'challenge'
        || !validateChallenge(message.challenge)) return
      const decision = await requestLinuxTerminalDecision(message.challenge, {
        timeoutMs, signal: stopController.signal, openTerminal, displayContext,
      })
      await writeBounded(responseSocket, encodeFrame({ version: VERSION, type: 'decision', ...decision }), timeoutMs)
      await endBounded(responseSocket, timeoutMs)
    } catch {
      // Fail closed: no decision frame is sent when identity, terminal, or protocol validation fails.
    } finally {
      promptActive = false
      pendingSockets.delete(responseSocket)
      responseSocket?.destroy()
    }
  }

  const loop = (async () => {
    while (!closed) {
      try {
        const connection = await endpoint.waitForConnection({ timeoutMs: 30_000, signal: stopController.signal })
        void handle(connection)
      } catch (error) {
        if (stopController.signal.aborted) return
        if (error?.code !== 'APPROVAL_TIMEOUT') throw error
      }
    }
  })()
  loop.catch(() => {})

  return Object.freeze({
    socketPath: endpoint.socketPath,
    companionPid: process.pid,
    requiresIdentityBinding: true,
    async close() {
      if (closed) return
      closed = true
      stopController.abort('operator-companion-stopped')
      for (const socket of pendingSockets) socket.destroy()
      await endpoint.stop()
      await loop
    },
  })
}

function waitForCompanionReady(child, timeoutMs) {
  return new Promise((resolve, reject) => {
    let buffer = ''
    let settled = false
    const finish = (error, value) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      child.stdout.removeListener('data', onData)
      child.removeListener('error', onError)
      child.removeListener('exit', onExit)
      error ? reject(error) : resolve(value)
    }
    const onData = (chunk) => {
      buffer += chunk.toString('utf8')
      const end = buffer.indexOf('\n')
      if (end < 0) return
      try {
        const ready = JSON.parse(buffer.slice(0, end))
        if (ready.type !== 'parametric-terminal-companion-ready'
          || ready.pid !== child.pid || typeof ready.socketPath !== 'string') throw new Error('invalid companion ready record')
        finish(null, ready)
      } catch { finish(new LinuxTerminalApprovalError('APPROVAL_COMPANION_START_FAILED')) }
    }
    const onError = () => finish(new LinuxTerminalApprovalError('APPROVAL_COMPANION_START_FAILED'))
    const onExit = () => finish(new LinuxTerminalApprovalError('APPROVAL_COMPANION_START_FAILED'))
    const timer = setTimeout(() => finish(new LinuxTerminalApprovalError('APPROVAL_COMPANION_START_TIMEOUT')), timeoutMs)
    child.stdout.on('data', onData)
    child.once('error', onError)
    child.once('exit', onExit)
  })
}

async function stopCompanionChild(child, graceMs = 1_000) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return
  const waitForClose = () => new Promise((resolve) => {
    const finish = (closed) => {
      clearTimeout(timer)
      child.removeListener('close', onClose)
      resolve(closed)
    }
    const onClose = () => finish(true)
    const timer = setTimeout(() => finish(false), graceMs)
    child.once('close', onClose)
  })
  child.kill('SIGTERM')
  let closed = await waitForClose()
  if (closed || child.exitCode !== null || child.signalCode !== null) return
  child.kill('SIGKILL')
  closed = await waitForClose()
  if (!closed) throw new LinuxTerminalApprovalError('APPROVAL_COMPANION_SHUTDOWN_TIMEOUT')
}

/**
 * Start the real terminal companion as a child process, then compose its
 * kernel-authenticated channel with the existing Linux operator adapter.
 * Return this channel to Cordis; it never bypasses broker authorization.
 */
export async function startLinuxTerminalApprovalChannel({
  helperExecutable,
  runtimeBaseDirectory,
  trustedArtifact,
  socketAccessPolicy,
  timeoutMs = 30_000,
  companionStartupTimeoutMs = 5_000,
  displayMetadata = {},
} = {}) {
  if (process.platform !== 'linux' || typeof helperExecutable !== 'string'
    || typeof runtimeBaseDirectory !== 'string'
    || !Number.isInteger(companionStartupTimeoutMs) || companionStartupTimeoutMs < 100 || companionStartupTimeoutMs > 30_000
    || !displayMetadata || typeof displayMetadata !== 'object' || Array.isArray(displayMetadata)) {
    throw new TypeError('Linux helper, runtime root, and bounded companion startup settings are required.')
  }
  const workerPath = fileURLToPath(new URL('./linux-terminal-operator-companion-worker.js', import.meta.url))
  const child = spawn(process.execPath, [workerPath, JSON.stringify({
    helperExecutable,
    runtimeBaseDirectory,
    trustedArtifact,
    socketAccessPolicy,
    timeoutMs,
    displayMetadata,
    expectedAreaB: { uid: process.geteuid(), gid: process.getegid(), pid: process.pid },
  })], { shell: false, stdio: ['ignore', 'pipe', 'inherit'] })
  let ready
  try {
    ready = await waitForCompanionReady(child, companionStartupTimeoutMs)
  } catch (error) {
    await stopCompanionChild(child).catch(() => {})
    throw error
  }
  let operatorChannel
  try {
    const connector = createLinuxPeerCredentialConnector({
      helperExecutable,
      runtimeBaseDirectory,
      trustedArtifact,
      expectedCompanion: { uid: process.geteuid(), gid: process.getegid(), pid: child.pid },
      socketAccessPolicy,
    })
    operatorChannel = createLinuxOperatorChannel({
      socketPath: ready.socketPath,
      expectedCompanionUid: process.geteuid(),
      socketAccessPolicy,
      connectAuthenticated: connector,
      timeoutMs,
    })
  } catch (error) {
    await stopCompanionChild(child).catch(() => {})
    throw error
  }
  let closed = false
  return Object.freeze({
    socketPath: ready.socketPath,
    companionPid: child.pid,
    requiresIdentityBinding: true,
    requestDecision: (...args) => operatorChannel.requestDecision(...args),
    async close() {
      if (closed) return
      closed = true
      operatorChannel.close()
      await stopCompanionChild(child)
    },
  })
}

export const LINUX_TERMINAL_COMPANION_PROTOCOL = Object.freeze({ version: VERSION, maxFrameBytes: MAX_FRAME_BYTES })
