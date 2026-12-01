import { isAbsolute } from 'node:path'
import { Client } from '@modelcontextprotocol/client'
import { DEFAULT_INHERITED_ENV_VARS, StdioClientTransport } from '@modelcontextprotocol/client/stdio'
import { createExecutionDiagnosticReporter } from '../../execution/execution-diagnostics.js'

const MAX_TIMEOUT_MS = 15 * 60 * 1000
const MAX_CONTENT_BLOCKS = 256
const MAX_DIAGNOSTIC_EVENTS = 32
const SAFE_ERROR_CODES = new Set([
  'BACKEND_UNAVAILABLE', 'BACKEND_TIMEOUT', 'BACKEND_CANCELLED',
  'BACKEND_PROTOCOL_ERROR', 'BACKEND_CALL_FAILED',
])
const BLOCKED_ENVIRONMENT_KEYS = new Set([
  'BASH_ENV', 'ENV', 'IFS', 'LD_PRELOAD', 'NODE_OPTIONS', 'NODE_PATH', 'SHELLOPTS',
])

export class SouthboundMcpError extends Error {
  constructor(code) {
    super(code)
    this.name = 'SouthboundMcpError'
    this.code = code
  }
}

function validEnvironment(env) {
  if (!env || typeof env !== 'object' || Array.isArray(env)
    || (Object.getPrototypeOf(env) !== Object.prototype && Object.getPrototypeOf(env) !== null)) return false
  return Reflect.ownKeys(env).every((key) => {
    if (typeof key !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(key) || BLOCKED_ENVIRONMENT_KEYS.has(key)) return false
    const descriptor = Object.getOwnPropertyDescriptor(env, key)
    return descriptor?.enumerable && Object.hasOwn(descriptor, 'value')
      && typeof descriptor.value === 'string' && !descriptor.value.includes('\0')
  })
}

function validJson(value, ancestors = new Set()) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return true
  if (typeof value === 'number') return Number.isFinite(value)
  if (!value || typeof value !== 'object' || ancestors.has(value)) return false
  const proto = Object.getPrototypeOf(value)
  if (Array.isArray(value)) {
    if (proto !== Array.prototype || Reflect.ownKeys(value).length !== value.length + 1) return false
    const next = new Set(ancestors).add(value)
    for (let i = 0; i < value.length; i += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(i))
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value') || !validJson(descriptor.value, next)) return false
    }
    return true
  }
  if (proto !== Object.prototype && proto !== null) return false
  const next = new Set(ancestors).add(value)
  return Reflect.ownKeys(value).every((key) => {
    if (typeof key !== 'string') return false
    const descriptor = Object.getOwnPropertyDescriptor(value, key)
    return descriptor?.enumerable && Object.hasOwn(descriptor, 'value') && validJson(descriptor.value, next)
  })
}

function normalizeToolResult(response, maxBufferSize) {
  if (!response || typeof response !== 'object' || Array.isArray(response)
    || (response.isError !== undefined && typeof response.isError !== 'boolean')
    || !Array.isArray(response.content) || response.content.length > MAX_CONTENT_BLOCKS
    || response.content.some((block) => !block || typeof block !== 'object' || Array.isArray(block)
      || typeof block.type !== 'string' || !validJson(block))) {
    throw new SouthboundMcpError('BACKEND_PROTOCOL_ERROR')
  }
  if (response.structuredContent !== undefined
    && (!response.structuredContent || typeof response.structuredContent !== 'object'
      || Array.isArray(response.structuredContent) || !validJson(response.structuredContent))) {
    throw new SouthboundMcpError('BACKEND_PROTOCOL_ERROR')
  }

  const result = {
    isError: response.isError === true,
    content: structuredClone(response.content),
    ...(response.structuredContent === undefined
      ? {} : { structuredContent: structuredClone(response.structuredContent) }),
  }
  let serialized
  try { serialized = JSON.stringify(result) } catch {
    throw new SouthboundMcpError('BACKEND_PROTOCOL_ERROR')
  }
  if (typeof serialized !== 'string' || Buffer.byteLength(serialized, 'utf8') > maxBufferSize) {
    throw new SouthboundMcpError('BACKEND_PROTOCOL_ERROR')
  }
  return Object.freeze(result)
}

function sanitizeError(error, signal) {
  if (signal?.aborted) return new SouthboundMcpError('BACKEND_CANCELLED')
  if (['ENOENT', 'EACCES', 'EPERM'].includes(error?.code)) return new SouthboundMcpError('BACKEND_UNAVAILABLE')
  const text = `${error?.code ?? ''} ${error?.name ?? ''} ${error?.message ?? ''}`.toLowerCase()
  if (text.includes('timeout') || text.includes('timed out')) return new SouthboundMcpError('BACKEND_TIMEOUT')
  if (text.includes('not connected') || text.includes('connection') || text.includes('closed')) return new SouthboundMcpError('BACKEND_UNAVAILABLE')
  if (text.includes('protocol') || text.includes('parse') || text.includes('json') || text.includes('invalid')) return new SouthboundMcpError('BACKEND_PROTOCOL_ERROR')
  return new SouthboundMcpError('BACKEND_CALL_FAILED')
}

function operationIdentityIsValid(identity) {
  return Boolean(identity && typeof identity === 'object'
    && typeof identity.operationId === 'string' && identity.operationId.length > 0
    && typeof identity.correlationId === 'string' && identity.correlationId.length > 0
    && typeof identity.coreNodeId === 'string' && identity.coreNodeId.length > 0
    && typeof identity.capabilityId === 'string' && identity.capabilityId.length > 0
    && typeof identity.expiresAt === 'string' && Number.isFinite(Date.parse(identity.expiresAt)))
}

function diagnosticContext(identity, toolName) {
  return {
    child_exit_status: null,
    ...(identity ? {
      request_id: identity.correlationId,
      invocation_id: identity.operationId,
      core_node_id: identity.coreNodeId,
      capability_id: identity.capabilityId,
    } : {}),
    ...(toolName ? { backend_tool: toolName } : {}),
  }
}

function protocolErrorKind(stage, error, code) {
  if (code === 'BACKEND_TIMEOUT') return 'timeout'
  if (code === 'BACKEND_CANCELLED') return 'cancelled'
  if (stage === 'backend_process_startup' && code === 'BACKEND_UNAVAILABLE') return 'spawn_failure'
  if (stage === 'backend_process_exit') return 'transport_closed'
  if (stage === 'tool_discovery' && code === 'BACKEND_UNAVAILABLE') return 'tool_inventory_mismatch'
  if (stage === 'approved_tool_invocation' && error?.isError === true) return 'tool_reported_error'
  if (stage === 'mcp_envelope_validation') return 'invalid_mcp_result_shape'
  if (stage === 'mcp_initialization') return 'mcp_initialization'
  const text = `${error?.name ?? ''} ${error?.message ?? ''}`.toLowerCase()
  if (text.includes('parse') || text.includes('json') || text.includes('protocol')) return 'malformed_mcp_response'
  return 'unknown'
}

/**
 * Generic Area B Layer 3 stdio MCP adapter. SDK discovery and Client methods
 * remain private; callers receive only lifecycle, health, and allowlisted invoke.
 * invoke returns protocol success as { isError, content, structuredContent? };
 * application-specific interpretation belongs to the Area C module.
 */
export function createStdioMcpClientAdapter({
  command,
  args = [],
  cwd,
  env = {},
  allowedTools,
  connectionTimeoutMs = 10_000,
  maxBufferSize = 10 * 1024 * 1024,
  maxConcurrentRequests = 4,
  clientName = 'parametric-southbound-adapter',
  onDiagnostic,
} = {}) {
  if (typeof command !== 'string' || !isAbsolute(command) || command.includes('\0')) throw new TypeError('Trusted absolute backend command is required.')
  if (typeof cwd !== 'string' || !isAbsolute(cwd) || cwd.includes('\0')) throw new TypeError('Trusted absolute backend working directory is required.')
  if (!Array.isArray(args) || args.some((value) => typeof value !== 'string' || value.includes('\0'))) throw new TypeError('Backend arguments must be fixed strings.')
  if (!validEnvironment(env)) throw new TypeError('Backend environment must be a plain trusted string map without process-control variables.')
  if (!Array.isArray(allowedTools) || allowedTools.length < 1 || allowedTools.length > 256
    || allowedTools.some((name) => typeof name !== 'string' || name.length < 1 || name.length > 256)
    || new Set(allowedTools).size !== allowedTools.length) throw new TypeError('A unique fixed backend tool allowlist is required.')
  if (!Number.isInteger(connectionTimeoutMs) || connectionTimeoutMs < 1 || connectionTimeoutMs > MAX_TIMEOUT_MS
    || !Number.isInteger(maxBufferSize) || maxBufferSize < 1024 || maxBufferSize > 64 * 1024 * 1024
    || !Number.isInteger(maxConcurrentRequests) || maxConcurrentRequests < 1 || maxConcurrentRequests > 32) {
    throw new TypeError('Backend limits are outside supported bounds.')
  }
  if (typeof clientName !== 'string' || !/^[a-z0-9][a-z0-9._-]{1,63}$/i.test(clientName)) throw new TypeError('Invalid backend client identity.')

  const toolAllowlist = new Set(allowedTools)
  const diagnosticEvents = []
  const reportDiagnostic = createExecutionDiagnosticReporter((event) => {
    if (diagnosticEvents.length < MAX_DIAGNOSTIC_EVENTS) diagnosticEvents.push(event)
    try { onDiagnostic?.(event) } catch { /* Diagnostics cannot affect execution. */ }
  })
  const emitDiagnostic = (stage, outcome, code, identity, toolName, error) => reportDiagnostic(
    stage, outcome, code,
    {
      ...diagnosticContext(identity, toolName),
      ...(outcome === 'failed' ? { protocol_error: protocolErrorKind(stage, error, code) } : {}),
    },
  )
  const privateEnvironment = Object.fromEntries(DEFAULT_INHERITED_ENV_VARS.map((key) => [key, '']))
  Object.assign(privateEnvironment, env)
  let state = 'created'
  let client
  let transport
  let backendProcessStarted = false
  let lastError
  let activeCalls = 0
  const callControllers = new Set()

  function requireReady() {
    if (state !== 'ready' || !client) throw new SouthboundMcpError(state === 'closed' ? 'BACKEND_CANCELLED' : 'BACKEND_UNAVAILABLE')
  }

  async function start({ signal, identity } = {}) {
    if (state === 'ready') return
    if (state !== 'created') throw new SouthboundMcpError('BACKEND_UNAVAILABLE')
    if (signal?.aborted) throw new SouthboundMcpError('BACKEND_CANCELLED')
    state = 'connecting'
    client = new Client({ name: clientName, version: '1.0.0' })
    transport = new StdioClientTransport({
      command,
      args: [...args],
      cwd,
      env: privateEnvironment,
      // The child stdout is reserved for MCP framing. Keep diagnostics isolated
      // and avoid retaining raw stderr, which may include paths or credentials.
      stderr: 'ignore',
      maxBufferSize,
    })
    const sdkTransportStart = transport.start.bind(transport)
    transport.start = async (...parameters) => {
      emitDiagnostic('backend_process_startup', 'started', undefined, identity)
      try {
        const started = await sdkTransportStart(...parameters)
        backendProcessStarted = true
        emitDiagnostic('backend_process_startup', 'passed', undefined, identity)
        return started
      } catch (error) {
        const safeError = sanitizeError(error, signal)
        emitDiagnostic('backend_process_startup', 'failed', safeError.code, identity, undefined, error)
        throw error
      }
    }
    let rejectFatal
    const fatalFailure = new Promise((_resolve, reject) => { rejectFatal = reject })
    client.onerror = (error) => {
      if (state === 'closing' || state === 'closed') return
      lastError = sanitizeError(error)
      state = 'failed'
      for (const controller of callControllers) controller.abort()
      rejectFatal?.(lastError)
    }
    client.onclose = () => {
      if (state === 'closing' || state === 'closed') return
      if (backendProcessStarted && (state === 'ready' || state === 'connecting')) {
        emitDiagnostic('backend_process_exit', 'failed', 'BACKEND_UNAVAILABLE', identity, undefined,
          new Error('transport closed'))
      }
      if (state === 'ready' || state === 'connecting') {
        state = 'failed'
        lastError = new SouthboundMcpError('BACKEND_UNAVAILABLE')
        for (const controller of callControllers) controller.abort()
        rejectFatal?.(lastError)
      }
    }
    const controller = new AbortController()
    const abort = () => controller.abort()
    signal?.addEventListener('abort', abort, { once: true })
    const timeout = setTimeout(() => controller.abort(), connectionTimeoutMs)
    let initialized = false
    let discoveryStarted = false
    try {
      emitDiagnostic('mcp_initialization', 'started', undefined, identity)
      await Promise.race([
        (async () => {
          await client.connect(transport, { signal: controller.signal, timeout: connectionTimeoutMs })
          initialized = true
          emitDiagnostic('mcp_initialization', 'passed', undefined, identity)
          discoveryStarted = true
          emitDiagnostic('tool_discovery', 'started', undefined, identity)
          const inventory = await client.listTools(undefined, { signal: controller.signal, timeout: connectionTimeoutMs })
          if (!inventory || !Array.isArray(inventory.tools)
            || inventory.tools.some((tool) => !tool || typeof tool.name !== 'string')) {
            throw new SouthboundMcpError('BACKEND_PROTOCOL_ERROR')
          }
          const discovered = new Set(inventory.tools.map((tool) => tool.name))
          if ([...toolAllowlist].some((toolName) => !discovered.has(toolName))) {
            throw new SouthboundMcpError('BACKEND_UNAVAILABLE')
          }
          emitDiagnostic('tool_discovery', 'passed', undefined, identity)
        })(),
        fatalFailure,
      ])
      state = 'ready'
    } catch (error) {
      state = 'failed'
      const safeError = lastError ?? (controller.signal.aborted
        ? new SouthboundMcpError(signal?.aborted ? 'BACKEND_CANCELLED' : 'BACKEND_TIMEOUT')
        : error instanceof SouthboundMcpError ? error : sanitizeError(error))
      if (!initialized) emitDiagnostic('mcp_initialization', 'failed', safeError.code, identity, undefined, error)
      if (discoveryStarted) emitDiagnostic('tool_discovery', 'failed', safeError.code, identity, undefined, error)
      try { await client.close() } catch {}
      try { await transport.close() } catch {}
      client = undefined
      transport = undefined
      throw safeError
    } finally {
      clearTimeout(timeout)
      signal?.removeEventListener('abort', abort)
    }
  }

  async function invoke(toolName, argumentsValue, options = {}) {
    requireReady()
    if (!toolAllowlist.has(toolName)) throw new SouthboundMcpError('BACKEND_CALL_FAILED')
    if (!validJson(argumentsValue) || !argumentsValue || typeof argumentsValue !== 'object' || Array.isArray(argumentsValue)) {
      throw new SouthboundMcpError('BACKEND_PROTOCOL_ERROR')
    }
    if (!operationIdentityIsValid(options.identity)) throw new SouthboundMcpError('BACKEND_PROTOCOL_ERROR')
    if (options.signal?.aborted) throw new SouthboundMcpError('BACKEND_CANCELLED')
    if (activeCalls >= maxConcurrentRequests) throw new SouthboundMcpError('BACKEND_UNAVAILABLE')
    const timeoutMs = options.timeoutMs ?? connectionTimeoutMs
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_TIMEOUT_MS) throw new SouthboundMcpError('BACKEND_TIMEOUT')
    activeCalls += 1
    const controller = new AbortController()
    const abort = () => controller.abort()
    options.signal?.addEventListener('abort', abort, { once: true })
    callControllers.add(controller)
    try {
      emitDiagnostic('approved_tool_invocation', 'started', undefined, options.identity, toolName)
      const response = await client.callTool({ name: toolName, arguments: argumentsValue }, {
        signal: controller.signal,
        timeout: timeoutMs,
      })
      emitDiagnostic('approved_tool_invocation', response?.isError === true ? 'failed' : 'passed',
        response?.isError === true ? 'BACKEND_CALL_FAILED' : undefined, options.identity, toolName, response)
      try {
        const normalized = normalizeToolResult(response, maxBufferSize)
        emitDiagnostic('mcp_envelope_validation', 'passed', undefined, options.identity, toolName)
        return normalized
      } catch (error) {
        const safeError = error instanceof SouthboundMcpError ? error : new SouthboundMcpError('BACKEND_PROTOCOL_ERROR')
        emitDiagnostic('mcp_envelope_validation', 'failed', safeError.code, options.identity, toolName, error)
        throw safeError
      }
    } catch (error) {
      if (error instanceof SouthboundMcpError) throw error
      const safeError = state === 'failed' && lastError ? lastError : sanitizeError(error, controller.signal)
      emitDiagnostic('approved_tool_invocation', 'failed', safeError.code, options.identity, toolName, error)
      throw safeError
    } finally {
      options.signal?.removeEventListener('abort', abort)
      callControllers.delete(controller)
      activeCalls -= 1
    }
  }

  async function health({ timeoutMs = connectionTimeoutMs } = {}) {
    requireReady()
    try {
      await client.ping({ timeout: timeoutMs })
      return Object.freeze({ status: 'healthy' })
    } catch (error) {
      lastError = sanitizeError(error)
      throw lastError
    }
  }

  async function close() {
    if (state === 'closed') return
    state = 'closing'
    emitDiagnostic('shutdown_cleanup', 'started')
    for (const controller of callControllers) controller.abort()
    let closeFailed = false
    try { await client?.close() } catch (error) { lastError = sanitizeError(error); closeFailed = true }
    try { await transport?.close() } catch (error) { lastError = sanitizeError(error); closeFailed = true }
    client = undefined
    transport = undefined
    state = 'closed'
    emitDiagnostic('shutdown_cleanup', closeFailed ? 'failed' : 'passed', closeFailed ? lastError?.code ?? 'SHUTDOWN_FAILED' : undefined)
  }

  return Object.freeze({
    start,
    invoke,
    health,
    close,
    status: () => Object.freeze({ state, activeCalls, lastError: lastError?.code ?? null }),
    diagnostics: () => Object.freeze(diagnosticEvents.map((event) => Object.freeze({ ...event }))),
  })
}
