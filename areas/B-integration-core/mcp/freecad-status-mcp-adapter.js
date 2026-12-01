import { randomUUID } from 'node:crypto'
import { McpServer, fromJsonSchema } from '@modelcontextprotocol/server'

const TOOL_NAME = 'freecad_application_status'
const CAPABILITY_ID = 'freecad.application.status'
const OUTPUT_REFERENCE = 'freecad.application.status.output.v1'

const inputSchema = fromJsonSchema({
  type: 'object',
  properties: {},
  required: [],
  additionalProperties: false,
})

const outputSchema = fromJsonSchema({
  type: 'object',
  properties: {
    request_id: { type: 'string', minLength: 1, maxLength: 128 },
    core_node_id: { type: 'string', minLength: 1, maxLength: 256 },
    capability_id: { const: CAPABILITY_ID },
    outcome: {
      enum: ['dispatched', 'authorization_denied', 'approval_required', 'approval_rejected', 'rejected', 'handler_failure'],
    },
    code: { type: 'string', minLength: 1, maxLength: 64 },
    result: { type: 'object' },
  },
  required: ['request_id', 'core_node_id', 'capability_id', 'outcome', 'code'],
  additionalProperties: false,
})

const SAFE_APPROVAL_CODES = new Set([
  'APPROVAL_REQUIRED',
  'APPROVAL_TIMEOUT',
  'APPROVAL_CANCELLED',
  'APPROVAL_CHANNEL_UNAVAILABLE',
  'APPROVAL_CHANNEL_BUSY',
  'APPROVAL_CHANNEL_FAILED',
  'APPROVAL_INVALID_RESPONSE',
])

function isExactEmptyObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
  const prototype = Object.getPrototypeOf(value)
  return (prototype === Object.prototype || prototype === null) && Reflect.ownKeys(value).length === 0
}

function safeOutcome(execution, requestId, coreNodeId) {
  const common = {
    request_id: requestId,
    core_node_id: coreNodeId,
    capability_id: CAPABILITY_ID,
  }
  if (!execution || typeof execution !== 'object') {
    return { ...common, outcome: 'handler_failure', code: 'EXECUTION_FAILED' }
  }

  switch (execution.outcome) {
    case 'dispatched': {
      const result = execution.result
      if (!result || typeof result !== 'object' || Array.isArray(result)
        || (Object.getPrototypeOf(result) !== Object.prototype && Object.getPrototypeOf(result) !== null)) {
        return { ...common, outcome: 'handler_failure', code: 'INVALID_EXECUTION_RESULT' }
      }
      return {
        ...common,
        outcome: 'dispatched',
        code: 'OK',
        result,
      }
    }
    case 'authorization_denied':
      return { ...common, outcome: 'authorization_denied', code: 'AUTHORIZATION_DENIED' }
    case 'approval_required':
      return {
        ...common,
        outcome: 'approval_required',
        code: SAFE_APPROVAL_CODES.has(execution.code) ? execution.code : 'APPROVAL_REQUIRED',
      }
    case 'approval_rejected':
      return { ...common, outcome: 'approval_rejected', code: 'APPROVAL_REJECTED' }
    case 'handler_failure':
      return { ...common, outcome: 'handler_failure', code: 'HANDLER_FAILURE' }
    default:
      return { ...common, outcome: 'rejected', code: 'REQUEST_REJECTED' }
  }
}

function toolResult(value) {
  return {
    structuredContent: value,
    content: [{ type: 'text', text: JSON.stringify(value) }],
    isError: value.outcome !== 'dispatched',
  }
}

export function createFreecadStatusToolHandler({ areaBRuntime, coreNodeId, invocationControl, requestIdFactory = randomUUID } = {}) {
  if (typeof areaBRuntime?.executeCapability !== 'function') {
    throw new TypeError('Area B runtime executeCapability interface is required.')
  }
  if (typeof coreNodeId !== 'string' || coreNodeId.length < 1 || coreNodeId.length > 256) {
    throw new TypeError('A trusted Core Node ID is required.')
  }
  if (typeof requestIdFactory !== 'function') throw new TypeError('requestIdFactory must be a function.')
  if (typeof invocationControl?.consumeAttempt !== 'function') throw new TypeError('Trusted Area B invocation control is required.')

  return async function handleFreecadApplicationStatus(argumentsValue) {
    try {
      // Reserve the sole attempt before request processing. The broker owns this
      // budget across MCP connections and consumes denials, errors, and retries.
      await invocationControl.consumeAttempt()
    } catch (error) {
      let requestId = 'unavailable'
      try {
        const generated = requestIdFactory()
        if (typeof generated === 'string' && generated.length > 0 && generated.length <= 128) requestId = generated
      } catch {}
      const code = error?.code === 'INVOCATION_BUDGET_EXHAUSTED'
        ? 'INVOCATION_BUDGET_EXHAUSTED'
        : 'INVOCATION_CONTROL_UNAVAILABLE'
      return toolResult({
        request_id: requestId,
        core_node_id: coreNodeId,
        capability_id: CAPABILITY_ID,
        outcome: 'rejected',
        code,
      })
    }

    let requestId
    try {
      requestId = requestIdFactory()
    } catch {
      return toolResult({
        request_id: 'unavailable',
        core_node_id: coreNodeId,
        capability_id: CAPABILITY_ID,
        outcome: 'handler_failure',
        code: 'REQUEST_ID_UNAVAILABLE',
      })
    }
    if (typeof requestId !== 'string' || requestId.length < 1 || requestId.length > 128) {
      return toolResult({
        request_id: 'unavailable',
        core_node_id: coreNodeId,
        capability_id: CAPABILITY_ID,
        outcome: 'handler_failure',
        code: 'REQUEST_ID_UNAVAILABLE',
      })
    }

    let validArguments = false
    try {
      validArguments = isExactEmptyObject(argumentsValue)
    } catch {
      validArguments = false
    }
    if (!validArguments) {
      return toolResult({
        request_id: requestId,
        core_node_id: coreNodeId,
        capability_id: CAPABILITY_ID,
        outcome: 'rejected',
        code: 'INVALID_ARGUMENTS',
      })
    }

    let execution
    try {
      execution = await areaBRuntime.executeCapability({
        request_id: requestId,
        core_node_id: coreNodeId,
        capability_id: CAPABILITY_ID,
        arguments: {},
      })
    } catch {
      execution = null
    }
    try {
      return toolResult(safeOutcome(execution, requestId, coreNodeId))
    } catch {
      return toolResult({
        request_id: requestId,
        core_node_id: coreNodeId,
        capability_id: CAPABILITY_ID,
        outcome: 'handler_failure',
        code: 'EXECUTION_FAILED',
      })
    }
  }
}

/** Creates a fresh MCP server containing exactly the fixed status tool. */
export function createFreecadStatusMcpServer(options = {}) {
  const handler = createFreecadStatusToolHandler(options)
  const server = new McpServer({ name: 'parametric-area-b-status', version: '1.0.0' })
  server.registerTool(TOOL_NAME, {
    title: 'FreeCAD application status',
    description: 'Request a read-only application status observation through Area B governance and explicit local operator approval.',
    inputSchema,
    outputSchema,
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  }, handler)
  return server
}

export const FREECAD_STATUS_MCP_TOOL_NAME = TOOL_NAME
export const FREECAD_STATUS_CAPABILITY_ID = CAPABILITY_ID
export const FREECAD_STATUS_OUTPUT_REFERENCE = OUTPUT_REFERENCE
