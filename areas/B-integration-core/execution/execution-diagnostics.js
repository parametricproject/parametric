const DIAGNOSTIC_STAGES = new Set([
  'backend_process_startup',
  'backend_process_exit',
  'mcp_initialization',
  'tool_discovery',
  'approved_tool_invocation',
  'mcp_envelope_validation',
  'area_c_payload_parsing',
  'area_c_schema_validation',
  'area_c_positive_verification',
  'shutdown_cleanup',
])

const DIAGNOSTIC_OUTCOMES = new Set(['started', 'passed', 'failed'])
const DIAGNOSTIC_CODES = new Set([
  'BACKEND_UNAVAILABLE', 'BACKEND_TIMEOUT', 'BACKEND_CANCELLED',
  'BACKEND_PROTOCOL_ERROR', 'BACKEND_CALL_FAILED', 'BACKEND_INCOMPATIBLE',
  'BACKEND_TOOL_ERROR', 'BACKEND_RESULT_INVALID',
  'BACKEND_COMPATIBLE',
  'EXECUTION_RESULT_INVALID', 'VERIFICATION_FAILED', 'SHUTDOWN_FAILED',
])
const MAX_DIAGNOSTIC_EVENTS = 32
const SAFE_ID = /^[A-Za-z0-9._:-]{1,128}$/
const SAFE_PROTOCOL_ERRORS = new Set([
  'spawn_failure', 'transport_closed', 'timeout', 'cancelled', 'mcp_initialization',
  'tool_discovery', 'tool_inventory_mismatch', 'malformed_mcp_response',
  'invalid_mcp_result_shape', 'tool_reported_error', 'area_c_result_shape', 'recovery_snapshot_label_mismatch', 'unknown',
])

/** Emits bounded lifecycle fields and opaque trusted request identifiers only. */
export function createExecutionDiagnosticReporter(sink, { maxEvents = MAX_DIAGNOSTIC_EVENTS } = {}) {
  if (sink !== undefined && typeof sink !== 'function') throw new TypeError('Diagnostic sink must be a function.')
  if (!Number.isInteger(maxEvents) || maxEvents < 1 || maxEvents > MAX_DIAGNOSTIC_EVENTS) {
    throw new TypeError('Diagnostic event limit is outside the supported bound.')
  }
  let emitted = 0
  return (stage, outcome, code, context = {}) => {
    if (!DIAGNOSTIC_STAGES.has(stage) || !DIAGNOSTIC_OUTCOMES.has(outcome)
      || (code !== undefined && !DIAGNOSTIC_CODES.has(code)) || emitted >= maxEvents) return false
    if (!context || typeof context !== 'object' || Array.isArray(context)
      || (Object.getPrototypeOf(context) !== Object.prototype && Object.getPrototypeOf(context) !== null)
      || Reflect.ownKeys(context).some((key) => !['request_id', 'invocation_id', 'core_node_id', 'capability_id', 'backend_tool', 'protocol_error', 'child_exit_status'].includes(key))) return false
    const safeContext = {}
    for (const key of ['request_id', 'invocation_id', 'core_node_id', 'capability_id', 'backend_tool']) {
      const descriptor = Object.getOwnPropertyDescriptor(context, key)
      if (descriptor && (!descriptor.enumerable || !Object.hasOwn(descriptor, 'value'))) return false
      const value = descriptor?.value
      if (value !== undefined) {
        if (typeof value !== 'string' || !SAFE_ID.test(value)) return false
        safeContext[key] = value
      }
    }
    const protocolDescriptor = Object.getOwnPropertyDescriptor(context, 'protocol_error')
    if (protocolDescriptor && (!protocolDescriptor.enumerable || !Object.hasOwn(protocolDescriptor, 'value'))) return false
    const protocolError = protocolDescriptor?.value
    if (protocolError !== undefined) {
      if (!SAFE_PROTOCOL_ERRORS.has(protocolError)) return false
      safeContext.protocol_error = protocolError
    }
    const exitDescriptor = Object.getOwnPropertyDescriptor(context, 'child_exit_status')
    if (exitDescriptor && (!exitDescriptor.enumerable || !Object.hasOwn(exitDescriptor, 'value'))) return false
    const childExitStatus = exitDescriptor?.value
    if (childExitStatus !== undefined) {
      if (childExitStatus !== null
        && (!Number.isInteger(childExitStatus) || childExitStatus < 0 || childExitStatus > 255)) return false
      safeContext.child_exit_status = childExitStatus
    }
    emitted += 1
    if (sink) {
      const event = Object.freeze({ stage, outcome, ...(code ? { code } : {}), ...safeContext })
      try { sink(event) } catch { /* Diagnostics must never change execution outcomes. */ }
    }
    return true
  }
}

export const EXECUTION_DIAGNOSTIC_LIMIT = MAX_DIAGNOSTIC_EVENTS
