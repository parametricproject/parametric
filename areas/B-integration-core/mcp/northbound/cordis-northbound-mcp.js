import { presentExecution } from './image-result.js'
import { randomUUID } from 'node:crypto'
import { InMemoryTransport, McpServer, fromJsonSchema } from '@modelcontextprotocol/server'
import { Client } from '@modelcontextprotocol/client'
import Ajv2020 from 'ajv/dist/2020.js'

function fail(code) { throw Object.assign(new Error(code), { code }) }

function toolName(capabilityId) {
  return `parametric_${capabilityId.replace(/[^A-Za-z0-9_]/g, '_')}`
}

export const RECOVERABLE_DOCUMENTS_CAPABILITY = 'freecad.document.list_recoverable'
const recoveryDiscoverySchema = Object.freeze({ type: 'object', properties: {}, additionalProperties: false })

function exactObject(value) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value)
    && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null))
}

function validEffects(effects) {
  return Array.isArray(effects) && effects.every((effect) => typeof effect === 'string' && effect.trim().length > 0)
    && new Set(effects).size === effects.length
}

function validateOperationMapping(mapping, ajv) {
  if (!exactObject(mapping) || !validEffects(mapping.effects) || !exactObject(mapping.tools)) fail('NORTHBOUND_OPERATION_MAPPING_INVALID')
  const toolEntries = Object.entries(mapping.tools)
  if (toolEntries.length === 0) fail('NORTHBOUND_OPERATION_MAPPING_INVALID')
  const toolEffects = new Set()
  for (const [name, tool] of toolEntries) {
    if (!name.trim() || !exactObject(tool) || !exactObject(tool.argumentsSchema) || !validEffects(tool.effects)) {
      fail('NORTHBOUND_OPERATION_MAPPING_INVALID')
    }
    try { ajv.compile(tool.argumentsSchema) } catch { fail('NORTHBOUND_OPERATION_MAPPING_INVALID') }
    for (const effect of tool.effects) toolEffects.add(effect)
  }
  if (toolEffects.size !== mapping.effects.length || mapping.effects.some((effect) => !toolEffects.has(effect))) {
    fail('NORTHBOUND_OPERATION_MAPPING_INVALID')
  }
}

/**
 * Creates a process-local Northbound MCP server backed by the trusted Area B
 * runtime. It publishes only exact registered module/capability pairs. The
 * OpenCode plugin is the only client; no network listener or stdio endpoint is
 * created. Every call still enters Cordis through executeBrokerApprovedCapability.
 */
export async function createCordisNorthboundMcp({
  areaBRuntime,
  moduleId,
  capabilityIds,
  capabilityMappings,
  schemaDocuments,
  listRecoverableDocuments,
  requestIdFactory = randomUUID,
  serverTransport,
  sessionInfo,
} = {}) {
  if (typeof areaBRuntime?.getRegisteredModule !== 'function'
    || typeof areaBRuntime?.listDiscoverableCapabilities !== 'function'
    || typeof areaBRuntime?.executeBrokerApprovedCapability !== 'function'
    || typeof moduleId !== 'string' || !moduleId
    || !capabilityMappings || typeof capabilityMappings !== 'object' || Array.isArray(capabilityMappings)
    || !schemaDocuments || typeof schemaDocuments !== 'object' || Array.isArray(schemaDocuments)
    || !Array.isArray(capabilityIds) || capabilityIds.length === 0
    || capabilityIds.some((id) => typeof id !== 'string' || !id.trim())
    || new Set(capabilityIds).size !== capabilityIds.length
    || typeof requestIdFactory !== 'function') fail('NORTHBOUND_CONFIGURATION_INVALID')

  const registeredModule = areaBRuntime.getRegisteredModule(moduleId)
  const discovered = areaBRuntime.listDiscoverableCapabilities()
  const entries = new Map()
  for (const entry of discovered.filter((item) => item.module_id === moduleId)) {
    for (const capability of entry.capabilities ?? []) {
      if (entries.has(capability.capability_id)) fail('NORTHBOUND_OPERATION_AMBIGUOUS')
      entries.set(capability.capability_id, capability)
    }
  }
  if (!registeredModule || entries.size === 0) fail('NORTHBOUND_REGISTRATION_UNAVAILABLE')

  const server = new McpServer({ name: 'parametric-cordis-northbound', version: '1.0.0' })
  if (serverTransport && sessionInfo) {
    server.registerResource('engine-selection', 'parametric://engine/selection', { mimeType: 'application/json' },
      async uri => ({ contents: [{ uri: uri.href, mimeType: 'application/json', text: JSON.stringify(sessionInfo) }] }))
  }
  const registeredTools = []
  const visibleNames = new Set()
  const ajv = new Ajv2020({ strict: true })
  for (const capabilityId of capabilityIds) {
    const capability = entries.get(capabilityId)
    if (!capability || typeof capability.input_schema?.reference !== 'string'
      || typeof capability.output_schema?.reference !== 'string') fail('NORTHBOUND_CAPABILITY_UNREGISTERED')
    if (typeof capability.name !== 'string' || !capability.name.trim()
      || typeof capability.description !== 'string' || !capability.description.trim()) fail('NORTHBOUND_CAPABILITY_INVALID')
    const mapping = Object.hasOwn(capabilityMappings, capabilityId) ? capabilityMappings[capabilityId] : undefined
    validateOperationMapping(mapping, ajv)
    const schema = schemaDocuments[capabilityId]
    if (!schema || schema.input_reference !== capability.input_schema.reference
      || schema.output_reference !== capability.output_schema.reference) fail('NORTHBOUND_SCHEMA_MISMATCH')
    if (!exactObject(schema.input_schema) || !exactObject(schema.output_schema)) fail('NORTHBOUND_SCHEMA_INVALID')
    try {
      ajv.compile(schema.input_schema)
      ajv.compile(schema.output_schema)
    } catch { fail('NORTHBOUND_SCHEMA_INVALID') }

    const mcpName = toolName(capabilityId)
    if (visibleNames.has(mcpName)) fail('NORTHBOUND_OPERATION_AMBIGUOUS')
    visibleNames.add(mcpName)
    server.registerTool(mcpName, {
      ...(serverTransport && { _meta: { 'parametric/capability-id': capabilityId } }),
      title: capability.name,
      description: `${capability.description} Exact Area B capability ${moduleId}/${capabilityId}.`,
      inputSchema: fromJsonSchema(schema.input_schema),
      annotations: {
        readOnlyHint: mapping.effects.every((effect) => effect.startsWith('inspect_') || effect.startsWith('read_')),
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
    }, async (argumentsValue, extra) => {
      if (!exactObject(argumentsValue)) fail('NORTHBOUND_ARGUMENTS_INVALID')
      let requestId
      try { requestId = requestIdFactory() } catch { fail('NORTHBOUND_REQUEST_ID_UNAVAILABLE') }
      if (typeof requestId !== 'string' || requestId.length < 1 || requestId.length > 128) fail('NORTHBOUND_REQUEST_ID_UNAVAILABLE')
      const context = extra.mcpReq
      const progressToken = context._meta?.progressToken
      let heartbeat
      const channelFailure = new AbortController()
      if (sessionInfo?.reviewMode === 'indefinite' && progressToken !== undefined) {
        const started = performance.now()
        heartbeat = setInterval(() => {
          context.notify({ method:'notifications/progress', params:{ progressToken,
            progress: Math.floor((performance.now() - started) / 1000), message:'Governed request outstanding (seconds)' },
          }).catch(() => channelFailure.abort())
        }, 15_000)
        heartbeat.unref()
      }
      let execution
      try {
        execution = await areaBRuntime.executeBrokerApprovedCapability({
          request_id: requestId,
          capability_id: capabilityId,
          arguments: argumentsValue,
        }, { signal: heartbeat ? AbortSignal.any([context.signal, channelFailure.signal]) : context.signal })
      } catch (error) {
        execution = { outcome: 'failed', code: typeof error?.code === 'string' ? error.code : 'AREA_B_EXECUTION_FAILED' }
      } finally { clearInterval(heartbeat) }
      const safe = execution && typeof execution === 'object' && !Array.isArray(execution)
        ? execution : { outcome: 'failed', code: 'AREA_B_RESULT_INVALID' }
      return presentExecution(safe)
    })
    registeredTools.push(Object.freeze({ capabilityId, name: mcpName, schema }))
  }

  if (listRecoverableDocuments !== undefined) {
    const name = toolName(RECOVERABLE_DOCUMENTS_CAPABILITY)
    const reconciliationEnabled = capabilityIds.includes('freecad.document.reconcile_recovery')
    if (typeof listRecoverableDocuments !== 'function' || visibleNames.has(name)
      || (!capabilityIds.includes('freecad.document.reopen') && !reconciliationEnabled)) fail('NORTHBOUND_CONFIGURATION_INVALID')
    const description = 'List verified document identities configured by the operator before reopen or reconciliation. A verified_reconciliation_target is eligible for read-only reconciliation only. This does not inspect the live document.'
    server.registerTool(name, {
      title: 'List recoverable documents', description,
      inputSchema: fromJsonSchema(recoveryDiscoverySchema),
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    }, async () => {
      const records = await listRecoverableDocuments()
      if (!Array.isArray(records) || records.length > 32) fail('NORTHBOUND_RECOVERY_DISCOVERY_INVALID')
      const names = new Set()
      const documents = records.map((record) => {
        if (!exactObject(record) || typeof record.name !== 'string' || !record.name || record.name.length > 128
          || typeof record.label !== 'string' || !record.label || record.label.length > 128
          || names.has(record.name)) fail('NORTHBOUND_RECOVERY_DISCOVERY_INVALID')
        names.add(record.name)
        const status = record.status ?? 'verified_snapshot'
        if (status !== 'verified_snapshot' && !(reconciliationEnabled && status === 'verified_reconciliation_target')) {
          fail('NORTHBOUND_RECOVERY_DISCOVERY_INVALID')
        }
        return { name: record.name, label: record.label, status }
      })
      const result = { outcome: 'verified', documents }
      return { structuredContent: result, content: [{ type: 'text', text: JSON.stringify(result) }] }
    })
    registeredTools.push(Object.freeze({
      capabilityId: RECOVERABLE_DOCUMENTS_CAPABILITY, name, description,
      schema: { input_schema: recoveryDiscoverySchema },
    }))
  }

  if (serverTransport) {
    await server.connect(serverTransport)
    return Object.freeze({ tools: Object.freeze(registeredTools), close: () => server.close() })
  }
  const [clientTransport, localServerTransport] = InMemoryTransport.createLinkedPair()
  const client = new Client({ name: 'parametric-opencode-area-a', version: '1.0.0' })
  await server.connect(localServerTransport)
  await client.connect(clientTransport)
  let closed = false
  return Object.freeze({
    tools: Object.freeze(registeredTools),
    async callTool(name, argumentsValue, options) {
      if (closed) fail('NORTHBOUND_CLOSED')
      return client.callTool({ name, arguments: argumentsValue }, options)
    },
    async close() {
      if (closed) return
      closed = true
      await Promise.allSettled([client.close(), server.close()])
    },
  })
}

export { toolName as cordisNorthboundToolName }
