import { readFileSync } from 'node:fs'
import Ajv2020 from 'ajv/dist/2020.js'
import addFormats from 'ajv-formats'
import { serveStdio } from '@modelcontextprotocol/server/stdio'
import { createLocalApprovalBrokerClient } from '../approval/local-approval-broker-client.js'
import { createAreaBModuleRuntime } from '../runtime/area-b-runtime.js'
import { createFreecadStatusMcpServer } from './freecad-status-mcp-adapter.js'

const CAPABILITY_ID = 'freecad.application.status'
const OUTPUT_REFERENCE = 'freecad.application.status.output.v1'
const CORE_NODE_ID_ENV = 'PARAMETRIC_CORE_NODE_ID'
const APPROVAL_SOCKET_ENV = 'PARAMETRIC_AREA_B_APPROVAL_SOCKET'

function readJson(relativeUrl) {
  return JSON.parse(readFileSync(new URL(relativeUrl, import.meta.url), 'utf8'))
}

function mockStatusObservation() {
  return {
    observed_at: new Date().toISOString(),
    connection: 'unknown',
    application_identity: { status: 'unknown' },
    application_version: { status: 'unknown' },
    application_build: { status: 'unknown' },
    gui_availability: 'unknown',
    adapter_readiness: 'unknown',
  }
}

async function startMockServer() {
  const coreNodeId = process.env[CORE_NODE_ID_ENV]
  if (typeof coreNodeId !== 'string' || coreNodeId.length < 1 || coreNodeId.length > 256) {
    throw new Error('Trusted Core Node identity is unavailable.')
  }
  const approvalSocket = process.env[APPROVAL_SOCKET_ENV]
  if (typeof approvalSocket !== 'string' || !approvalSocket.startsWith('/')) {
    throw new Error('Trusted Area B approval broker is unavailable.')
  }
  const approvalBroker = createLocalApprovalBrokerClient({ socketPath: approvalSocket, timeoutMs: 35_000 })

  const manifest = readJson('../../../areas/C-application-execution/freecad/manifest/manifest.json')
  const capabilityList = readJson('../../../areas/C-application-execution/freecad/capabilities/capability-list.json')
  const outputSchema = readJson('../../../areas/C-application-execution/freecad/capabilities/application-status/v1/output.schema.json')
  const ajv = new Ajv2020({ allErrors: true })
  addFormats(ajv)
  const validateStatusOutput = ajv.compile(outputSchema)

  const runtime = createAreaBModuleRuntime({
    // This narrowly scoped allow rule is for this mock-only host harness.
    // The runtime/executor still deny by default when no policy is injected.
    authorizeCapabilityRequest: async (request) => request.core_node_id === coreNodeId
      && request.capability_id === CAPABILITY_ID
      && Reflect.ownKeys(request.arguments).length === 0,
    requestHumanApproval: approvalBroker.requestHumanApproval,
    mockStatusHandler: async () => mockStatusObservation(),
    validateMockStatusOutput: (value, schemaReference) => schemaReference === OUTPUT_REFERENCE && validateStatusOutput(value),
  })

  let runtimeClosed = false
  const closeRuntime = async () => {
    if (runtimeClosed) return
    runtimeClosed = true
    await runtime.shutdown()
  }

  try {
    await runtime.registerAreaBModuleServices()
    await runtime.registerModule(manifest)
    await runtime.reportModuleHealth(manifest.module_id, { status: 'available' })
    await runtime.publishCapabilityList(capabilityList)

    const server = createFreecadStatusMcpServer({ areaBRuntime: runtime, coreNodeId, invocationControl: approvalBroker })
    process.stderr.write('Area B mock MCP server ready on stdio.\n')
    const handle = serveStdio(() => server, {
      onerror: () => process.stderr.write('Area B mock MCP transport error.\n'),
    })

    process.stdin.once('end', () => {
      process.stderr.write('Area B mock MCP stdin reached EOF.\n')
      void closeRuntime().catch(() => process.stderr.write('Area B mock MCP runtime cleanup failed.\n'))
    })
    process.once('SIGINT', () => {
      void handle.close()
        .then(closeRuntime)
        .catch(() => {
          process.stderr.write('Area B mock MCP shutdown failed.\n')
          process.exitCode = 1
        })
    })
  } catch (error) {
    await closeRuntime().catch(() => {})
    throw error
  }
}

try {
  await startMockServer()
} catch {
  process.stderr.write('Area B mock MCP server could not start.\n')
  process.exitCode = 1
}
