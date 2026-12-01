import { resolveAssignmentReferences, validateAssignmentStructure } from '../../D-agent-definition/assignment/assignment-validation.js'

export const OPENCODE_LOCAL_QWEN_MODEL = 'llamacpp/qwen3.5-9b'
export const OPENCODE_STATUS_MCP_TOOL = 'parametric_status_freecad_application_status'
export const OPENCODE_PARAMETRIC_APPROVAL_ACTION = 'parametric_operation'

const CONFIG_AGENT_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child)
    Object.freeze(value)
  }
  return value
}

function requireConfigIdentifier(value, name) {
  if (typeof value !== 'string' || !CONFIG_AGENT_ID_PATTERN.test(value)) {
    throw new TypeError(`${name} is not supported as an OpenCode agent identifier.`)
  }
}

/**
 * Build an invocation-only OpenCode V2 overlay from one exact Area D Primary
 * assignment. The output config denies every tool except the existing
 * Area-B-governed mock status MCP tool. This is a routing restriction only;
 * Area B remains the authorization and execution boundary.
 */
export function createOpenCodePrimaryAgentConfig({
  assignment,
  definitionRegistry,
  expectedCoreNodeId,
  governedToolNames = [OPENCODE_STATUS_MCP_TOOL],
} = {}) {
  if (typeof definitionRegistry?.getDefinition !== 'function') {
    throw new TypeError('A read-only Area D definition registry is required.')
  }
  if (typeof expectedCoreNodeId !== 'string' || expectedCoreNodeId.length === 0) {
    throw new TypeError('A trusted expected Core Node ID is required.')
  }

  const validation = validateAssignmentStructure(assignment)
  if (validation.status !== 'valid') {
    throw new TypeError('The Area D assignment is invalid.')
  }
  const pinnedAssignment = validation.assignment
  if (pinnedAssignment.secondary_agent !== undefined) {
    throw new TypeError('OpenCode Primary integration supports one Primary and no Secondary.')
  }
  if (pinnedAssignment.core_node_id !== expectedCoreNodeId) {
    throw new TypeError('The Area D assignment Core Node ID does not match the trusted runtime identity.')
  }

  const resolution = resolveAssignmentReferences(pinnedAssignment, definitionRegistry)
  if (resolution.status !== 'resolved'
    || resolution.references.length !== 1
    || resolution.references[0].role !== 'primary') {
    throw new TypeError('The exact pinned Area D Primary definition could not be resolved.')
  }

  const { agent_id: agentId, definition_version: definitionVersion } = pinnedAssignment.primary_agent
  requireConfigIdentifier(agentId, 'Area D agent_id')
  requireConfigIdentifier(definitionVersion, 'Area D definition_version')
  const definition = definitionRegistry.getDefinition(agentId, definitionVersion)
  if (typeof definition?.behavior?.instructions !== 'string'
    || definition.behavior.instructions.trim().length === 0) {
    throw new TypeError('The exact pinned Area D Primary definition has no usable instructions.')
  }

  const openCodeAgentId = `parametric_primary_${agentId}_${definitionVersion}`
  const denyAll = { action: '*', resource: '*', effect: 'deny' }
  if (!Array.isArray(governedToolNames)
    || new Set(governedToolNames).size !== governedToolNames.length
    || governedToolNames.some((name) => typeof name !== 'string' || !/^parametric_[A-Za-z0-9_]{1,120}$/.test(name))) {
    throw new TypeError('An exact allowlist of Parametric-governed OpenCode tools is required.')
  }
  const agent = {
    description: `Area D Primary ${agentId}@${definitionVersion}`,
    mode: 'primary',
    model: OPENCODE_LOCAL_QWEN_MODEL,
    system: definition.behavior.instructions,
    permissions: [
      { ...denyAll },
      ...(governedToolNames.length > 0
        ? [{ action: OPENCODE_PARAMETRIC_APPROVAL_ACTION, resource: '*', effect: 'ask' }]
        : []),
      ...governedToolNames.map((name) => ({ action: name, resource: '*', effect: 'allow' })),
    ],
  }

  return deepFreeze({
    default_agent: openCodeAgentId,
    model: OPENCODE_LOCAL_QWEN_MODEL,
    permissions: [denyAll],
    agents: { [openCodeAgentId]: agent },
  })
}
