import { resolveAssignmentReferences } from '../../D-agent-definition/assignment/assignment-validation.js'

/**
 * Resolve the Core Node's sole assigned Primary from an Area D assignment and
 * the exact Area D definition registry. This is startup/configuration context,
 * never an identity accepted from an operation request. Secondary assignments
 * are refused until Area B has an authenticated per-request role selector.
 */
export function resolveTrustedAreaDPrimaryIdentity({ coreNodeId, areaDIdentityContext } = {}) {
  if (typeof coreNodeId !== 'string' || !coreNodeId
    || !areaDIdentityContext || typeof areaDIdentityContext !== 'object' || Array.isArray(areaDIdentityContext)) return null
  const { assignment, definitionRegistry } = areaDIdentityContext
  if (!assignment || assignment.core_node_id !== coreNodeId
    || assignment.secondary_agent !== undefined
    || typeof definitionRegistry?.getDefinition !== 'function') return null
  let resolved
  try { resolved = resolveAssignmentReferences(assignment, definitionRegistry) } catch { return null }
  if (resolved.status !== 'resolved' || resolved.references.length !== 1
    || resolved.references[0].role !== 'primary') return null
  const reference = resolved.references[0]
  let definition
  try { definition = definitionRegistry.getDefinition(reference.agent_id, reference.definition_version) } catch { return null }
  if (!definition || definition.agent_id !== reference.agent_id
    || definition.definition_version !== reference.definition_version) return null
  return Object.freeze({
    agent_id: reference.agent_id,
    definition_version: reference.definition_version,
    assignment_role: 'primary',
  })
}

export function createApprovalIdentityBinding({
  agentIdentity,
  registeredModule,
  coreNodeId,
  moduleId,
} = {}) {
  const application = registeredModule?.application
  if (!agentIdentity || typeof agentIdentity.agent_id !== 'string' || !agentIdentity.agent_id
    || typeof agentIdentity.definition_version !== 'string' || !agentIdentity.definition_version
    || agentIdentity.assignment_role !== 'primary'
    || !registeredModule || registeredModule.module_id !== moduleId
    || typeof application?.id !== 'string' || !application.id
    || typeof application?.name !== 'string' || !application.name
    || typeof coreNodeId !== 'string' || !coreNodeId) return null
  return Object.freeze({
    core_node_id: coreNodeId,
    module_id: moduleId,
    agent_id: agentIdentity.agent_id,
    agent_definition_version: agentIdentity.definition_version,
    agent_assignment_role: agentIdentity.assignment_role,
    target_application_id: application.id,
    target_application_name: application.name,
  })
}

export function isValidApprovalIdentityBinding(value) {
  const keys = [
    'core_node_id', 'module_id', 'agent_id', 'agent_definition_version', 'agent_assignment_role',
    'target_application_id', 'target_application_name',
  ]
  return Boolean(value && typeof value === 'object' && !Array.isArray(value)
    && Reflect.ownKeys(value).length === keys.length
    && Reflect.ownKeys(value).every((key) => keys.includes(key))
    && keys.filter((key) => key !== 'agent_assignment_role').every((key) => typeof value[key] === 'string' && value[key].length > 0)
    && value.agent_assignment_role === 'primary')
}
