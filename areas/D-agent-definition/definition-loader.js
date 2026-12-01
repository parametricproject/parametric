import { readPackage } from '../../tools/engine/package-files.js'
import { createAgentDefinitionRegistry } from './registry/agent-definition-registry.js'
import { resolveAssignmentReferences } from './assignment/assignment-validation.js'

export function loadAgentPackages(packages, assignment) {
  const registry = createAgentDefinitionRegistry()
  const available = new Map()
  for (const { root, descriptor } of packages) {
    const { pkg, resources } = readPackage(root, descriptor, 'agent')
    const definition = JSON.parse(resources.get('definition').text)
    const key = pkg.id + '@' + pkg.version
    if (!['primary','secondary'].includes(pkg.role) || available.has(key)
      || definition.agent_id !== pkg.id || definition.definition_version !== pkg.version) throw Error('Invalid agent identity or role')
    registry.registerDefinition(definition)
    function references(kind) {
      return (definition[kind + '_references'] ?? []).map(ref => {
        const resource = resources.get(kind + ':' + ref.id + '@' + ref.version)
        if (!resource) throw Error('Unresolved agent resource: ' + ref.id)
        return { ...ref, text:resource.text }
      })
    }
    available.set(key, { role: pkg.role, definition: registry.getDefinition(pkg.id, pkg.version),
      instructions: resources.get('instructions')?.text, knowledge: resources.get('knowledge')?.text, skills: references('skill'), knowledgeReferences: references('knowledge') })
  }
  if (assignment) {
    const result = resolveAssignmentReferences(assignment, registry)
    if (result.status !== 'resolved' || result.references.some(ref =>
      available.get(ref.agent_id + '@' + ref.definition_version)?.role !== ref.role)) throw Error('Incompatible agent assignment')
  }
  return { available, registry }
}
