import { readFileSync } from 'node:fs'

const PRIMARY_DEFINITION_URL = new URL('../definitions/designer/r1.json', import.meta.url)

/** Register the checked-in POC Primary definition into an existing Area D registry. */
export function registerRepositoryPrimaryDefinition(definitionRegistry) {
  if (typeof definitionRegistry?.registerDefinition !== 'function') {
    throw new TypeError('A writable Area D definition registry is required for repository loading.')
  }
  const definition = JSON.parse(readFileSync(PRIMARY_DEFINITION_URL, 'utf8'))
  const registration = definitionRegistry.registerDefinition(definition)
  return Object.freeze({
    status: registration.status,
    agent_id: registration.agent_id,
    definition_version: registration.definition_version,
  })
}
