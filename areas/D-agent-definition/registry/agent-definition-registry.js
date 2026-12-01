import { readFileSync } from 'node:fs'
import Ajv2020 from 'ajv/dist/2020.js'

const schemaUrl = new URL('../schemas/v1/agent-definition.schema.json', import.meta.url)
const schema = JSON.parse(readFileSync(schemaUrl, 'utf8'))
const validator = new Ajv2020({ allErrors: true }).compile(schema)

function cloneJsonData(value, ancestors = new Set()) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value !== 'object') throw new TypeError('Not JSON-compatible data')
  if (ancestors.has(value)) throw new TypeError('Cyclic data')

  const nextAncestors = new Set(ancestors)
  nextAncestors.add(value)
  if (Array.isArray(value)) {
    const keys = Reflect.ownKeys(value)
    if (keys.length !== value.length + 1 || keys.some((key) => {
      if (key === 'length') return false
      if (typeof key !== 'string' || !/^(0|[1-9]\d*)$/.test(key)) return true
      return Number(key) >= value.length
    })) throw new TypeError('Non-JSON array properties')

    const result = []
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index))
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Invalid array element')
      result.push(cloneJsonData(descriptor.value, nextAncestors))
    }
    return result
  }

  const prototype = Object.getPrototypeOf(value)
  if (prototype !== Object.prototype && prototype !== null) throw new TypeError('Non-plain object')
  const result = {}
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string') throw new TypeError('Non-string object key')
    const descriptor = Object.getOwnPropertyDescriptor(value, key)
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('Invalid object property')
    Object.defineProperty(result, key, {
      value: cloneJsonData(descriptor.value, nextAncestors),
      enumerable: true,
      configurable: true,
      writable: true,
    })
  }
  return result
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child)
    Object.freeze(value)
  }
  return value
}

function structurallyEqual(left, right) {
  if (Object.is(left, right)) return true
  if (Array.isArray(left) || Array.isArray(right)) {
    return Array.isArray(left)
      && Array.isArray(right)
      && left.length === right.length
      && left.every((item, index) => structurallyEqual(item, right[index]))
  }
  if (left === null || right === null || typeof left !== 'object' || typeof right !== 'object') return false
  const leftKeys = Object.keys(left)
  const rightKeys = Object.keys(right)
  return leftKeys.length === rightKeys.length
    && leftKeys.every((key) => Object.hasOwn(right, key) && structurallyEqual(left[key], right[key]))
}

function safeValidationIssues(errors = []) {
  return deepFreeze(errors.map(({ instancePath, keyword, message }) => ({
    instancePath: typeof instancePath === 'string' ? instancePath : '',
    keyword: typeof keyword === 'string' ? keyword : 'validation',
    message: typeof message === 'string' ? message : 'Definition does not satisfy the Area D schema.',
  })))
}

export class AgentDefinitionRegistryError extends Error {
  constructor(name, kind, category, message, details = {}) {
    super(message)
    this.name = name
    this.kind = kind
    this.category = category
    this.details = deepFreeze(details)
  }
}

export class InvalidAgentDefinitionError extends AgentDefinitionRegistryError {
  constructor(issues) {
    super(
      'InvalidAgentDefinitionError',
      'invalid-agent-definition',
      'validation',
      'Agent definition is invalid under the Area D Agent Definition v1 schema.',
      { issues: safeValidationIssues(issues) },
    )
  }
}

export class AgentDefinitionConflictError extends AgentDefinitionRegistryError {
  constructor(agentId, definitionVersion) {
    super(
      'AgentDefinitionConflictError',
      'agent-definition-conflict',
      'conflict',
      'A different definition is already registered under this exact identity and version.',
      { agent_id: agentId, definition_version: definitionVersion },
    )
  }
}

function invalidDataIssue() {
  return [{ instancePath: '', keyword: 'json-data', message: 'Definition must contain only plain JSON-compatible data.' }]
}

function validateDefinition(input) {
  let candidate
  try {
    candidate = cloneJsonData(input)
  } catch {
    throw new InvalidAgentDefinitionError(invalidDataIssue())
  }
  try {
    if (!validator(candidate)) throw new InvalidAgentDefinitionError(validator.errors ?? [])
  } catch (error) {
    if (error instanceof InvalidAgentDefinitionError) throw error
    // Proxies and exotic objects can throw during inspection; do not leak their values or errors.
    throw new InvalidAgentDefinitionError(invalidDataIssue())
  }
  return candidate
}

function assertLookupIdentifier(value, field) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new TypeError(`${field} must be a non-empty string.`)
  }
}

function compareExactText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0
}

/** Create an instance-local, in-memory registry of immutable definition revisions. */
export function createAgentDefinitionRegistry() {
  const definitions = new Map()

  function registerDefinition(input) {
    const candidate = validateDefinition(input)
    const { agent_id: agentId, definition_version: definitionVersion } = candidate
    let versions = definitions.get(agentId)

    if (versions?.has(definitionVersion)) {
      const existing = versions.get(definitionVersion)
      if (!structurallyEqual(existing, candidate)) {
        throw new AgentDefinitionConflictError(agentId, definitionVersion)
      }
      return Object.freeze({ status: 'already_registered', agent_id: agentId, definition_version: definitionVersion })
    }

    const snapshot = deepFreeze(candidate)
    if (!versions) {
      versions = new Map()
      definitions.set(agentId, versions)
    }
    versions.set(definitionVersion, snapshot)
    return Object.freeze({ status: 'registered', agent_id: agentId, definition_version: definitionVersion })
  }

  function getDefinition(agentId, definitionVersion) {
    assertLookupIdentifier(agentId, 'agent_id')
    assertLookupIdentifier(definitionVersion, 'definition_version')
    const definition = definitions.get(agentId)?.get(definitionVersion)
    return definition === undefined ? null : cloneJsonData(definition)
  }

  function listDefinitions() {
    const identities = []
    for (const [agentId, versions] of definitions) {
      for (const definitionVersion of versions.keys()) {
        identities.push({ agent_id: agentId, definition_version: definitionVersion })
      }
    }
    identities.sort((left, right) => compareExactText(left.agent_id, right.agent_id)
      || compareExactText(left.definition_version, right.definition_version))
    return identities
  }

  return Object.freeze({ registerDefinition, getDefinition, listDefinitions })
}
