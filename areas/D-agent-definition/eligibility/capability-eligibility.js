import { readFileSync } from 'node:fs'
import Ajv2020 from 'ajv/dist/2020.js'
import addFormats from 'ajv-formats'

const definitionSchema = JSON.parse(readFileSync(new URL('../schemas/v1/agent-definition.schema.json', import.meta.url), 'utf8'))
const capabilitySchema = JSON.parse(readFileSync(new URL('../../../contracts/capability-discovery/v1/capability.schema.json', import.meta.url), 'utf8'))
const capabilityListSchema = JSON.parse(readFileSync(new URL('../../../contracts/capability-discovery/v1/capability-list.schema.json', import.meta.url), 'utf8'))

const ajv = new Ajv2020({ allErrors: true })
addFormats(ajv, ['date-time'])
const validateDefinition = ajv.compile(definitionSchema)
ajv.addSchema(capabilitySchema)
const validateCapabilityList = ajv.compile(capabilityListSchema)

function cloneJsonData(value, ancestors = new Set()) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value !== 'object' || ancestors.has(value)) throw new TypeError('invalid-json-data')

  const nextAncestors = new Set(ancestors)
  nextAncestors.add(value)
  if (Array.isArray(value)) {
    const keys = Reflect.ownKeys(value)
    if (keys.length !== value.length + 1 || keys.some((key) => {
      if (key === 'length') return false
      return typeof key !== 'string' || !/^(0|[1-9]\d*)$/.test(key) || Number(key) >= value.length
    })) throw new TypeError('invalid-json-data')
    const copy = []
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index))
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('invalid-json-data')
      copy.push(cloneJsonData(descriptor.value, nextAncestors))
    }
    return copy
  }

  const prototype = Object.getPrototypeOf(value)
  if (prototype !== Object.prototype && prototype !== null) throw new TypeError('invalid-json-data')
  const copy = {}
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string') throw new TypeError('invalid-json-data')
    const descriptor = Object.getOwnPropertyDescriptor(value, key)
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('invalid-json-data')
    Object.defineProperty(copy, key, {
      value: cloneJsonData(descriptor.value, nextAncestors),
      enumerable: true,
      configurable: true,
      writable: true,
    })
  }
  return copy
}

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) deepFreeze(child)
    Object.freeze(value)
  }
  return value
}

function compareText(left, right) {
  return left < right ? -1 : left > right ? 1 : 0
}

function safeIssues(errors, basePath, fallbackCode) {
  if (!errors?.length) return [{ path: basePath, code: fallbackCode }]
  return errors.map((error) => ({
    // Ajv instance paths only traverse schema-defined fields for these strict schemas.
    path: `${basePath}${error.instancePath ?? ''}`,
    code: error.keyword === 'required' ? 'required_property'
      : error.keyword === 'additionalProperties' ? 'unknown_property'
        : error.keyword === 'type' ? 'invalid_type'
          : error.keyword === 'format' ? 'invalid_format'
            : error.keyword === 'minLength' ? 'empty_string'
              : error.keyword === 'maxLength' ? 'value_too_long'
                : 'invalid_value',
  })).sort((left, right) => compareText(left.path, right.path) || compareText(left.code, right.code))
}

function invalidResult(issues, agent) {
  const result = {
    status: 'invalid',
    advisory_only: true,
    ...(agent ? { agent_definition: agent } : {}),
    issues: issues.sort((left, right) => compareText(left.path, right.path) || compareText(left.code, right.code)),
  }
  return deepFreeze(result)
}

function prepareDefinition(input) {
  let candidate
  try {
    candidate = cloneJsonData(input)
  } catch {
    return { result: invalidResult([{ path: '/agent_definition', code: 'invalid_json_data' }]) }
  }

  try {
    if (!validateDefinition(candidate)) {
      return { result: invalidResult(safeIssues(validateDefinition.errors, '/agent_definition', 'invalid_agent_definition')) }
    }
  } catch {
    return { result: invalidResult([{ path: '/agent_definition', code: 'invalid_json_data' }]) }
  }

  return {
    definition: candidate,
    identity: { agent_id: candidate.agent_id, definition_version: candidate.definition_version },
  }
}

function prepareDiscoverySnapshot(input, identity) {
  let snapshot
  try {
    snapshot = cloneJsonData(input)
  } catch {
    return { result: invalidResult([{ path: '/discovery', code: 'invalid_json_data' }], identity) }
  }
  if (!Array.isArray(snapshot)) {
    return { result: invalidResult([{ path: '/discovery', code: 'invalid_snapshot_type' }], identity) }
  }

  const issues = []
  const seenModules = new Set()
  const observedCapabilities = new Set()

  snapshot.forEach((moduleSnapshot, index) => {
    const basePath = `/discovery/${index}`
    try {
      if (!validateCapabilityList(moduleSnapshot)) {
        issues.push(...safeIssues(validateCapabilityList.errors, basePath, 'invalid_capability_list'))
        return
      }
    } catch {
      issues.push({ path: basePath, code: 'invalid_json_data' })
      return
    }

    if (seenModules.has(moduleSnapshot.module_id)) {
      issues.push({ path: `${basePath}/module_id`, code: 'duplicate_module_id' })
    }
    seenModules.add(moduleSnapshot.module_id)

    const seenCapabilities = new Set()
    for (const capability of moduleSnapshot.capabilities) {
      if (seenCapabilities.has(capability.capability_id)) {
        issues.push({ path: `${basePath}/capabilities`, code: 'duplicate_capability_id' })
      }
      seenCapabilities.add(capability.capability_id)
      observedCapabilities.add(JSON.stringify([moduleSnapshot.module_id, capability.capability_id]))
    }
  })

  if (issues.length) return { result: invalidResult(issues, identity) }
  return { snapshot, observedCapabilities }
}

/** Evaluate declared capability interests against a complete caller-supplied Area B discovery snapshot. */
export function evaluateCapabilityEligibility(agentDefinitionInput, discoverySnapshotInput) {
  const preparedDefinition = prepareDefinition(agentDefinitionInput)
  if (preparedDefinition.result) return preparedDefinition.result

  const { definition, identity } = preparedDefinition
  const preparedSnapshot = prepareDiscoverySnapshot(discoverySnapshotInput, identity)
  if (preparedSnapshot.result) return preparedSnapshot.result

  const provenance = preparedSnapshot.snapshot.map(({ module_id, discovered_at }) => ({ module_id, discovered_at }))
  const interests = definition.capability_interests ?? []
  if (interests.length === 0) {
    return deepFreeze({
      status: 'no_declarations',
      advisory_only: true,
      agent_definition: identity,
      outcomes: [],
      discovery_provenance: provenance,
    })
  }

  const outcomes = interests.map(({ module_id, capability_id }) => {
    const found = preparedSnapshot.observedCapabilities.has(JSON.stringify([module_id, capability_id]))
    return {
      capability: { module_id, capability_id },
      eligibility: found ? 'advisory_eligible' : 'not_eligible',
      reason_code: found ? 'discovered_match' : 'not_discovered',
    }
  })

  return deepFreeze({
    status: 'evaluated',
    advisory_only: true,
    agent_definition: identity,
    outcomes,
    discovery_provenance: provenance,
  })
}
