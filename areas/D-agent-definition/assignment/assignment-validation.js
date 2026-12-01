import { readFileSync } from 'node:fs'
import Ajv2020 from 'ajv/dist/2020.js'

const schemaUrl = new URL('../schemas/v1/assignment.schema.json', import.meta.url)
const schema = JSON.parse(readFileSync(schemaUrl, 'utf8'))
const validateSchema = new Ajv2020({ allErrors: true }).compile(schema)

function cloneJsonData(value, ancestors = new Set()) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value !== 'object' || ancestors.has(value)) throw new TypeError('not-json-data')

  const nextAncestors = new Set(ancestors)
  nextAncestors.add(value)
  if (Array.isArray(value)) {
    const keys = Reflect.ownKeys(value)
    if (keys.length !== value.length + 1 || keys.some((key) => {
      if (key === 'length') return false
      return typeof key !== 'string' || !/^(0|[1-9]\d*)$/.test(key) || Number(key) >= value.length
    })) throw new TypeError('not-json-data')
    const result = []
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index))
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('not-json-data')
      result.push(cloneJsonData(descriptor.value, nextAncestors))
    }
    return result
  }

  const prototype = Object.getPrototypeOf(value)
  if (prototype !== Object.prototype && prototype !== null) throw new TypeError('not-json-data')
  const result = {}
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string') throw new TypeError('not-json-data')
    const descriptor = Object.getOwnPropertyDescriptor(value, key)
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) throw new TypeError('not-json-data')
    Object.defineProperty(result, key, {
      value: cloneJsonData(descriptor.value, nextAncestors),
      enumerable: true,
      configurable: true,
      writable: true,
    })
  }
  return result
}

function escapePointerSegment(segment) {
  return segment.replaceAll('~', '~0').replaceAll('/', '~1')
}

function schemaIssue(error) {
  let path = error.instancePath ?? ''
  let code = 'invalid_value'
  if (error.keyword === 'required') {
    code = 'required_property'
    path += `/${escapePointerSegment(error.params.missingProperty)}`
  } else if (error.keyword === 'additionalProperties') {
    code = 'unknown_property'
    path += `/${escapePointerSegment(error.params.additionalProperty)}`
  } else if (error.keyword === 'type') {
    code = 'invalid_type'
  } else if (error.keyword === 'minLength') {
    code = 'empty_string'
  } else if (error.keyword === 'maxLength') {
    code = 'value_too_long'
  }
  return { path, code }
}

function sortIssues(issues) {
  return issues.sort((left, right) => left.path < right.path ? -1
    : left.path > right.path ? 1
      : left.code < right.code ? -1
        : left.code > right.code ? 1 : 0)
}

function invalid(issues) {
  return Object.freeze({ status: 'invalid', issues: Object.freeze(sortIssues(issues).map((issue) => Object.freeze(issue))) })
}

function prepareAssignment(input) {
  let assignment
  try {
    assignment = cloneJsonData(input)
  } catch {
    return { result: invalid([{ path: '', code: 'invalid_json_data' }]) }
  }

  try {
    if (!validateSchema(assignment)) return { result: invalid(validateSchema.errors.map(schemaIssue)) }
  } catch {
    return { result: invalid([{ path: '', code: 'invalid_json_data' }]) }
  }

  if (assignment.secondary_agent
    && assignment.primary_agent.agent_id === assignment.secondary_agent.agent_id
    && assignment.primary_agent.definition_version === assignment.secondary_agent.definition_version) {
    return { result: invalid([{ path: '/secondary_agent', code: 'duplicate_agent_reference' }]) }
  }
  return { assignment }
}

/** Validate assignment shape and the accepted cross-role duplicate-reference rule. */
export function validateAssignmentStructure(input) {
  const prepared = prepareAssignment(input)
  if (prepared.result) return prepared.result
  return Object.freeze({ status: 'valid', assignment: prepared.assignment })
}

/** Resolve exact pinned versions without mutating assignments or the registry. */
export function resolveAssignmentReferences(input, definitionRegistry) {
  const prepared = prepareAssignment(input)
  if (prepared.result) return prepared.result
  if (typeof definitionRegistry?.getDefinition !== 'function') {
    throw new TypeError('A read-only Area D definition registry lookup is required.')
  }

  const assignment = prepared.assignment
  const references = [
    { role: 'primary', path: '/primary_agent', ...assignment.primary_agent },
    ...(assignment.secondary_agent
      ? [{ role: 'secondary', path: '/secondary_agent', ...assignment.secondary_agent }]
      : []),
  ]
  const outcomes = references.map((reference) => {
    try {
      const definition = definitionRegistry.getDefinition(reference.agent_id, reference.definition_version)
      return {
        role: reference.role,
        path: reference.path,
        agent_id: reference.agent_id,
        definition_version: reference.definition_version,
        status: definition === null ? 'unresolved' : 'resolved',
        ...(definition === null ? { code: 'definition_not_found' } : {}),
      }
    } catch {
      return {
        role: reference.role,
        path: reference.path,
        agent_id: reference.agent_id,
        definition_version: reference.definition_version,
        status: 'unresolved',
        code: 'definition_lookup_failed',
      }
    }
  })
  const status = outcomes.every((reference) => reference.status === 'resolved') ? 'resolved' : 'unresolved'
  return Object.freeze({ status, references: Object.freeze(outcomes.map((reference) => Object.freeze(reference))) })
}
