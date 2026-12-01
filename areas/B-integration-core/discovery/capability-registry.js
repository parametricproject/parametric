import { ModuleNotFoundError } from '../module-manager/module-registry.js'

function cloneJsonData(value, ancestors = new Set()) {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value !== 'object') throw new TypeError('Value is not JSON-compatible data')
  if (ancestors.has(value)) throw new TypeError('Cyclic values are not JSON-compatible data')

  const nextAncestors = new Set(ancestors)
  nextAncestors.add(value)
  if (Array.isArray(value)) {
    const ownKeys = Reflect.ownKeys(value)
    if (ownKeys.length !== value.length + 1 || ownKeys.some((key) => {
      if (key === 'length') return false
      if (typeof key !== 'string' || !/^(0|[1-9]\d*)$/.test(key)) return true
      return Number(key) >= value.length
    })) throw new TypeError('Array contains non-JSON properties or sparse entries')

    const result = []
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = Object.getOwnPropertyDescriptor(value, String(index))
      if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) {
        throw new TypeError('Array contains a missing or accessor element')
      }
      result.push(cloneJsonData(descriptor.value, nextAncestors))
    }
    return result
  }

  const prototype = Object.getPrototypeOf(value)
  if (prototype !== Object.prototype && prototype !== null) throw new TypeError('Object is not a plain JSON object')
  const result = {}
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== 'string') throw new TypeError('Object contains a non-JSON key')
    const descriptor = Object.getOwnPropertyDescriptor(value, key)
    if (!descriptor?.enumerable || !Object.hasOwn(descriptor, 'value')) {
      throw new TypeError('Object contains a non-JSON property')
    }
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

function structuralEqual(left, right) {
  if (Object.is(left, right)) return true
  if (Array.isArray(left) || Array.isArray(right)) {
    return Array.isArray(left)
      && Array.isArray(right)
      && left.length === right.length
      && left.every((item, index) => structuralEqual(item, right[index]))
  }
  if (left === null || right === null || typeof left !== 'object' || typeof right !== 'object') return false
  const leftKeys = Object.keys(left)
  const rightKeys = Object.keys(right)
  return leftKeys.length === rightKeys.length
    && leftKeys.every((key) => Object.hasOwn(right, key) && structuralEqual(left[key], right[key]))
}

function validationIssues(errors = []) {
  return deepFreeze(errors.map(({ instancePath, keyword, message }) => ({
    instancePath: instancePath ?? '',
    keyword: keyword ?? 'validation',
    message: message ?? 'Capability publication does not satisfy its contract schema.',
  })))
}

export class CapabilityRegistryError extends Error {
  constructor(name, kind, category, message, details = {}) {
    super(message)
    this.name = name
    this.kind = kind
    this.category = category
    this.details = deepFreeze(cloneJsonData(details))
  }
}

export class InvalidCapabilityListError extends CapabilityRegistryError {
  constructor(issues) {
    super(
      'InvalidCapabilityListError',
      'invalid-capability-list',
      'validation',
      'Capability publication is not valid under the Capability Discovery v1 contract.',
      { issues: validationIssues(issues) },
    )
  }
}

export class InvalidCapabilityIdentifierError extends CapabilityRegistryError {
  constructor() {
    super('InvalidCapabilityIdentifierError', 'invalid-capability-id', 'validation', 'capability_id must be a non-empty string.')
  }
}

export class DuplicateCapabilityIdError extends CapabilityRegistryError {
  constructor(moduleId, capabilityId) {
    super(
      'DuplicateCapabilityIdError',
      'duplicate-capability-id',
      'contract',
      `Module ${moduleId} submitted capability_id ${capabilityId} more than once.`,
      { module_id: moduleId, capability_id: capabilityId },
    )
  }
}

export class CapabilityPublicationConflictError extends CapabilityRegistryError {
  constructor(moduleId) {
    super(
      'CapabilityPublicationConflictError',
      'capability-publication-conflict',
      'contract',
      `Module ${moduleId} already has a different capability snapshot; no update path is available.`,
      { module_id: moduleId },
    )
  }
}

function clonePublication(value) {
  try {
    return cloneJsonData(value)
  } catch {
    throw new InvalidCapabilityListError([{
      instancePath: '',
      keyword: 'json-data',
      message: 'Capability publication must contain only plain JSON-compatible data.',
    }])
  }
}

function compareText(left, right) {
  if (left < right) return -1
  if (left > right) return 1
  return 0
}

/** Creates a private, instance-local capability snapshot registry and discovery query. */
export function createCapabilityRegistry({ moduleRegistry, validator, now = () => new Date() }) {
  if (typeof moduleRegistry?.getRegisteredModule !== 'function'
    || typeof moduleRegistry?.listRegisteredModules !== 'function'
    || typeof validator?.validateCapability !== 'function'
    || typeof validator?.validateCapabilityList !== 'function') {
    throw new TypeError('Capability Registry requires the Area B Module Registry and contract validator services.')
  }

  const snapshots = new Map()

  async function publishCapabilityList(list) {
    const candidate = clonePublication(list)
    const validation = validator.validateCapabilityList(candidate)
    if (!validation.valid) throw new InvalidCapabilityListError(validation.errors)

    const registeredModule = moduleRegistry.getRegisteredModule(candidate.module_id)
    if (!registeredModule) throw new ModuleNotFoundError(candidate.module_id)

    const capabilityIds = new Set()
    for (const capability of candidate.capabilities) {
      if (capabilityIds.has(capability.capability_id)) {
        throw new DuplicateCapabilityIdError(candidate.module_id, capability.capability_id)
      }
      capabilityIds.add(capability.capability_id)
    }

    const snapshot = deepFreeze(candidate)
    const existing = snapshots.get(candidate.module_id)
    if (existing) {
      if (!structuralEqual(existing, snapshot)) throw new CapabilityPublicationConflictError(candidate.module_id)
      return undefined
    }

    snapshots.set(candidate.module_id, snapshot)
    return undefined
  }

  function getPublishedCapability(moduleId, capabilityId) {
    if (typeof moduleId !== 'string' || moduleId.length === 0) {
      throw new TypeError('module_id must be a non-empty string.')
    }
    if (typeof capabilityId !== 'string' || capabilityId.length === 0) {
      throw new InvalidCapabilityIdentifierError()
    }
    const capability = snapshots.get(moduleId)?.capabilities.find((item) => item.capability_id === capabilityId)
    return capability ? deepFreeze(cloneJsonData(capability)) : null
  }

  function listDiscoverableCapabilities() {
    const modules = moduleRegistry.listRegisteredModules()
      .filter((manifest) => manifest.health?.status === 'available')
      .sort((left, right) => compareText(left.module_id, right.module_id))

    const responses = modules.map((manifest) => {
      const snapshot = snapshots.get(manifest.module_id)
      const timestamp = now()
      const discoveredAt = timestamp instanceof Date ? timestamp.toISOString() : timestamp
      const response = {
        module_id: manifest.module_id,
        capabilities: snapshot ? cloneJsonData(snapshot.capabilities) : [],
        discovered_at: discoveredAt,
      }
      const validation = validator.validateCapabilityList(response)
      if (!validation.valid) {
        throw new InvalidCapabilityListError(validation.errors)
      }
      return deepFreeze(response)
    })

    return deepFreeze(responses)
  }

  return Object.freeze({ publishCapabilityList, getPublishedCapability, listDiscoverableCapabilities })
}
