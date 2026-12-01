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
    })) {
      throw new TypeError('Array contains non-JSON properties or sparse entries')
    }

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
  if (prototype !== Object.prototype && prototype !== null) {
    throw new TypeError('Object is not a plain JSON object')
  }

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

function immutableManifest(manifest) {
  const result = {}
  for (const key of Object.keys(manifest)) {
    if (key === 'health') continue
    Object.defineProperty(result, key, {
      value: manifest[key],
      enumerable: true,
      configurable: true,
      writable: true,
    })
  }
  return result
}

function frozenIssues(issues) {
  return deepFreeze(cloneJsonData(issues.map(({ instancePath, keyword, message }) => ({
    instancePath: instancePath ?? '',
    keyword: keyword ?? 'validation',
    message: message ?? 'Manifest does not satisfy its contract schema.',
  }))))
}

export class ModuleRegistryError extends Error {
  constructor(name, kind, category, message, details = {}) {
    super(message)
    this.name = name
    this.kind = kind
    this.category = category
    this.details = deepFreeze(cloneJsonData(details))
  }
}

export class InvalidModuleManifestError extends ModuleRegistryError {
  constructor(issues) {
    super(
      'InvalidModuleManifestError',
      'invalid-manifest',
      'validation',
      'Module manifest is not valid under the Module Registration v1 contract.',
      { issues: frozenIssues(issues) },
    )
  }
}

export class InvalidModuleIdentifierError extends ModuleRegistryError {
  constructor() {
    super('InvalidModuleIdentifierError', 'invalid-module-id', 'validation', 'module_id must be a non-empty string.')
  }
}

export class InvalidModuleHealthError extends ModuleRegistryError {
  constructor(issues) {
    super(
      'InvalidModuleHealthError',
      'invalid-module-health',
      'validation',
      'Module health observation is invalid under the Module Registration v1 health definition.',
      { issues: frozenIssues(issues) },
    )
  }
}

export class UnsupportedModuleContractVersionError extends ModuleRegistryError {
  constructor(moduleId, contractGroup) {
    super(
      'UnsupportedModuleContractVersionError',
      'unsupported-contract-version',
      'contract',
      `Module ${moduleId} does not declare contract version v1 for ${contractGroup}.`,
      { module_id: moduleId, contract_group: contractGroup },
    )
  }
}

export class ModuleRegistrationConflictError extends ModuleRegistryError {
  constructor(moduleId) {
    super(
      'ModuleRegistrationConflictError',
      'registration-conflict',
      'contract',
      `Module ${moduleId} is already registered with different immutable manifest content.`,
      { module_id: moduleId },
    )
  }
}

export class HealthUpdateRequiredError extends ModuleRegistryError {
  constructor(moduleId) {
    super(
      'HealthUpdateRequiredError',
      'health-update-required',
      'contract',
      `Module ${moduleId} health differs from its latest observation; report health separately.`,
      { module_id: moduleId },
    )
  }
}

export class ModuleNotFoundError extends ModuleRegistryError {
  constructor(moduleId) {
    super('ModuleNotFoundError', 'module-not-found', 'contract', `Module ${moduleId} is not registered.`, { module_id: moduleId })
  }
}

function cloneSubmission(value, description) {
  try {
    return cloneJsonData(value)
  } catch (error) {
    throw new InvalidModuleManifestError([{
      instancePath: '',
      keyword: 'json-data',
      message: `${description} must contain only plain JSON-compatible data.`,
    }])
  }
}

function validateIdentifier(moduleId) {
  if (typeof moduleId !== 'string' || moduleId.length === 0) {
    throw new InvalidModuleIdentifierError()
  }
}

/** Creates an instance-local Module Registry with no persistence or shared state. */
export function createModuleRegistry(validator) {
  if (typeof validator?.validateManifest !== 'function' || typeof validator?.validateHealth !== 'function') {
    throw new TypeError('Module Registry requires the Parametric contract validator service.')
  }

  const records = new Map()

  function validateManifest(manifest) {
    const candidate = cloneSubmission(manifest, 'Module manifest')
    const result = validator.validateManifest(candidate)
    if (!result.valid) throw new InvalidModuleManifestError(result.errors)

    for (const contractGroup of ['module-registration', 'capability-discovery']) {
      if (!candidate.contract_support[contractGroup].includes('v1')) {
        throw new UnsupportedModuleContractVersionError(candidate.module_id, contractGroup)
      }
    }
    return candidate
  }

  function validateHealth(health) {
    let candidate
    try {
      candidate = cloneJsonData(health)
    } catch {
      throw new InvalidModuleHealthError([{
        instancePath: '/health',
        keyword: 'json-data',
        message: 'Health observation must contain only plain JSON-compatible data.',
      }])
    }

    const result = validator.validateHealth(candidate)
    if (!result.valid) throw new InvalidModuleHealthError(result.errors)
    return candidate
  }

  function recordSnapshot(record) {
    const result = cloneJsonData(record.manifest)
    if (record.health !== undefined) {
      Object.defineProperty(result, 'health', {
        value: cloneJsonData(record.health),
        enumerable: true,
        configurable: true,
        writable: true,
      })
    }
    return deepFreeze(result)
  }

  async function registerModule(manifest) {
    const candidate = validateManifest(manifest)
    const moduleId = candidate.module_id
    const registration = deepFreeze(immutableManifest(candidate))
    const proposedHealth = candidate.health === undefined ? undefined : deepFreeze(candidate.health)
    const current = records.get(moduleId)

    if (current) {
      if (!structuralEqual(current.manifest, registration)) {
        throw new ModuleRegistrationConflictError(moduleId)
      }
      if (proposedHealth !== undefined && !structuralEqual(current.health, proposedHealth)) {
        throw new HealthUpdateRequiredError(moduleId)
      }
      return undefined
    }

    records.set(moduleId, Object.freeze({ manifest: registration, health: proposedHealth }))
    return undefined
  }

  function getRegisteredModule(moduleId) {
    validateIdentifier(moduleId)
    const record = records.get(moduleId)
    return record ? recordSnapshot(record) : null
  }

  function listRegisteredModules() {
    return deepFreeze([...records.values()].map(recordSnapshot))
  }

  async function reportModuleHealth(moduleId, health) {
    validateIdentifier(moduleId)
    const candidateHealth = validateHealth(health)
    const current = records.get(moduleId)
    if (!current) throw new ModuleNotFoundError(moduleId)

    records.set(moduleId, Object.freeze({
      manifest: current.manifest,
      health: deepFreeze(candidateHealth),
    }))
  }

  return Object.freeze({ registerModule, getRegisteredModule, listRegisteredModules, reportModuleHealth })
}
