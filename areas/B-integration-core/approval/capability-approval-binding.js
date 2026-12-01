import Ajv2020 from 'ajv/dist/2020.js'
import addFormats from 'ajv-formats'

function exactKeys(value, expected) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value)
    && Reflect.ownKeys(value).length === expected.length
    && Reflect.ownKeys(value).every((key) => typeof key === 'string' && expected.includes(key)))
}

function bindingKey(moduleId, capabilityId) {
  return JSON.stringify([moduleId, capabilityId])
}

/**
 * Builds the broker's capability resolver from the trusted Area B registration
 * snapshot and the trusted Area C execution declaration. A request can select
 * only an identity already present in that snapshot; it cannot publish one.
 */
export function createRegisteredCapabilityApprovalResolver({
  coreNodeId,
  findRegisteredCapability,
  operationDeclarations,
} = {}) {
  if (typeof coreNodeId !== 'string' || coreNodeId.length < 1 || coreNodeId.length > 256
    || typeof findRegisteredCapability !== 'function'
    || !operationDeclarations || typeof operationDeclarations !== 'object' || Array.isArray(operationDeclarations)) {
    throw new TypeError('Trusted Area B capability registration and Area C operation declarations are required.')
  }

  const ajv = new Ajv2020({ allErrors: true, strict: true })
  addFormats(ajv)
  const compiled = new Map()
  for (const [declarationKey, declaration] of Object.entries(operationDeclarations)) {
    const capabilityId = Object.hasOwn(declaration ?? {}, 'capabilityId') ? declaration.capabilityId : declarationKey
    const moduleId = Object.hasOwn(declaration ?? {}, 'moduleId') ? declaration.moduleId : null
    if (typeof capabilityId !== 'string' || !capabilityId
      || (moduleId !== null && (typeof moduleId !== 'string' || !moduleId))
      || (Object.hasOwn(declaration ?? {}, 'moduleId') && moduleId === null)
      || !declaration || typeof declaration !== 'object'
      || typeof declaration.version !== 'string'
      || typeof declaration.inputSchemaReference !== 'string'
      || typeof declaration.outputSchemaReference !== 'string'
      || !declaration.inputSchema || !Number.isInteger(declaration.maxCalls) || declaration.maxCalls < 1 || declaration.maxCalls > 16
      || !Array.isArray(declaration.effects) || declaration.effects.some((effect) => typeof effect !== 'string' || !effect)
      || new Set(declaration.effects).size !== declaration.effects.length
      || !Array.isArray(declaration.approvalNotes) || declaration.approvalNotes.length > 8
      || declaration.approvalNotes.some((note) => typeof note !== 'string' || !note || note.length > 512)
      || typeof declaration.allowLegacyChallenge !== 'boolean'
      || !declaration.tools || typeof declaration.tools !== 'object' || Array.isArray(declaration.tools)) {
      throw new TypeError(`Invalid trusted approval declaration for ${capabilityId}.`)
    }
    const tools = new Map()
    for (const [toolName, tool] of Object.entries(declaration.tools)) {
      if (!toolName || !tool || typeof tool !== 'object' || !tool.argumentsSchema
        || !Array.isArray(tool.effects) || tool.effects.some((effect) => typeof effect !== 'string' || !effect)
        || new Set(tool.effects).size !== tool.effects.length) {
        throw new TypeError(`Invalid trusted tool/effect declaration for ${capabilityId}.`)
      }
      tools.set(toolName, Object.freeze({ validateArguments: ajv.compile(tool.argumentsSchema), effects: Object.freeze([...tool.effects]) }))
    }
    const declaredEffects = [...new Set([...tools.values()].flatMap((tool) => tool.effects))].sort()
    if (declaredEffects.length !== declaration.effects.length
      || declaredEffects.some((effect, index) => effect !== [...declaration.effects].sort()[index])) {
      throw new TypeError(`Tool effects do not match the capability declaration for ${capabilityId}.`)
    }
    const key = bindingKey(moduleId, capabilityId)
    if (compiled.has(key)) throw new TypeError(`Duplicate trusted approval declaration for ${capabilityId}.`)
    compiled.set(key, Object.freeze({
      moduleId,
      ...declaration,
      validateInput: ajv.compile(declaration.inputSchema),
      tools,
      effects: Object.freeze(declaredEffects),
      approvalNotes: Object.freeze([...declaration.approvalNotes]),
    }))
  }

  return function resolveCapabilityBinding(requestedCoreNodeId, moduleOrCapabilityId, exactCapabilityId) {
    const moduleId = exactCapabilityId === undefined ? null : moduleOrCapabilityId
    const capabilityId = exactCapabilityId === undefined ? moduleOrCapabilityId : exactCapabilityId
    if (requestedCoreNodeId !== coreNodeId || typeof capabilityId !== 'string') return null
    const declaration = compiled.get(bindingKey(moduleId, capabilityId))
    if (!declaration) return null
    let registered
    try { registered = moduleId
      ? findRegisteredCapability(moduleId, capabilityId)
      : findRegisteredCapability(capabilityId) } catch { return null }
    if (!registered || registered.capability_id !== capabilityId
      || (moduleId && registered.module_id !== moduleId)
      || registered.version !== declaration.version
      || registered.input_schema?.reference !== declaration.inputSchemaReference
      || registered.output_schema?.reference !== declaration.outputSchemaReference) return null

    function validateRequestArguments(value) {
      try { return declaration.validateInput(value) === true } catch { return false }
    }
    function validateHostOperation(challenge) {
      try {
        if (!challenge || !exactKeys(challenge.arguments, ['request', 'calls', 'approval_notes'])) return false
        if (!validateRequestArguments(challenge.arguments.request)) return false
        const calls = challenge.arguments.calls
        if (!Array.isArray(calls) || calls.length < 1 || calls.length > declaration.maxCalls) return false
        const effects = new Set()
        for (const call of calls) {
          if (!exactKeys(call, ['toolName', 'arguments']) || typeof call.toolName !== 'string') return false
          const tool = declaration.tools.get(call.toolName)
          if (!tool || !tool.validateArguments(call.arguments)) return false
          for (const effect of tool.effects) effects.add(effect)
        }
        const orderedEffects = [...effects].sort()
        return orderedEffects.length === declaration.effects.length
          && orderedEffects.every((effect, index) => effect === declaration.effects[index])
          && Array.isArray(challenge.arguments.approval_notes)
          && challenge.arguments.approval_notes.length === declaration.approvalNotes.length
          && challenge.arguments.approval_notes.every((note, index) => note === declaration.approvalNotes[index])
      } catch { return false }
    }
    function disclosedEffects(challenge) {
      const effects = new Set()
      for (const call of challenge?.arguments?.calls ?? []) {
        for (const effect of declaration.tools.get(call.toolName)?.effects ?? []) effects.add(effect)
      }
      return [...effects].sort()
    }
    return Object.freeze({
      coreNodeId,
      moduleId: moduleId ?? registered.module_id,
      capabilityId,
      capabilityVersion: declaration.version,
      inputSchemaReference: declaration.inputSchemaReference,
      outputSchemaReference: declaration.outputSchemaReference,
      declaredEffects: declaration.effects,
      disclosedEffects,
      validateRequestArguments,
      validateHostOperation,
      allowLegacyChallenge: declaration.allowLegacyChallenge,
    })
  }
}
