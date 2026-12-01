import { Context } from 'cordis'
import { createBoundedCadSessionManager } from '../approval/bounded-cad-session.js'
import { createRegisteredCapabilityApprovalResolver } from '../approval/capability-approval-binding.js'
import { createApprovalIdentityBinding, resolveTrustedAreaDPrimaryIdentity } from '../approval/area-d-requester-identity.js'
import { createCordisApprovalService } from '../approval/cordis-approval-service.js'
import { signedOperatorReviewer } from '../approval/signed-operator-reviewer.js'
import { createCordisApprovalGate } from '../approval/cordis-approval-gate.js'
import { createLocalApprovalBrokerClient } from '../approval/local-approval-broker-client.js'
import { createTerminalCadSessionApprovalProvider } from '../approval/terminal-cad-session-approval.js'
import { createCapabilityRegistry } from '../discovery/capability-registry.js'
import { createAreaCExecutionHost } from '../execution/area-c-execution-host.js'
import { blockingInvocations, createInvocationStateStore } from '../execution/invocation-state-store.js'
import { createGovernedCapabilityExecutor } from '../execution/governed-capability-executor.js'
import { createTerminalHumanApprovalProvider } from '../execution/terminal-human-approval.js'
import { createStdioMcpClientAdapter } from '../mcp/southbound/stdio-mcp-client-adapter.js'
import { createModuleRegistry } from '../module-manager/module-registry.js'
import { createContractValidator } from '../validation/contract-validator.js'

const SERVICE_NAME = 'parametricCoreService'
const MODULE_REGISTRY_READINESS = 'parametricModuleRegistryReadiness'
const CAPABILITY_DISCOVERY_READINESS = 'parametricCapabilityDiscoveryReadiness'
const CONTRACT_VALIDATOR_READINESS = 'parametricContractValidatorReadiness'
const AREA_C_EXECUTION_HOST = 'parametricAreaCExecutionHost'
const APPROVAL_BROKER_SERVICE = 'parametricAreaBApprovalBroker'

function strictCadStepRequest(value) {
  const keys = ['request_id', 'capability_id', 'arguments']
  if (!value || typeof value !== 'object' || Array.isArray(value)
    || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) return null
  const ownKeys = Reflect.ownKeys(value)
  if (ownKeys.length !== keys.length || ownKeys.some((key) => typeof key !== 'string' || !keys.includes(key))) return null
  const fields = Object.fromEntries(keys.map((key) => [key, Object.getOwnPropertyDescriptor(value, key)]))
  if (keys.some((key) => !fields[key]?.enumerable || !Object.hasOwn(fields[key], 'value'))) return null
  const request = { request_id: fields.request_id.value, capability_id: fields.capability_id.value, arguments: fields.arguments.value }
  if (typeof request.request_id !== 'string' || request.request_id.length < 1 || request.request_id.length > 128
    || typeof request.capability_id !== 'string' || !request.arguments || typeof request.arguments !== 'object' || Array.isArray(request.arguments)) return null
  return request
}

export class RequiredDependencyError extends Error {
  constructor(name) {
    super(`Required Area B dependency is not ready: ${name}`)
    this.name = 'RequiredDependencyError'
    this.dependency = name
  }
}

/**
 * Private Cordis composition owner shared by the fixed Area B runtime factories.
 * It is not exposed to Area C or returned from a Parametric-facing handle.
 */
function createContextOwner() {
  const context = new Context()
  const fibers = []
  let isShutdown = false
  let nextFiberOrder = 0

  function use(component, disposalPriority = 0) {
    if (isShutdown) throw new Error('Area B runtime is shut down')
    const fiber = context.use(component)
    fibers.push({ fiber, disposalPriority, registrationOrder: nextFiberOrder++ })
    return fiber
  }

  async function shutdown(cleanupErrors) {
    if (isShutdown) return Object.freeze({ cleanupErrors: [...cleanupErrors] })
    isShutdown = true
    const disposalOrder = [...fibers].sort((left, right) =>
      right.disposalPriority - left.disposalPriority || right.registrationOrder - left.registrationOrder,
    )
    for (const { fiber } of disposalOrder) await fiber.dispose()
    return Object.freeze({ cleanupErrors: [...cleanupErrors] })
  }

  return Object.freeze({ use, shutdown })
}

/**
 * Owns the private Cordis context and fibers for this Area B process.
 * The returned handle deliberately exposes no Cordis objects or service names.
 */
export function createAreaBRuntime({ cleanup, failInitialization = false } = {}) {
  const owner = createContextOwner()
  const cleanupErrors = []
  let serviceFiber
  let consumerFiber
  let activated = false
  let isShutdown = false
  let cleanupCalled = false

  function coreServiceComponent(ctx) {
    if (failInitialization) throw new Error('Requested test initialization failure')
    return ctx.provide(SERVICE_NAME, Object.freeze({ identify: () => 'parametric-area-b' }))
  }
  coreServiceComponent.provide = [SERVICE_NAME]

  function runtimeConsumerComponent(ctx) {
    // Cordis injects the declared service on the component context.
    if (ctx[SERVICE_NAME]?.identify() !== 'parametric-area-b') {
      throw new Error('Area B core service did not resolve correctly')
    }
    ctx.effect(() => {
      activated = true
      return () => {
        if (cleanupCalled) return
        cleanupCalled = true
        try {
          cleanup?.()
        } catch (error) {
          cleanupErrors.push(error instanceof Error ? error : new Error(String(error)))
        }
      }
    }, 'parametric-area-b-runtime')
  }
  runtimeConsumerComponent.inject = [SERVICE_NAME]

  function ensureOpen() {
    if (isShutdown) throw new Error('Area B runtime is shut down')
  }

  async function ready() {
    ensureOpen()
    if (!consumerFiber) consumerFiber = owner.use(runtimeConsumerComponent, 1)
    await consumerFiber
    if (!activated) throw new RequiredDependencyError('Area B core service')
    return Object.freeze({ ready: true })
  }

  async function registerCoreService() {
    ensureOpen()
    if (!serviceFiber) {
      serviceFiber = owner.use(coreServiceComponent)
      await serviceFiber
    }
    return ready()
  }

  async function shutdown() {
    if (isShutdown) return Object.freeze({ cleanupErrors: [...cleanupErrors] })
    isShutdown = true
    return owner.shutdown(cleanupErrors)
  }

  return Object.freeze({
    ready,
    registerCoreService,
    shutdown,
    status: () => Object.freeze({ ready: activated && !isShutdown, shutdown: isShutdown }),
  })
}

/**
 * Creates the fixed internal runtime composition for Area B module registration
 * and capability publication/discovery, keeping Cordis services private.
 */
export function createAreaBModuleRuntime({
  cleanup,
  failInitialization = false,
  authorizeCapabilityRequest,
  areaDIdentityContext,
  requestHumanApproval,
  mockStatusHandler,
  validateMockStatusOutput,
  governedExecutionLimits,
  areaCExecution,
} = {}) {
  const operatorVerificationKey = areaCExecution?.operatorVerificationKey
  const signedMode = operatorVerificationKey !== undefined
  const owner = createContextOwner()
  const cleanupErrors = []
  let moduleRegistryFiber
  let capabilityDiscoveryFiber
  let contractValidatorFiber
  let consumerFiber
  let activated = false
  let isShutdown = false
  let cleanupCalled = false
  let moduleRegistryService
  let capabilityRegistryService
  let areaCExecutionHostFiber
  let areaCExecutionHostService
  let invocationStateStoreService
  let approvalGateService

  function moduleRegistryReadinessComponent(ctx) {
    const validator = ctx[CONTRACT_VALIDATOR_READINESS]
    if (!validator) throw new Error('Contract validator dependency did not resolve')
    return ctx.provide(MODULE_REGISTRY_READINESS, createModuleRegistry(validator))
  }
  moduleRegistryReadinessComponent.inject = [CONTRACT_VALIDATOR_READINESS]
  moduleRegistryReadinessComponent.provide = [MODULE_REGISTRY_READINESS]

  function capabilityDiscoveryReadinessComponent(ctx) {
    const moduleRegistry = ctx[MODULE_REGISTRY_READINESS]
    const validator = ctx[CONTRACT_VALIDATOR_READINESS]
    if (typeof moduleRegistry?.getRegisteredModule !== 'function'
      || typeof moduleRegistry?.listRegisteredModules !== 'function'
      || typeof validator?.validateCapabilityList !== 'function') {
      throw new Error('Capability registry dependencies did not resolve')
    }
    return ctx.provide(CAPABILITY_DISCOVERY_READINESS, createCapabilityRegistry({ moduleRegistry, validator }))
  }
  capabilityDiscoveryReadinessComponent.inject = [MODULE_REGISTRY_READINESS, CONTRACT_VALIDATOR_READINESS]
  capabilityDiscoveryReadinessComponent.provide = [CAPABILITY_DISCOVERY_READINESS]

  function contractValidatorReadinessComponent(ctx) {
    if (failInitialization) throw new Error('Requested module runtime initialization failure')
    return ctx.provide(CONTRACT_VALIDATOR_READINESS, createContractValidator())
  }
  contractValidatorReadinessComponent.provide = [CONTRACT_VALIDATOR_READINESS]

  const independentContext = areaCExecution?.independentContext === true
  let historicalRetirements
  function requireClearSignedExecutionHistory() {
    const inspection = invocationStateStoreService?.inspect()
    if (!inspection || inspection.errors.length || blockingInvocations(inspection, {independentContext}).length
        || (historicalRetirements && inspection.records.some(record => record.execution_state === 'unknown'
          && !historicalRetirements.has(record.invocation_id)))) {
      throw Object.assign(new Error('Invocation recovery required'), {code:'INVOCATION_RECOVERY_REQUIRED'})
    }
    // Only dispositions validated before this composition's first dispatch
    // can belong to an independent historical context.
    historicalRetirements ??= new Set(inspection.records.filter(record => record.disposition === 'retired')
      .map(record => record.invocation_id))
  }

  function areaCExecutionHostComponent(ctx) {
    let host
    let sessions
    let southboundClient
    let approvalBrokerClient
    let cordisApprovalService
    let invocationStateStore
    let activeSessionId = null
    const pendingSessionOperations = new Set()
    if (areaCExecution) {
      if (signedMode && areaCExecution.approvalBrokerSocketPath) throw Error('Ambiguous approval channels')
      const reviewer = signedMode
        ? signedOperatorReviewer(operatorVerificationKey, areaCExecution.operatorApprovalChannel)
        : areaCExecution.operatorApprovalChannel
      if (areaCExecution.operatorApprovalChannel && !areaCExecution.invocationStateDirectory) {
        throw new TypeError('Cordis approval requires a fresh invocation state directory.')
      }
      if (areaCExecution.operatorApprovalChannel) {
        invocationStateStore = createInvocationStateStore({
          stateDirectory: areaCExecution.invocationStateDirectory,
          requireExisting: areaCExecution.requireExistingInvocationDirectory,
        })
        invocationStateStoreService = invocationStateStore
        invocationStateStore.recover()
        approvalGateService = createCordisApprovalGate({
          reviewer,
          executeThroughCordis: (request, options) => {
            if (signedMode) requireClearSignedExecutionHistory()
            return areaCExecutionHostService.executeBrokerApprovedCapability(request, options)
          },
          inspectInvocationState: () => invocationStateStore.inspect(),
        })
      }
      if (areaCExecution.operatorApprovalChannel) {
        cordisApprovalService = createCordisApprovalService({
          coreNodeId: areaCExecution.coreNodeId,
          resolveCapabilityBinding: resolveApprovalCapabilityBinding,
          operatorChannel: approvalGateService?.cordisReviewer ?? areaCExecution.operatorApprovalChannel,
          requireIdentityBinding: areaCExecution.operatorApprovalChannel.requiresIdentityBinding === true,
          resolveAttemptBudget: invocationStateStore.resolveAttemptBudget,
          indefiniteReview: signedMode && areaCExecution.indefiniteReview,
          approvalTimeoutMs: areaCExecution.approvalTimeoutMs,
          now: areaCExecution.approvalNow ?? areaCExecution.now,
        })
      }
      approvalBrokerClient = areaCExecution.approvalBrokerSocketPath
        ? createLocalApprovalBrokerClient({
          socketPath: areaCExecution.approvalBrokerSocketPath,
          timeoutMs: areaCExecution.approvalBrokerTimeoutMs,
          now: areaCExecution.approvalNow ?? areaCExecution.now,
        })
        : null
      southboundClient = areaCExecution.southboundMcp
        ? createStdioMcpClientAdapter({
          ...areaCExecution.southboundMcp,
          onDiagnostic: areaCExecution.onDiagnostic ?? areaCExecution.southboundMcp.onDiagnostic,
        })
        : null
      const transport = southboundClient ? Object.freeze({
        async invoke(toolName, argumentsValue, options) {
          areaCExecution.checkAdmissionRelease?.(options.identity.operationId)
          await southboundClient.start({ signal: options?.signal, identity: options?.identity })
          if (options?.identity?.challengeDigest && (Date.now() >= Date.parse(options.identity.expiresAt) || options.signal?.aborted)) throw Error('Dispatch expired')
          areaCExecution.checkAdmissionRelease?.(options.identity.operationId)
          return southboundClient.invoke(toolName, argumentsValue, options)
        },
      }) : areaCExecution.transport && {
        invoke(name,args,options){
          areaCExecution.checkAdmissionRelease?.(options.identity.operationId)
          return areaCExecution.transport.invoke(name,args,options)
        },
      }
      const resolveCapability = (capabilityId, requestedModuleId) => {
        const moduleId = requestedModuleId ?? areaCExecution.moduleId
        const matches = listDiscoverableCapabilities()
          .filter((entry) => !moduleId || entry.module_id === moduleId)
          .flatMap((entry) => (entry.capabilities ?? []).map((capability) => ({ ...capability, module_id: entry.module_id })))
          .filter((capability) => capability.capability_id === capabilityId)
        if (matches.length !== 1) return null
        const registeredCapability = matches[0]
        const registeredModule = getRegisteredModule(registeredCapability.module_id)
        return registeredModule ? Object.freeze({
          ...registeredCapability,
          target_application: registeredModule.application,
        }) : null
      }
      const requiresIdentityBinding = areaCExecution.operatorApprovalChannel?.requiresIdentityBinding === true
      const resolveApprovalIdentity = (registeredCapability) => {
        if (!requiresIdentityBinding || !registeredCapability) return null
        const agentIdentity = resolveTrustedAreaDPrimaryIdentity({
          coreNodeId: areaCExecution.coreNodeId,
          areaDIdentityContext,
        })
        const registeredModule = getRegisteredModule(registeredCapability.module_id)
        return createApprovalIdentityBinding({
          agentIdentity,
          registeredModule,
          coreNodeId: areaCExecution.coreNodeId,
          moduleId: registeredCapability.module_id,
        })
      }
      sessions = createBoundedCadSessionManager({
        stateDirectory: areaCExecution.stateDirectory,
        coreNodeId: areaCExecution.coreNodeId,
        outputDestination: areaCExecution.outputDestination,
        approveWorkflow: areaCExecution.approveWorkflow ?? createTerminalCadSessionApprovalProvider(),
        executeCapability: (request, reservation) => {
          if (!host) throw new Error('Area C execution host is unavailable')
          return host.start(request, reservation).completion
        },
        validateCapabilityResult: (capabilityId, result) => host?.validateResult(capabilityId, result) === true,
        now: areaCExecution.now,
        sessionLifetimeMs: areaCExecution.sessionLifetimeMs,
      })
      const sessionApproval = areaCExecution.requestHumanApproval ?? createTerminalHumanApprovalProvider({
        timeoutMs: areaCExecution.approvalTimeoutMs,
        now: areaCExecution.approvalNow ?? areaCExecution.now,
        openTerminal: areaCExecution.openTerminal,
        validateOperationChallenge: (challenge) => sessions.validateOperationChallenge(challenge),
      })
      host = createAreaCExecutionHost({
        ...areaCExecution,
        checkAdmission: areaCExecution.checkAdmission && (action=>{
          if(signedMode)requireClearSignedExecutionHistory()
          return areaCExecution.checkAdmission(action)
        }),
        transport,
        requestHumanApproval: async (challenge, options) => {
          if (challenge.session_id !== undefined) return sessionApproval(challenge, options)
          if (cordisApprovalService) return cordisApprovalService.requestOperationApproval(challenge, options)
          if (approvalBrokerClient) return approvalBrokerClient.requestOperationApproval(challenge, options)
          return sessionApproval(challenge, options)
        },
        approvalChallengeVersion: cordisApprovalService ? 3 : 2,
        requireApprovalIdentityBinding: requiresIdentityBinding,
        resolveApprovalIdentity,
        indefiniteReview: signedMode && areaCExecution.indefiniteReview,
        recheckReview(challenge, journal) {
          requireClearSignedExecutionHistory()
          invocationStateStore.assertReviewEvidence(journal)
          const binding = resolveApprovalCapabilityBinding(challenge.core_node_id, challenge.module_id, challenge.capability_id)
          if (!areaCExecution.operatorApprovalChannel.isOpen?.() || !binding
            || binding.capabilityVersion !== challenge.capability_version
            || binding.inputSchemaReference !== challenge.input_schema_reference
            || binding.outputSchemaReference !== challenge.output_schema_reference
            || !binding.validateHostOperation(challenge)
            || JSON.stringify(binding.identityBinding) !== JSON.stringify(challenge.identity_binding)
            || JSON.stringify(binding.declaredEffects) !== JSON.stringify(challenge.declared_effects)
            || JSON.stringify(binding.disclosedEffects(challenge)) !== JSON.stringify(challenge.disclosed_effects)) {
            throw Error('Review binding changed')
          }
        },
        ...(invocationStateStore ? { createInvocationState: invocationStateStore.begin }
          : { approvalAttemptBudgetId: cordisApprovalService?.invocationId }),
        resolveCapability,
      })
    }
    const service = sessions && host ? Object.freeze({
      // Service composition is deliberately dormant. The first adapter start
      // occurs inside the host's already authorized and approved invoke path.
      start: async () => Object.freeze({ status: southboundClient ? 'deferred' : 'not_configured' }),
      health: async () => {
        if (!southboundClient) return Object.freeze({ status: 'not_configured' })
        if (southboundClient.status().state !== 'ready') return Object.freeze({ status: southboundClient.status().state })
        return southboundClient.health()
      },
      diagnostics: () => southboundClient?.diagnostics() ?? Object.freeze([]),
      requestGrant: async () => {
        const grant = await sessions.requestGrant()
        activeSessionId = grant.outcome === 'grant_active' ? grant.session_id : null
        return grant
      },
      bindSession: (sessionId) => {
        const record = sessions.inspectSession(sessionId)
        const clockValue = areaCExecution.now?.() ?? Date.now()
        const clockMs = clockValue instanceof Date ? clockValue.getTime() : clockValue
        if (!record || record.core_node_id !== areaCExecution.coreNodeId || record.status !== 'active'
          || !Number.isFinite(clockMs) || Date.parse(record.expires_at) <= clockMs) return false
        activeSessionId = sessionId
        return true
      },
      executeStep: async (input) => {
        const request = strictCadStepRequest(input)
        if (!request || !activeSessionId) return Object.freeze({ outcome: 'denied', code: 'CAD_SESSION_NOT_BOUND' })
        const pending = sessions.executeAttempt({
          session_id: activeSessionId,
          core_node_id: areaCExecution.coreNodeId,
          ...request,
        })
        pendingSessionOperations.add(pending)
        try { return await pending } finally { pendingSessionOperations.delete(pending) }
      },
      executeBrokerApprovedCapability: async (input, { signal } = {}) => {
        if (!approvalBrokerClient && !cordisApprovalService) return Object.freeze({ outcome: 'failed', code: 'APPROVAL_CHANNEL_UNAVAILABLE' })
        const request = strictCadStepRequest(input)
        if (!request) return Object.freeze({ outcome: 'failed', code: 'INVALID_REQUEST' })
        if (!host) return Object.freeze({ outcome: 'failed', code: 'AREA_C_EXECUTION_UNAVAILABLE' })
        const operation = host.start(request)
        const cancel = () => { void host.cancel(operation.operationId) }
        if (signal?.aborted) cancel()
        else signal?.addEventListener('abort', cancel, { once: true })
        try { return await operation.completion } finally { signal?.removeEventListener('abort', cancel) }
      },
      cancelSession: (reason = 'operator_cancelled') => {
        if (!activeSessionId) return false
        const cancelled = sessions.cancelSession(activeSessionId, reason)
        activeSessionId = null
        return cancelled
      },
      status: () => Object.freeze({
        bound: Boolean(activeSessionId),
        southbound: southboundClient?.status() ?? Object.freeze({ state: 'not_configured', activeCalls: 0, lastError: null }),
      }),
    }) : null
    ctx.effect(() => async () => {
      const result = await host?.close()
      for (const error of result?.cleanupErrors ?? []) cleanupErrors.push(error)
      try { await southboundClient?.close() } catch (error) { cleanupErrors.push(error) }
      try { cordisApprovalService?.close() } catch (error) { cleanupErrors.push(error) }
      try { invocationStateStore?.close() } catch (error) { cleanupErrors.push(error) }
      await Promise.allSettled([...pendingSessionOperations])
      try { sessions?.close() } catch (error) { cleanupErrors.push(error) }
    }, 'parametric-area-c-execution-host')
    ctx.provide(APPROVAL_BROKER_SERVICE, cordisApprovalService ?? null)
    return ctx.provide(AREA_C_EXECUTION_HOST, service)
  }
  areaCExecutionHostComponent.provide = [AREA_C_EXECUTION_HOST, APPROVAL_BROKER_SERVICE]

  function moduleRuntimeConsumer(ctx) {
    const registry = ctx[MODULE_REGISTRY_READINESS]
    const capabilityRegistry = ctx[CAPABILITY_DISCOVERY_READINESS]
    const executionHost = ctx[AREA_C_EXECUTION_HOST]
    if (typeof registry?.registerModule !== 'function'
      || typeof capabilityRegistry?.publishCapabilityList !== 'function'
      || typeof capabilityRegistry?.listDiscoverableCapabilities !== 'function'
      || (executionHost !== null && (typeof executionHost?.executeStep !== 'function' || typeof executionHost?.requestGrant !== 'function'
        || typeof executionHost?.executeBrokerApprovedCapability !== 'function'
        || typeof executionHost?.start !== 'function' || typeof executionHost?.health !== 'function'))
      || typeof ctx[CONTRACT_VALIDATOR_READINESS]?.validateManifest !== 'function') {
      throw new Error('Required Area B module services did not resolve correctly')
    }
    moduleRegistryService = registry
    capabilityRegistryService = capabilityRegistry
    areaCExecutionHostService = executionHost
    ctx.effect(() => {
      activated = true
      return () => {
        if (cleanupCalled) return
        cleanupCalled = true
        try {
          cleanup?.()
        } catch (error) {
          cleanupErrors.push(error instanceof Error ? error : new Error(String(error)))
        }
      }
    }, 'parametric-area-b-module-runtime')
  }
  moduleRuntimeConsumer.inject = [MODULE_REGISTRY_READINESS, CAPABILITY_DISCOVERY_READINESS, CONTRACT_VALIDATOR_READINESS, AREA_C_EXECUTION_HOST]

  function ensureOpen() {
    if (isShutdown) throw new Error('Area B module runtime is shut down')
  }

  async function ready() {
    ensureOpen()
    if (!consumerFiber) consumerFiber = owner.use(moduleRuntimeConsumer, 1)
    await consumerFiber
    if (!activated) throw new RequiredDependencyError('Area B module services')
    return Object.freeze({ ready: true })
  }

  function requireModuleRuntime() {
    ensureOpen()
    if (!activated || !moduleRegistryService || !capabilityRegistryService) {
      throw new RequiredDependencyError('Area B module services')
    }
    return Object.freeze({ moduleRegistry: moduleRegistryService, capabilityRegistry: capabilityRegistryService })
  }

  async function registerModule(manifest) {
    return requireModuleRuntime().moduleRegistry.registerModule(manifest)
  }

  function getRegisteredModule(moduleId) {
    return requireModuleRuntime().moduleRegistry.getRegisteredModule(moduleId)
  }

  async function reportModuleHealth(moduleId, health) {
    return requireModuleRuntime().moduleRegistry.reportModuleHealth(moduleId, health)
  }

  async function publishCapabilityList(list) {
    return requireModuleRuntime().capabilityRegistry.publishCapabilityList(list)
  }

  function listDiscoverableCapabilities() {
    return requireModuleRuntime().capabilityRegistry.listDiscoverableCapabilities()
  }

  function resolveApprovalCapabilityBinding(requestedCoreNodeId, moduleOrCapabilityId, exactCapabilityId) {
    const { capabilityRegistry } = requireModuleRuntime()
    const exactPair = exactCapabilityId !== undefined
    const moduleId = exactPair ? moduleOrCapabilityId : null
    const capabilityId = exactPair ? exactCapabilityId : moduleOrCapabilityId
    if (!areaCExecution || requestedCoreNodeId !== areaCExecution.coreNodeId
      || typeof capabilityId !== 'string' || (exactPair && typeof moduleId !== 'string')) return null
    const matchingRegistrations = capabilityRegistry.listDiscoverableCapabilities()
      .filter((entry) => !moduleId || entry.module_id === moduleId)
      .flatMap((entry) => (entry.capabilities ?? []).map((capability) => ({ ...capability, module_id: entry.module_id })))
      .filter((capability) => capability.capability_id === capabilityId)
    if (matchingRegistrations.length !== 1) return null
    const [registeredCapability] = matchingRegistrations
    const policy = areaCExecution.capabilityPolicies?.[capabilityId]
    const mapping = areaCExecution.module?.capabilityMappings?.[capabilityId]
    if (!registeredCapability || !policy || !mapping
      || registeredCapability.version !== policy.version
      || registeredCapability.input_schema?.reference !== policy.inputSchemaReference
      || registeredCapability.output_schema?.reference !== policy.resultSchemaReference) return null
    try {
      const resolve = createRegisteredCapabilityApprovalResolver({
        coreNodeId: areaCExecution.coreNodeId,
        findRegisteredCapability: exactPair
          ? (requestedModuleId, requestedId) => requestedModuleId === registeredCapability.module_id && requestedId === capabilityId ? registeredCapability : null
          : (requestedId) => requestedId === capabilityId ? registeredCapability : null,
        operationDeclarations: {
          [capabilityId]: {
            ...(exactPair ? { moduleId: registeredCapability.module_id, capabilityId } : {}),
            version: policy.version,
            inputSchemaReference: policy.inputSchemaReference,
            outputSchemaReference: policy.resultSchemaReference,
            inputSchema: policy.inputSchema,
            maxCalls: policy.maxCalls,
            effects: mapping.effects,
            approvalNotes: mapping.approvalNotes,
            allowLegacyChallenge: mapping.allowLegacyChallenge,
            tools: mapping.tools,
          },
        },
      })
      const binding = exactPair
        ? resolve(requestedCoreNodeId, moduleId, capabilityId)
        : resolve(requestedCoreNodeId, capabilityId)
      if (!binding || areaCExecution.operatorApprovalChannel?.requiresIdentityBinding !== true) return binding
      const agentIdentity = resolveTrustedAreaDPrimaryIdentity({
        coreNodeId: areaCExecution.coreNodeId,
        areaDIdentityContext,
      })
      const registeredModule = getRegisteredModule(registeredCapability.module_id)
      const identityBinding = createApprovalIdentityBinding({
        agentIdentity,
        registeredModule,
        coreNodeId: areaCExecution.coreNodeId,
        moduleId: registeredCapability.module_id,
      })
      return identityBinding ? Object.freeze({ ...binding, identityBinding }) : null
    } catch { return null }
  }

  function requireCadSessionService() {
    requireModuleRuntime()
    if (!areaCExecutionHostService) throw new RequiredDependencyError('Bounded CAD session execution service')
    return areaCExecutionHostService
  }

  function requestCadSessionGrant() { return requireCadSessionService().requestGrant() }
  function bindCadSession(sessionId) { return requireCadSessionService().bindSession(sessionId) }
  function executeCadSessionStep(request) { return requireCadSessionService().executeStep(request) }
  function executeBrokerApprovedCapability(request, { signal } = {}) {
    const service = requireCadSessionService()
    if (signedMode) {
      return runApprovalGate(request, { signal }).then(run => run.result, error => {
        if (error.code === 'APPROVAL_GATE_BUSY') return {outcome:'denied', code:'ENGINE_BUSY'}
        throw error
      })
    }
    return service.executeBrokerApprovedCapability(request, { signal })
  }
  function runApprovalGate(proposal, { signal } = {}) {
    requireCadSessionService()
    if (!approvalGateService) throw Object.assign(new Error('APPROVAL_GATE_UNAVAILABLE'), { code: 'APPROVAL_GATE_UNAVAILABLE' })
    return approvalGateService.execute(proposal, { signal })
  }
  function cancelCadSession(reason) { return requireCadSessionService().cancelSession(reason) }
  function getSouthboundBackendStatus() { return requireCadSessionService().status().southbound }
  function getSouthboundBackendDiagnostics() { return requireCadSessionService().diagnostics() }
  function inspectInvocationState() {
    if (!invocationStateStoreService) {
      return Object.freeze({ records: Object.freeze([]), errors: Object.freeze([Object.freeze({ invocation_id: null, code: 'INVOCATION_STATE_UNAVAILABLE' })]) })
    }
    return invocationStateStoreService.inspect()
  }

  const governedCapabilityExecutor = createGovernedCapabilityExecutor({
    listDiscoverableCapabilities,
    authorizeRequest: authorizeCapabilityRequest,
    requestHumanApproval,
    mockStatusHandler,
    validateMockStatusOutput,
    ...governedExecutionLimits,
  })

  async function executeCapability(request) {
    requireModuleRuntime()
    return governedCapabilityExecutor.execute(request)
  }

  async function registerAreaBModuleServices() {
    ensureOpen()
    if (!contractValidatorFiber) {
      contractValidatorFiber = owner.use(contractValidatorReadinessComponent)
      await contractValidatorFiber
    }
    if (!moduleRegistryFiber) {
      moduleRegistryFiber = owner.use(moduleRegistryReadinessComponent)
      await moduleRegistryFiber
    }
    if (!capabilityDiscoveryFiber) {
      capabilityDiscoveryFiber = owner.use(capabilityDiscoveryReadinessComponent)
      await capabilityDiscoveryFiber
    }
    if (!areaCExecutionHostFiber) {
      areaCExecutionHostFiber = owner.use(areaCExecutionHostComponent, 2)
      await areaCExecutionHostFiber
    }
    const readiness = await ready()
    if (signedMode) requireClearSignedExecutionHistory()
    if (areaCExecutionHostService) await areaCExecutionHostService.start()
    return readiness
  }

  async function shutdown() {
    if (isShutdown) return Object.freeze({ cleanupErrors: [...cleanupErrors] })
    isShutdown = true
    return owner.shutdown(cleanupErrors)
  }

  return Object.freeze({
    ready,
    registerAreaBModuleServices,
    registerModule,
    getRegisteredModule,
    reportModuleHealth,
    publishCapabilityList,
    listDiscoverableCapabilities,
    resolveApprovalCapabilityBinding,
    executeCapability,
    requestCadSessionGrant,
    bindCadSession,
    executeCadSessionStep,
    executeBrokerApprovedCapability,
    runApprovalGate,
    getSouthboundBackendStatus,
    getSouthboundBackendDiagnostics,
    inspectInvocationState,
    cancelCadSession,
    shutdown,
    status: () => Object.freeze({ ready: activated && !isShutdown, shutdown: isShutdown }),
  })
}
