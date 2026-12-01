import { CAD_SESSION_CAPABILITIES } from '../approval/cad-session-policy.js'
import { createBoundedCadSessionManager } from '../approval/bounded-cad-session.js'

/**
 * Test-only dispatcher for the six fixed CAD workflow stages. It has no Area C
 * client, FreeCAD import, shell, Python, or filesystem write path. The supplied
 * callback must perform the per-request mock authorization and approval step.
 */
export function createMockCadWorkflowHarness({
  stateDirectory,
  coreNodeId,
  outputDestination,
  approveWorkflow,
  authorizeAndApproveRequest,
  now,
  sessionLifetimeMs,
} = {}) {
  if (typeof authorizeAndApproveRequest !== 'function') throw new TypeError('Per-request mock authorization and approval callback is required.')
  let mockDispatchCount = 0

  const executeCapability = async (request) => {
    if (await authorizeAndApproveRequest(structuredClone(request)) !== true) {
      return Object.freeze({ outcome: 'approval_rejected', code: 'PER_REQUEST_APPROVAL_REQUIRED' })
    }
    if (!CAD_SESSION_CAPABILITIES.includes(request.capability_id)) {
      return Object.freeze({ outcome: 'denied', code: 'CAPABILITY_NOT_ALLOWLISTED' })
    }
    mockDispatchCount += 1
    return Object.freeze({
      outcome: 'verified',
      result: Object.freeze({ mock_only: true, capability_id: request.capability_id }),
      verification: Object.freeze({ verified: true, evidence: Object.freeze({ fake_backend: true }) }),
    })
  }

  const manager = createBoundedCadSessionManager({
    stateDirectory,
    coreNodeId,
    outputDestination,
    approveWorkflow,
    executeCapability,
    validateCapabilityResult: (capabilityId, result) => result?.mock_only === true
      && result?.capability_id === capabilityId,
    ...(now ? { now } : {}),
    ...(sessionLifetimeMs ? { sessionLifetimeMs } : {}),
  })
  return Object.freeze({
    ...manager,
    getMockDispatchCount: () => mockDispatchCount,
  })
}
