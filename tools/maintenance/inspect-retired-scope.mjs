// Offline inspection of v1 evidence. Never initializes or recovers a store.
import { isAbsolute } from 'node:path'
import { createInvocationStateStore } from '../../areas/B-integration-core/execution/invocation-state-store.js'

const [root, ...extra] = process.argv.slice(2)
if (!root || extra.length || !isAbsolute(root)) {
  console.error('Usage: node tools/maintenance/inspect-retired-scope.mjs ABSOLUTE_INVOCATION_DIRECTORY')
  process.exitCode = 2
} else {
  try {
    const store = createInvocationStateStore({stateDirectory: root, requireExisting: true})
    try {
      const {records, errors} = store.inspect()
      const held = records.filter(record => ['unknown', 'dispatch_started'].includes(record.execution_state) && !record.residual_risk_accepted)
      const findings = held.map(record => ({
        invocation_id: record.invocation_id,
        capability_id: record.capability_id,
        execution_state: record.execution_state,
        disposition: record.disposition ?? null,
        reason: record.disposition === 'retired'
          ? 'ADMINISTRATIVE_ACCEPTANCE_REQUIRED_FOR_HISTORICAL_CONTEXT'
          : 'UNRESOLVED_EXECUTION',
      }))
      console.log(JSON.stringify({inspection_errors: errors, findings}, null, 2))
      if (errors.length || findings.length) process.exitCode = 1
    } finally {
      store.close()
    }
  } catch {
    console.error('Invocation store unavailable for read-only inspection')
    process.exitCode = 2
  }
}
