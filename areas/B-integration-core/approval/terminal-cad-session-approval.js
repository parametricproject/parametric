import { open } from 'node:fs/promises'
import { createInterface } from 'node:readline/promises'
import { isatty } from 'node:tty'
import { digestCadWorkflow } from './cad-session-policy.js'

function validChallenge(challenge) {
  return challenge && typeof challenge === 'object'
    && typeof challenge.request_id === 'string'
    && typeof challenge.session_id === 'string'
    && typeof challenge.core_node_id === 'string'
    && typeof challenge.workflow_digest === 'string'
    && Array.isArray(challenge.workflow)
    && typeof challenge.max_attempts === 'number'
    && typeof challenge.expires_at === 'string'
    && challenge.workflow_digest === digestCadWorkflow(challenge.workflow)
}

/** Independent controlling-TTY approval for an exact CAD session plan. */
export function createTerminalCadSessionApprovalProvider({ timeoutMs = 5 * 60 * 1000 } = {}) {
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 5 * 60 * 1000) throw new TypeError('timeoutMs is outside the supported bound.')
  let active = false
  return async function approveCadSession(challenge) {
    if (active || !validChallenge(challenge)) throw new Error('CAD_SESSION_APPROVAL_UNAVAILABLE')
    active = true
    let handle
    let terminal
    let rl
    let timer
    try {
      handle = await open('/dev/tty', 'r+')
      if (!isatty(handle.fd)) throw new Error('CAD_SESSION_APPROVAL_UNAVAILABLE')
      terminal = {
        input: handle.createReadStream({ autoClose: false }),
        output: handle.createWriteStream({ autoClose: false }),
      }
      rl = createInterface({ ...terminal, terminal: true, crlfDelay: Infinity })
      const prompt = [
        '', 'PARAMETRIC AREA B — CAD WORKFLOW APPROVAL',
        `Core Node: ${JSON.stringify(challenge.core_node_id)}`,
        `Session: ${JSON.stringify(challenge.session_id)}`,
        'Ordered operations and exact arguments:',
        ...challenge.workflow.map((step, index) => `${index + 1}. ${step.capability_id}: ${JSON.stringify(step.arguments)}`),
        `Allowed capabilities: ${JSON.stringify(challenge.workflow.map((step) => step.capability_id))}`,
        `Maximum attempts: ${challenge.max_attempts}`,
        `Expires at: ${challenge.expires_at}`,
        `Output destination: ${JSON.stringify(challenge.workflow.at(-1)?.arguments?.output_destination ?? null)}`,
        `Workflow SHA-256: ${challenge.workflow_digest}`,
        'Type approve or deny for this exact workflow: ',
      ].join('\n')
      const answerPromise = rl.question(prompt)
      const timeoutPromise = new Promise((resolve) => { timer = setTimeout(() => resolve(''), timeoutMs) })
      const answer = (await Promise.race([answerPromise, timeoutPromise])).trim().toLowerCase()
      return Object.freeze({
        request_id: challenge.request_id,
        session_id: challenge.session_id,
        core_node_id: challenge.core_node_id,
        workflow_digest: challenge.workflow_digest,
        decision: answer === 'approve' ? 'approved' : 'rejected',
        decided_at: new Date().toISOString(),
      })
    } finally {
      clearTimeout(timer)
      rl?.close()
      terminal?.input.destroy()
      terminal?.output.destroy()
      await handle?.close()
      active = false
    }
  }
}
