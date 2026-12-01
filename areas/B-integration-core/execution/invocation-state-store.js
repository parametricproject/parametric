import { randomUUID, createHash, createPublicKey, verify } from 'node:crypto'
import {
  constants, closeSync, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync,
  readdirSync, realpathSync, renameSync, writeSync,
} from 'node:fs'
import { join, resolve } from 'node:path'
import {
  createInvocationAttemptBudget,
  inspectInvocationAttemptBudget,
} from '../approval/invocation-attempt-budget.js'

import {historySummary} from './historical-authority.js'
import {executionFloor} from './provenance-floor.js'

const JOURNAL_VERSION = 1
const PRIVATE_MASK = 0o077
const NOFOLLOW = constants.O_NOFOLLOW ?? 0
const DIRECTORY = constants.O_DIRECTORY ?? 0
const MAX_JOURNAL_BYTES = 64 * 1024
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
const DIGEST = /^[a-f0-9]{64}$/

function fail(code) { return Object.assign(new Error(code), { code }) }
function validText(value, max = 512) { return typeof value === 'string' && value.length > 0 && value.length <= max }
function validNullableText(value, max = 512) { return value === null || validText(value, max) }
function digest(value) { return createHash('sha256').update(JSON.stringify(value)).digest('hex') }

function budgetMatchesRecord(record, budget) {
  if (budget.invocationId !== record.attempt_budget_id || budget.status === 'consumed_recovery_required') return false
  if (budget.status === 'consumed'
    && (budget.requestId !== record.request_id || budget.operationInvocationId !== record.invocation_id)) return false
  const consumptionRequired = record.approval_state !== 'pending'
    || ['dispatch_started', 'verified', 'unknown'].includes(record.state)
  return !consumptionRequired || budget.status === 'consumed'
}

export function readVerifiedInvocation(stateDirectory, invocationId, { expectedDispatchCount = 1 } = {}) {
  return readTerminalInvocation(stateDirectory, invocationId, 'verified', expectedDispatchCount)
}

export function readUnknownInvocation(stateDirectory, invocationId, { expectedDispatchCount } = {}) {
  return readTerminalInvocation(stateDirectory, invocationId, 'unknown', expectedDispatchCount)
}

function readTerminalInvocation(stateDirectory, invocationId, state, expectedDispatchCount) {
  if (!Number.isSafeInteger(expectedDispatchCount)
    || expectedDispatchCount < 1 || expectedDispatchCount > 16) throw fail('INVOCATION_JOURNAL_CORRUPT')
  const record = readCorrelatedInvocation(stateDirectory, invocationId)
  if (record.state !== state || record.dispatch_count !== expectedDispatchCount) throw fail('INVOCATION_JOURNAL_CORRUPT')
  return Object.freeze(record)
}

// Private operator lookup. Only terminal journal evidence can confirm that an
// approved invocation was refused at the final admission fence.
export function readStaleAdmissionRefusal(stateDirectory, invocationId) {
  const { approval_state, state, terminal_code, dispatch_count } = readCorrelatedInvocation(stateDirectory, invocationId)
  if (approval_state !== 'approved' || state !== 'explicit_failure' || terminal_code !== 'ADMISSION_STALE' || dispatch_count !== 0) return null
  return Object.freeze({ approval_state, state, terminal_code, dispatch_count })
}

function readCorrelatedInvocation(stateDirectory, invocationId) {
  if (typeof invocationId !== 'string' || !UUID.test(invocationId)) throw fail('INVOCATION_JOURNAL_CORRUPT')
  const root = resolve(stateDirectory)
  const directory = join(root, invocationId)
  assertPrivateDirectory(root)
  assertPrivateDirectory(directory)
  const record = readRecord(join(directory, 'journal.json'))
  const index = readPrivateJson(join(root,
    `.request-${digest({ coreNodeId: record.core_node_id, requestId: record.request_id })}.json`))
  const budget = inspectInvocationAttemptBudget({ stateFile: join(directory, 'approval-budget.json') })
  if (record.invocation_id !== invocationId
    || !budgetMatchesRecord(record, budget) || index?.version !== 1
    || index.invocation_id !== invocationId || index.request_id !== record.request_id
    || index.core_node_id !== record.core_node_id) throw fail('INVOCATION_JOURNAL_CORRUPT')
  if(executionFloor(resolve(root,'..')) || record.version===2){
    const store=createInvocationStateStore({stateDirectory:root,requireExisting:true})
    try{if(store.inspect().errors.length)throw fail('INVOCATION_JOURNAL_CORRUPT')}finally{store.close()}
  }
  return record
}

function writeAll(fd, data, io = NODE_IO) {
  const bytes = Buffer.from(data, 'utf8')
  let offset = 0
  while (offset < bytes.length) {
    const count = io.write(fd, bytes, offset, bytes.length - offset, offset)
    if (!Number.isInteger(count) || count < 1) throw fail('INVOCATION_STATE_WRITE_FAILED')
    offset += count
  }
}

function syncDirectory(path, io = NODE_IO) {
  const fd = io.open(path, constants.O_RDONLY | DIRECTORY | NOFOLLOW)
  try { io.fsync(fd) } finally { io.close(fd) }
}

function assertPrivateDirectory(path) {
  const stat = lstatSync(path)
  if (!stat.isDirectory() || stat.isSymbolicLink() || realpathSync.native(path) !== path
    || stat.uid !== process.geteuid() || (stat.mode & PRIVATE_MASK) !== 0) throw fail('INVOCATION_STATE_DIRECTORY_UNSAFE')
}

function initialRecord({ invocationId, requestId, coreNodeId, capabilityId, attemptBudgetId }) {
  return {
    version: JOURNAL_VERSION,
    sequence: 0,
    invocation_id: invocationId,
    request_id: requestId,
    core_node_id: coreNodeId,
    attempt_budget_id: attemptBudgetId,
    module_id: null,
    capability_id: capabilityId,
    capability_version: null,
    input_schema_reference: null,
    output_schema_reference: null,
    arguments_digest: null,
    prepared_plan_digest: null,
    challenge_digest: null,
    expires_at: null,
    declared_effects: [],
    disclosed_effects: [],
    approval_state: 'pending',
    state: 'prepared',
    dispatch_count: 0,
    result_digest: null,
    verification_digest: null,
    terminal_code: null,
  }
}

function validateRecord(record) {
  const fields = [
    'version', 'sequence', 'invocation_id', 'request_id', 'core_node_id', 'attempt_budget_id', 'module_id',
    'capability_id', 'capability_version', 'input_schema_reference', 'output_schema_reference', 'arguments_digest',
    'prepared_plan_digest', 'challenge_digest', 'expires_at', 'declared_effects', 'disclosed_effects', 'approval_state', 'state', 'dispatch_count',
    'result_digest', 'verification_digest', 'terminal_code',
  ]
  const policy=record?.version===2
  if(policy)fields.push('authority_sha256')
  if (!record || typeof record !== 'object' || Array.isArray(record)
    || Reflect.ownKeys(record).length !== fields.length
    || Reflect.ownKeys(record).some((key) => typeof key !== 'string' || !fields.includes(key))
    || (!policy && record.version !== JOURNAL_VERSION) || !Number.isSafeInteger(record.sequence) || record.sequence < 0
    || !UUID.test(record.invocation_id) || !validText(record.request_id) || !validText(record.core_node_id)
    || !validNullableText(record.attempt_budget_id) || !validNullableText(record.module_id)
    || !validText(record.capability_id) || !validNullableText(record.capability_version)
    || !validNullableText(record.input_schema_reference) || !validNullableText(record.output_schema_reference)) {
    throw fail('INVOCATION_JOURNAL_CORRUPT')
  }
  for (const field of ['arguments_digest', 'prepared_plan_digest', 'challenge_digest', 'result_digest', 'verification_digest']) {
    if (record[field] !== null && (typeof record[field] !== 'string' || !DIGEST.test(record[field]))) throw fail('INVOCATION_JOURNAL_CORRUPT')
  }
  if (record.expires_at !== null && (typeof record.expires_at !== 'string'
    || !Number.isFinite(Date.parse(record.expires_at)) || new Date(Date.parse(record.expires_at)).toISOString() !== record.expires_at)) {
    throw fail('INVOCATION_JOURNAL_CORRUPT')
  }
  if (!Array.isArray(record.declared_effects) || !Array.isArray(record.disclosed_effects)
    || [...record.declared_effects, ...record.disclosed_effects].some((effect) => !validText(effect))) throw fail('INVOCATION_JOURNAL_CORRUPT')
  if(policy && (!DIGEST.test(record.authority_sha256) || record.approval_state!==null || record.challenge_digest!==null ||
    record.expires_at!==null || !UUID.test(record.attempt_budget_id) || !record.module_id || !record.capability_version ||
    !record.input_schema_reference || !record.output_schema_reference || !record.arguments_digest || !record.prepared_plan_digest ||
    record.dispatch_count>1))throw fail('INVOCATION_JOURNAL_CORRUPT')
  if ((!policy && !['pending', 'approved', 'rejected', 'escalated'].includes(record.approval_state))
    || !['prepared', 'dispatch_started', 'verified', 'explicit_failure', 'unknown'].includes(record.state)
    || !Number.isSafeInteger(record.dispatch_count) || record.dispatch_count < 0
    || !validNullableText(record.terminal_code, 128)) throw fail('INVOCATION_JOURNAL_CORRUPT')
  if (record.state === 'prepared' && record.dispatch_count !== 0) throw fail('INVOCATION_JOURNAL_CORRUPT')
  if (['dispatch_started', 'verified', 'unknown'].includes(record.state) && record.dispatch_count < 1) throw fail('INVOCATION_JOURNAL_CORRUPT')
  if (['dispatch_started', 'verified', 'unknown'].includes(record.state)
    && !policy && (record.approval_state !== 'approved' || !record.attempt_budget_id || !record.module_id
      || !record.capability_version || !record.input_schema_reference || !record.output_schema_reference
      || !record.arguments_digest || !record.prepared_plan_digest || !record.challenge_digest || !record.expires_at)) {
    throw fail('INVOCATION_JOURNAL_CORRUPT')
  }
  if (record.state === 'verified' && (!record.result_digest || !record.verification_digest || (!policy && record.approval_state !== 'approved'))) throw fail('INVOCATION_JOURNAL_CORRUPT')
  if (record.state === 'explicit_failure' && (!record.terminal_code || record.dispatch_count !== 0)) throw fail('INVOCATION_JOURNAL_CORRUPT')
  if (record.state === 'unknown' && !record.terminal_code) throw fail('INVOCATION_JOURNAL_CORRUPT')
  return record
}

function readRecord(path) {
  let fd
  try {
    const before = lstatSync(path)
    if (!before.isFile() || before.isSymbolicLink() || before.uid !== process.geteuid() || (before.mode & PRIVATE_MASK) !== 0
      || before.size > MAX_JOURNAL_BYTES) throw fail('INVOCATION_JOURNAL_CORRUPT')
    fd = openSync(path, constants.O_RDONLY | NOFOLLOW)
    const opened = fstatSync(fd)
    if (!opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino
      || opened.uid !== process.geteuid() || (opened.mode & PRIVATE_MASK) !== 0 || opened.size > MAX_JOURNAL_BYTES) {
      throw fail('INVOCATION_JOURNAL_CORRUPT')
    }
    return validateRecord(JSON.parse(readFileSync(fd, 'utf8')))
  } catch (error) {
    if (error?.code === 'INVOCATION_JOURNAL_CORRUPT') throw error
    if (error?.code === 'ENOENT') throw fail('INVOCATION_JOURNAL_CORRUPT')
    if (error instanceof SyntaxError) throw fail('INVOCATION_JOURNAL_CORRUPT')
    throw error
  } finally { if (fd !== undefined) closeSync(fd) }
}

function writeExclusiveJson(path, value, io = NODE_IO) {
  let fd
  try {
    fd = io.open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NOFOLLOW, 0o600)
    writeAll(fd, JSON.stringify(value), io)
    io.fsync(fd)
  } finally { if (fd !== undefined) io.close(fd) }
}

function readPrivateJson(path) {
  let fd
  try {
    const before = lstatSync(path)
    if (!before.isFile() || before.isSymbolicLink() || before.uid !== process.geteuid()
      || (before.mode & PRIVATE_MASK) !== 0 || before.size > 4096) throw fail('INVOCATION_JOURNAL_CORRUPT')
    fd = openSync(path, constants.O_RDONLY | NOFOLLOW)
    const opened = fstatSync(fd)
    if (!opened.isFile() || opened.dev !== before.dev || opened.ino !== before.ino
      || opened.uid !== process.geteuid() || (opened.mode & PRIVATE_MASK) !== 0 || opened.size > 4096) {
      throw fail('INVOCATION_JOURNAL_CORRUPT')
    }
    return JSON.parse(readFileSync(fd, 'utf8'))
  } catch (error) {
    if (error?.code === 'INVOCATION_JOURNAL_CORRUPT') throw error
    if (error instanceof SyntaxError || error?.code === 'ENOENT') throw fail('INVOCATION_JOURNAL_CORRUPT')
    throw error
  } finally { if (fd !== undefined) closeSync(fd) }
}

const dispositionFile = 'operator-retirement.json'
const acceptanceFile = 'operator-risk-acceptance.json'
const invocationFiles = ['approval-budget.json', 'approval-budget.json.attempt', 'journal.json', dispositionFile, acceptanceFile]

function validateRetirement(envelope, record) {
  const decision = envelope?.decision
  if (!decision || envelope.sha256 !== digest(decision)
    || decision.version !== 1 || decision.disposition !== 'retired'
    || decision.operator_uid !== process.geteuid()
    || decision.invocation_id !== record.invocation_id || decision.request_digest !== digest(record.request_id)
    || decision.original_outcome !== 'unknown' || record.state !== 'unknown'
    || decision.journal_digest !== digest(record)
    || !validText(decision.reason?.trim(), 512) || !validText(decision.authorization?.trim(), 512)
    || !Number.isFinite(Date.parse(decision.timestamp))
    || new Date(decision.timestamp).toISOString() !== decision.timestamp) throw fail('INVOCATION_DISPOSITION_INVALID')
}

// The key is provisioned independently by the host administrator. No module or
// environment setting selects it. A receipt is checked again on every inspection.
function validateAcceptance(root, envelope, record, retirement, historical = true) {
  const installation = readPrivateJson(join(root, "..", "instance.json"))
  if (![1,2].includes(installation?.version) || installation.executionStorage !== installation.version || installation.id !== record.core_node_id) {
    throw fail('INVOCATION_DISPOSITION_INVALID')
  }
  validateRetirement(retirement, record)
  const {decision, signature} = envelope ?? {}
  if (decision?.action !== 'accept-residual-unknown-v1'
    || decision.installation !== record.core_node_id || decision.invocation !== record.invocation_id
    || decision.journal !== digest(record) || decision.retirement !== digest(retirement)
    || !validText(decision.quiescence?.trim()) || !validText(decision.authorization?.trim())
    || typeof signature !== 'string' || Buffer.from(signature, 'base64').length !== 64
    || Buffer.from(signature, 'base64').toString('base64') !== signature) throw fail('INVOCATION_DISPOSITION_INVALID')
  const bytes = Buffer.from(JSON.stringify(decision))
  const sig = Buffer.from(signature, 'base64')
  const receipt = digest(envelope)
  let key = readAdministrativeKey('/etc/parametric-recovery.pub')
  if (!verify(null, bytes, key, sig)) {
    if (!historical) throw fail('INVOCATION_DISPOSITION_INVALID')
    const archive = '/etc/parametric-recovery-history'
    const st = lstatSync(archive)
    if (!st.isDirectory() || st.uid !== 0 || st.mode & 0o022 || realpathSync(archive) !== archive)
      throw fail('INVOCATION_DISPOSITION_INVALID')
    key = readAdministrativeKey(join(archive, receipt + '.pem'))
    if (!verify(null, bytes, key, sig)) throw fail('INVOCATION_DISPOSITION_INVALID')
  }
  return {receipt_sha256: receipt, signer_sha256: fingerprint(key)}
}

function readAdministrativeKey(path) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK | NOFOLLOW)
  try {
    const st = fstatSync(fd)
    if (!st.isFile() || st.uid !== 0 || st.mode & 0o022 || st.size > 4096) throw fail('INVOCATION_DISPOSITION_INVALID')
    const pem = readFileSync(fd, 'utf8').trim()
    if (!/^-----BEGIN PUBLIC KEY-----[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----$/.test(pem)) {
      throw fail('INVOCATION_DISPOSITION_INVALID')
    }
    const key = createPublicKey(pem)
    if (key.asymmetricKeyType !== 'ed25519') throw fail('INVOCATION_DISPOSITION_INVALID')
    return key
  } finally { closeSync(fd) }
}

function fingerprint(key) {
  return createHash('sha256').update(key.export({format:'der',type:'spki'})).digest('hex')
}

export function administrativeIdentity() {
  try {
    return {state:'enrolled', sha256:fingerprint(readAdministrativeKey('/etc/parametric-recovery.pub'))}
  } catch (error) {
    return {state:error.code === 'ENOENT' ? 'unenrolled' : 'invalid'}
  }
}

export function prepareRiskAcceptance(root, id, installation, quiescence, authorization) {
  if (!UUID.test(id) || !validText(quiescence?.trim()) || !validText(authorization?.trim())) throw fail('INVOCATION_DISPOSITION_INVALID')
  const inspection = createInvocationStateStore({stateDirectory:root, requireExisting:true}).inspect()
  if (inspection.errors.length) throw fail('INVOCATION_RECOVERY_REQUIRED')
  const match = inspection.records.find(record => record.invocation_id === id)
  if (match?.disposition !== 'retired' || match.core_node_id !== installation) throw fail('INVOCATION_DISPOSITION_INVALID')
  const record = readUnknownInvocation(root, id, {expectedDispatchCount:match.dispatch_count})
  const retirement = readPrivateJson(join(root, id, dispositionFile))
  validateRetirement(retirement, record)
  return {action:'accept-residual-unknown-v1', installation, invocation:id, journal:digest(record),
    retirement:digest(retirement), quiescence, authorization}
}

export function applyRiskAcceptance(root, installation, decision, signature) {
  const expected = prepareRiskAcceptance(root, decision.invocation, installation, decision.quiescence, decision.authorization)
  if (digest(expected) !== digest(decision)) throw fail('INVOCATION_DISPOSITION_INVALID')
  const directory = join(root, decision.invocation)
  const envelope = {decision, signature}
  validateAcceptance(root, envelope, readRecord(join(directory,'journal.json')), readPrivateJson(join(directory,dispositionFile)), false)
  if (Buffer.byteLength(JSON.stringify(envelope)) > 4096) throw fail('INVOCATION_DISPOSITION_INVALID')
  writeExclusiveJson(join(directory, acceptanceFile), envelope)
  syncDirectory(directory)
}

// Trusted local operator entry point. Never expose through MCP or a model tool.
export function retireUnknownInvocation(stateDirectory, invocationId, { reason, authorization }) {
  if (!UUID.test(invocationId)) throw fail('INVOCATION_DISPOSITION_INVALID')
  assertPrivateDirectory(stateDirectory)
  const directory = join(stateDirectory, invocationId)
  assertPrivateDirectory(directory)
  const journal = readRecord(join(directory, 'journal.json'))
  const record = readUnknownInvocation(stateDirectory, invocationId, { expectedDispatchCount: journal.dispatch_count })
  const decision = { version: 1, disposition: 'retired', original_outcome: record.state,
    invocation_id: invocationId, request_digest: digest(record.request_id), journal_digest: digest(record),
    reason, authorization, operator_uid: process.geteuid(), timestamp: new Date().toISOString() }
  const envelope = { decision, sha256: digest(decision) }
  validateRetirement(envelope, record)
  if (Buffer.byteLength(JSON.stringify(envelope)) > 4096) throw fail('INVOCATION_DISPOSITION_INVALID')
  writeExclusiveJson(join(directory, dispositionFile), envelope)
  syncDirectory(directory)
}

// Only an isolated, fresh application context may discount validated retirements.
export function blockingInvocations(inspection, { independentContext = false } = {}) {
  if (!Array.isArray(inspection.errors) || inspection.errors.length || !Array.isArray(inspection.records)) {
    throw fail('INVOCATION_RECOVERY_REQUIRED')
  }
  return inspection.records.filter(record => ['dispatch_started', 'unknown'].includes(record.execution_state)
    && !(record.disposition === 'retired' && (independentContext === true || record.residual_risk_accepted === true)))
}

function atomicWrite(path, directory, record, io = NODE_IO) {
  validateRecord(record)
  const tempPath = join(directory, `.journal-${randomUUID()}.tmp`)
  let fd
  try {
    fd = openSync(tempPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NOFOLLOW, 0o600)
    writeAll(fd, JSON.stringify(record), io)
    io.fsync(fd)
    io.close(fd)
    fd = undefined
    io.rename(tempPath, path)
    syncDirectory(directory, io)
  } catch (error) {
    if (fd !== undefined) io.close(fd)
    throw error
  }
}

function makeJournal(directory, initial, io) {
  const path = join(directory, 'journal.json')
  let current = initial
  let closed = false
  let guardReviewedJournal = false
  function commit(next) {
    if (guardReviewedJournal && digest(readRecord(path)) !== digest(current)) throw fail('INVOCATION_JOURNAL_CORRUPT')
    if (closed) throw fail('INVOCATION_JOURNAL_CLOSED')
    next.sequence = current.sequence + 1
    atomicWrite(path, directory, next, io)
    current = validateRecord(next)
    return Object.freeze(structuredClone(current))
  }
  function requireState(...states) {
    if (closed || !states.includes(current.state)) throw fail('INVOCATION_JOURNAL_TRANSITION_INVALID')
  }
  return Object.freeze({
    get record() { return Object.freeze(structuredClone(current)) },
    bindOperation(binding) {
      requireState('prepared')
      if (current.module_id !== null || !current.attempt_budget_id
        || binding.attemptBudgetId !== current.attempt_budget_id
        || !validText(binding?.attemptBudgetId) || !validText(binding?.moduleId)
        || !validText(binding?.capabilityVersion) || !validText(binding?.inputSchemaReference)
        || !validText(binding?.outputSchemaReference) || !DIGEST.test(binding?.argumentsDigest ?? '')
        || !DIGEST.test(binding?.preparedPlanDigest ?? '') || !DIGEST.test(binding?.challengeDigest ?? '')
        || (!(binding.pendingReview === true && binding.expiresAt === null)
          && (typeof binding?.expiresAt !== 'string' || !Number.isFinite(Date.parse(binding.expiresAt))))
        || !Array.isArray(binding?.declaredEffects) || !Array.isArray(binding?.disclosedEffects)) {
        throw fail('INVOCATION_JOURNAL_TRANSITION_INVALID')
      }
      guardReviewedJournal = binding.pendingReview === true
      return commit({ ...current, attempt_budget_id: binding.attemptBudgetId, module_id: binding.moduleId,
        capability_version: binding.capabilityVersion, input_schema_reference: binding.inputSchemaReference,
        output_schema_reference: binding.outputSchemaReference, arguments_digest: binding.argumentsDigest,
        prepared_plan_digest: binding.preparedPlanDigest, challenge_digest: binding.challengeDigest,
        expires_at: binding.expiresAt, declared_effects: [...binding.declaredEffects],
        disclosed_effects: [...binding.disclosedEffects] })
    },
    setApproval(decision, grantExpiry) {
      requireState('prepared')
      if (current.approval_state !== 'pending' || !['approved', 'rejected', 'escalated'].includes(decision)) throw fail('INVOCATION_JOURNAL_TRANSITION_INVALID')
      if (decision === 'rejected') return commit({ ...current, approval_state: 'rejected', state: 'explicit_failure', terminal_code: 'APPROVAL_REJECTED' })
      if (decision === 'escalated') return commit({ ...current, approval_state: 'escalated', state: 'explicit_failure', terminal_code: 'APPROVAL_ESCALATED' })
      if (!current.attempt_budget_id || !current.module_id || !current.prepared_plan_digest) throw fail('INVOCATION_JOURNAL_TRANSITION_INVALID')
      if (current.expires_at === null && !Number.isFinite(Date.parse(grantExpiry))) throw fail('INVOCATION_JOURNAL_TRANSITION_INVALID')
      return commit({ ...current, approval_state: 'approved', expires_at: current.expires_at ?? grantExpiry })
    },
    beginDispatch() {
      requireState('prepared', 'dispatch_started')
      if (current.approval_state !== 'approved' || !current.module_id || !current.prepared_plan_digest) throw fail('INVOCATION_JOURNAL_TRANSITION_INVALID')
      return commit({ ...current, state: 'dispatch_started', dispatch_count: current.dispatch_count + 1, terminal_code: null })
    },
    markVerified(result, verification) {
      requireState('dispatch_started')
      return commit({ ...current, state: 'verified', result_digest: digest(result), verification_digest: digest(verification), terminal_code: null })
    },
    markFailure(code) {
      requireState('prepared')
      if (!validText(code, 128)) throw fail('INVOCATION_JOURNAL_TRANSITION_INVALID')
      return commit({ ...current, state: 'explicit_failure', terminal_code: code })
    },
    markUnknown(code = 'EXECUTION_OUTCOME_UNKNOWN') {
      requireState('dispatch_started', 'unknown')
      if (!validText(code, 128)) throw fail('INVOCATION_JOURNAL_TRANSITION_INVALID')
      return current.state === 'unknown' ? Object.freeze(structuredClone(current))
        : commit({ ...current, state: 'unknown', terminal_code: code })
    },
    close() { closed = true },
  })
}

const NODE_IO = Object.freeze({ open: openSync, close: closeSync, fsync: fsyncSync, write: writeSync, rename: renameSync })

function createInvocationStateStore({ stateDirectory, requireExisting = false } = {}, io = NODE_IO) {
  if (typeof stateDirectory !== 'string' || !stateDirectory.startsWith('/')) throw new TypeError('An absolute invocation state directory is required.')
  const root = resolve(stateDirectory)
  assertPrivateDirectory(resolve(root, '..'))
  if (!requireExisting) {
    let rootCreated = false
    try { mkdirSync(root, { mode: 0o700 }); rootCreated = true } catch (error) { if (error?.code !== 'EEXIST') throw error }
    if (rootCreated) syncDirectory(resolve(root, '..'), io)
  }
  assertPrivateDirectory(root)
  const budgets = new Map()
  const recoveredStates = new Map()

  function inspectionError(invocationId, code) {
    const safeCode = typeof code === 'string' && /^[A-Z][A-Z0-9_]{0,127}$/.test(code)
      ? code : 'INVOCATION_STATE_UNAVAILABLE'
    return Object.freeze({ invocation_id: UUID.test(invocationId ?? '') ? invocationId : null, code: safeCode })
  }

  function begin({ invocationId, requestId, coreNodeId, capabilityId } = {}) {
    if(executionFloor(resolve(root,'..')) && inspect().errors.length)throw fail('INVOCATION_JOURNAL_CORRUPT')
    const id = invocationId ?? randomUUID()
    if (!UUID.test(id) || !validText(requestId, 128) || !validText(coreNodeId, 256) || !validText(capabilityId, 256)) {
      throw new TypeError('Valid invocation identity fields are required.')
    }
    const directory = join(root, id)
    try {
      lstatSync(directory)
      throw Object.assign(new Error('EEXIST'), { code: 'EEXIST' })
    } catch (error) { if (error?.code !== 'ENOENT') throw error }
    const requestKey = digest({ coreNodeId, requestId })
    const requestIndex = join(root, `.request-${requestKey}.json`)
    try {
      writeExclusiveJson(requestIndex, { version: 1, request_id: requestId, core_node_id: coreNodeId, invocation_id: id }, io)
    } catch (error) {
      if (error?.code === 'EEXIST') throw fail('INVOCATION_REQUEST_REPLAYED')
      throw error
    }
    syncDirectory(root, io)
    mkdirSync(directory, { mode: 0o700 })
    syncDirectory(root, io)
    assertPrivateDirectory(directory)
    const stateFile = join(directory, 'approval-budget.json')
    const budget = createInvocationAttemptBudget({ stateFile })
    const record = initialRecord({ invocationId: id, requestId, coreNodeId, capabilityId, attemptBudgetId: budget.invocationId })
    const journalPath = join(directory, 'journal.json')
    let fd
    try {
      fd = openSync(journalPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NOFOLLOW, 0o600)
      writeAll(fd, JSON.stringify(record), io)
      io.fsync(fd)
      io.close(fd)
      fd = undefined
      syncDirectory(directory, io)
    } catch (error) {
      if (fd !== undefined) io.close(fd)
      budget.close()
      throw error
    }
    budgets.set(budget.invocationId, { operationId: id, budget, stateFile })
    return Object.freeze({ invocationId: id, attemptBudgetId: budget.invocationId, journal: makeJournal(directory, record, io), budget })
  }

  function resolveAttemptBudget(attemptBudgetId, operationInvocationId) {
    if (!UUID.test(operationInvocationId ?? '')) return null
    const known = [...budgets.values()].find((item) => item.operationId === operationInvocationId)
    if (known) return known.budget
    const directory = join(root, operationInvocationId)
    try {
      assertPrivateDirectory(directory)
      const record = readRecord(join(directory, 'journal.json'))
      if (record.invocation_id !== operationInvocationId || !UUID.test(record.attempt_budget_id ?? '')) return null
      const evidence = inspectInvocationAttemptBudget({ stateFile: join(directory, 'approval-budget.json') })
      if (!budgetMatchesRecord(record, evidence)) return null
      const budget = createInvocationAttemptBudget({ stateFile: join(directory, 'approval-budget.json'), recoverExisting: true })
      if (budget.invocationId !== record.attempt_budget_id) return null
      budgets.set(budget.invocationId, { operationId: operationInvocationId, budget, stateFile: join(directory, 'approval-budget.json') })
      return budget
    } catch { return null }
  }

  function assertReviewEvidence(record) {
    const directory = join(root, record.invocation_id)
    const budget = inspectInvocationAttemptBudget({ stateFile: join(directory, 'approval-budget.json') })
    if (digest(readRecord(join(directory, 'journal.json'))) !== digest(record)
      || budget.status !== 'consumed' || !budgetMatchesRecord(record, budget)) throw fail('INVOCATION_RECOVERY_REQUIRED')
  }

  function recover() {
    assertPrivateDirectory(root)
    const entries = readdirSync(root, { withFileTypes: true })
    const records = new Map()
    const indexes = []
    for (const entry of entries) {
      if (entry.isDirectory() && UUID.test(entry.name)) {
        const directory = join(root, entry.name)
        assertPrivateDirectory(directory)
        const record = readRecord(join(directory, 'journal.json'))
        if (record.invocation_id !== entry.name) throw fail('INVOCATION_JOURNAL_CORRUPT')
        const contents = readdirSync(directory).sort()
        if (contents.includes(dispositionFile)) validateRetirement(readPrivateJson(join(directory, dispositionFile)), record)
        if (contents.includes(acceptanceFile)) validateAcceptance(root, readPrivateJson(join(directory, acceptanceFile)), record, readPrivateJson(join(directory, dispositionFile)))
        if (contents.some((name) => !invocationFiles.includes(name) && !(record.version===2 && name==='policy-use.json'))
          || !contents.includes('approval-budget.json') || !contents.includes('journal.json')) throw fail('INVOCATION_JOURNAL_CORRUPT')
        const evidence = inspectInvocationAttemptBudget({ stateFile: join(directory, 'approval-budget.json') })
        if (!budgetMatchesRecord(record, evidence)) throw fail('INVOCATION_JOURNAL_CORRUPT')
        records.set(entry.name, record)
        continue
      }
      if (entry.isFile() && /^\.request-[a-f0-9]{64}\.json$/.test(entry.name)) {
        indexes.push({ name: entry.name, value: readPrivateJson(join(root, entry.name)) })
        continue
      }
      throw fail('INVOCATION_JOURNAL_CORRUPT')
    }
    const seenRequests = new Set()
    for (const { name, value } of indexes) {
      if (!value || Object.keys(value).sort().join(',') !== 'core_node_id,invocation_id,request_id,version'
        || value.version !== 1 || !validText(value.request_id, 128) || !validText(value.core_node_id, 256)
        || !UUID.test(value.invocation_id ?? '') || name !== `.request-${digest({ coreNodeId: value.core_node_id, requestId: value.request_id })}.json`
        || seenRequests.has(`${value.core_node_id}\0${value.request_id}`)) throw fail('INVOCATION_JOURNAL_CORRUPT')
      const record = records.get(value.invocation_id)
      if (!record || record.request_id !== value.request_id || record.core_node_id !== value.core_node_id) throw fail('INVOCATION_JOURNAL_CORRUPT')
      seenRequests.add(`${value.core_node_id}\0${value.request_id}`)
    }
    if (indexes.length !== records.size) throw fail('INVOCATION_JOURNAL_CORRUPT')
    historySummary(resolve(root,'..'),records.values())
    // Validate the complete store before invalidating any pending attempt on restart.
    for (const record of records.values()) {
      const recoveredBudget = createInvocationAttemptBudget({
        stateFile: join(root, record.invocation_id, 'approval-budget.json'), recoverExisting: true,
      })
      try {
        if (recoveredBudget.invocationId !== record.attempt_budget_id || !recoveredBudget.consumed) {
          throw fail('INVOCATION_JOURNAL_CORRUPT')
        }
      } finally { recoveredBudget.close() }
    }
    const recovered = Object.freeze([...records.values()].map((record) => {
      const effectiveState = record.state === 'dispatch_started' ? 'unknown'
        : record.state === 'prepared' ? 'explicit_failure' : record.state
      const reason = record.state === 'dispatch_started' ? 'EXECUTION_OUTCOME_UNKNOWN'
        : record.state === 'prepared' ? 'RUNTIME_RESTARTED_BEFORE_DISPATCH' : record.terminal_code
      return Object.freeze({ record: Object.freeze(structuredClone(record)), effectiveState, reason })
    }))
    recoveredStates.clear()
    for (const item of recovered) recoveredStates.set(item.record.invocation_id, item)
    return recovered
  }

  function inspect({pendingTransition=false}={}) {
    const errors = []
    const records = new Map()
    const indexes = []
    const retired = new Set()
    const accepted = new Map()
    let entries
    try {
      assertPrivateDirectory(root)
      entries = readdirSync(root, { withFileTypes: true })
    } catch (error) {
      return Object.freeze({ records: Object.freeze([]), errors: Object.freeze([inspectionError(null, error?.code)]) })
    }
    for (const entry of entries) {
      if (entry.isDirectory() && UUID.test(entry.name)) {
        const directory = join(root, entry.name)
        try {
          assertPrivateDirectory(directory)
          const record = readRecord(join(directory, 'journal.json'))
          const contents = readdirSync(directory).sort()
          if (contents.includes(dispositionFile)) {
            validateRetirement(readPrivateJson(join(directory, dispositionFile)), record)
            retired.add(entry.name)
          }
          if (contents.includes(acceptanceFile)) {
            const binding = validateAcceptance(root, readPrivateJson(join(directory, acceptanceFile)), record, readPrivateJson(join(directory, dispositionFile)))
            accepted.set(entry.name,binding)
          }
          if (record.invocation_id !== entry.name || contents.some((name) => !invocationFiles.includes(name) && !(record.version===2 && name==='policy-use.json'))
            || !contents.includes('approval-budget.json') || !contents.includes('journal.json')) {
            throw fail('INVOCATION_JOURNAL_CORRUPT')
          }
          const budget = inspectInvocationAttemptBudget({ stateFile: join(directory, 'approval-budget.json') })
          if (!budgetMatchesRecord(record, budget)) throw fail('INVOCATION_JOURNAL_CORRUPT')
          records.set(entry.name, record)
        } catch (error) { errors.push(inspectionError(entry.name, error?.code)) }
        continue
      }
      if (entry.isFile() && /^\.request-[a-f0-9]{64}\.json$/.test(entry.name)) {
        try { indexes.push({ name: entry.name, value: readPrivateJson(join(root, entry.name)) }) }
        catch (error) { errors.push(inspectionError(null, error?.code)) }
        continue
      }
      errors.push(inspectionError(null, 'INVOCATION_JOURNAL_CORRUPT'))
    }
    const indexed = new Set()
    for (const { name, value } of indexes) {
      const valid = value && Object.keys(value).sort().join(',') === 'core_node_id,invocation_id,request_id,version'
        && value.version === 1 && validText(value.request_id, 128) && validText(value.core_node_id, 256)
        && UUID.test(value.invocation_id ?? '')
        && name === `.request-${digest({ coreNodeId: value.core_node_id, requestId: value.request_id })}.json`
      const record = valid ? records.get(value.invocation_id) : null
      if (!record || record.request_id !== value.request_id || record.core_node_id !== value.core_node_id) {
        errors.push(inspectionError(value?.invocation_id, 'INVOCATION_JOURNAL_CORRUPT'))
        continue
      }
      indexed.add(value.invocation_id)
    }
    for (const invocationId of records.keys()) {
      if (!indexed.has(invocationId)) errors.push(inspectionError(invocationId, 'INVOCATION_JOURNAL_CORRUPT'))
    }
    let provenance
    try{provenance=historySummary(resolve(root,'..'),records.values(),{pending:pendingTransition})}
    catch(error){errors.push(inspectionError(null,error?.code))}
    const summaries = [...records.values()].map((record) => {
      const recovered = recoveredStates.get(record.invocation_id)
      const state = recovered?.effectiveState ?? record.state
      const terminal = record.terminal_code
      return Object.freeze({
        invocation_id: record.invocation_id,
        request_id_digest: digest(record.request_id),
        core_node_id: record.core_node_id,
        module_id: record.module_id,
        capability_id: record.capability_id,
        capability_version: record.capability_version,
        input_schema_reference: record.input_schema_reference,
        output_schema_reference: record.output_schema_reference,
        approval_outcome: record.approval_state,
        execution_state: state,
        ...(accepted.has(record.invocation_id) ? { residual_risk_accepted: true, ...accepted.get(record.invocation_id) } : {}),
        ...(retired.has(record.invocation_id) ? { disposition: 'retired' } : {}),
        dispatch_count: record.dispatch_count,
        expires_at: record.expires_at,
        terminal_code: terminal && /^[A-Z][A-Z0-9_]{0,127}$/.test(terminal) ? terminal : null,
        recovery_reason: recovered?.reason ?? null,
      })
    }).sort((left, right) => left.invocation_id.localeCompare(right.invocation_id))
    return Object.freeze({ records: Object.freeze(summaries), errors: Object.freeze(errors), ...(provenance && !errors.length && {provenance}) })
  }

  function close() {
    for (const item of budgets.values()) item.budget.close()
    budgets.clear()
  }

  return Object.freeze({ assertReviewEvidence, stateDirectory: root, begin, resolveAttemptBudget, recover, inspect, close })
}

export { createInvocationStateStore }

/** Test-only durability fault seam. Runtime configuration cannot supply custom filesystem operations. */
export function createInvocationStateStoreForTest(options = {}, overrides = {}) {
  return createInvocationStateStore(options, Object.freeze({ ...NODE_IO, ...overrides }))
}
