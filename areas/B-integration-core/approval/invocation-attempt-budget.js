import { randomUUID } from 'node:crypto'
import {
  constants, closeSync, fstatSync, ftruncateSync, fsyncSync, lstatSync, openSync, readFileSync,
  realpathSync, writeSync,
} from 'node:fs'
import { dirname, isAbsolute, resolve } from 'node:path'

const STATE_VERSION = 1
const MARKER_VERSION = 1
const PRIVATE_MODE_MASK = 0o077
const NOFOLLOW = constants.O_NOFOLLOW ?? 0
const DIRECTORY = constants.O_DIRECTORY ?? 0

function syncDirectory(directory, io) {
  const fd = io.open(directory, constants.O_RDONLY | DIRECTORY | NOFOLLOW)
  try { io.fsync(fd) } finally { io.close(fd) }
}

function ensurePrivateDirectory(path, io) {
  const directory = io.lstat(path)
  const canonical = io.realpath(path)
  if (!directory.isDirectory() || directory.isSymbolicLink() || canonical !== path
    || directory.uid !== process.geteuid() || (directory.mode & PRIVATE_MODE_MASK) !== 0) {
    throw Object.assign(new Error('APPROVAL_STATE_DIRECTORY_UNSAFE'), { code: 'APPROVAL_STATE_DIRECTORY_UNSAFE' })
  }
}

function exactObject(value, keys) {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value)
    && Reflect.ownKeys(value).length === keys.length
    && Reflect.ownKeys(value).every((key) => typeof key === 'string' && keys.includes(key)))
}

function validId(value) { return value === null || (typeof value === 'string' && value.length > 0 && value.length <= 512) }

function corruptState() {
  return Object.assign(new Error('APPROVAL_STATE_CORRUPT'), { code: 'APPROVAL_STATE_CORRUPT' })
}

function readPrivateJson(path, io) {
  let fd
  try {
    const before = io.lstat(path)
    if (!before.isFile() || before.isSymbolicLink() || before.uid !== process.geteuid()
      || (before.mode & PRIVATE_MODE_MASK) !== 0) throw corruptState()
    fd = io.open(path, constants.O_RDONLY | NOFOLLOW)
    const after = io.fstat(fd)
    if (!after.isFile() || after.dev !== before.dev || after.ino !== before.ino
      || after.uid !== process.geteuid() || (after.mode & PRIVATE_MODE_MASK) !== 0) throw corruptState()
    const value = JSON.parse(io.readFile(fd, 'utf8'))
    if (value === null) throw corruptState() // Only ENOENT represents an absent record.
    return value
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    if (error?.code === 'APPROVAL_STATE_CORRUPT') throw error
    if (error instanceof SyntaxError) throw corruptState()
    throw error
  } finally {
    if (fd !== undefined) io.close(fd)
  }
}

function parseBaseState(value) {
  const isValid = exactObject(value, ['version', 'invocation_id', 'attempts'])
    && value.version === STATE_VERSION && [0, 1].includes(value.attempts)
  if (!isValid || typeof value.invocation_id !== 'string'
    || !/^[0-9a-f-]{36}$/.test(value.invocation_id)) throw corruptState()
  return { invocationId: value.invocation_id, attempts: value.attempts }
}

function mirrorConsumedAttempt(path, invocationId, io) {
  let fd
  try {
    const before = io.lstat(path)
    if (!before.isFile() || before.isSymbolicLink() || before.uid !== process.geteuid()
      || (before.mode & PRIVATE_MODE_MASK) !== 0) throw corruptState()
    fd = io.open(path, constants.O_WRONLY | NOFOLLOW | (constants.O_NONBLOCK ?? 0))
    const stat = io.fstat(fd)
    if (!stat.isFile() || stat.dev !== before.dev || stat.ino !== before.ino
      || stat.uid !== process.geteuid() || (stat.mode & PRIVATE_MODE_MASK) !== 0) {
      throw corruptState()
    }
    const state = { version: STATE_VERSION, invocation_id: invocationId, attempts: 1 }
    io.ftruncate(fd, 0)
    writeAllWithIo(fd, JSON.stringify(state), io)
    io.fsync(fd)
  } finally {
    if (fd !== undefined) io.close(fd)
  }
}

function parseMarker(value, invocationId) {
  if (!exactObject(value, ['version', 'invocation_id', 'status', 'request_id', 'operation_invocation_id'])
    || value.version !== MARKER_VERSION || value.invocation_id !== invocationId
    || !['consumed', 'invalidated_on_restart'].includes(value.status)
    || !validId(value.request_id) || !validId(value.operation_invocation_id)) throw corruptState()
  return Object.freeze({
    status: value.status,
    requestId: value.request_id,
    operationInvocationId: value.operation_invocation_id,
  })
}

function markerRecord(invocationId, status, binding = {}) {
  if (!binding || typeof binding !== 'object' || Array.isArray(binding)) binding = {}
  return {
    version: MARKER_VERSION,
    invocation_id: invocationId,
    status,
    request_id: validId(binding.requestId) ? binding.requestId : null,
    operation_invocation_id: validId(binding.invocationId) ? binding.invocationId : null,
  }
}

function createExclusiveJson(path, value, io) {
  let fd
  try {
    fd = io.open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NOFOLLOW, 0o600)
    writeAllWithIo(fd, JSON.stringify(value), io)
    io.fsync(fd)
  } finally {
    if (fd !== undefined) io.close(fd)
  }
}

function writeAllWithIo(fd, value, io) {
  const buffer = Buffer.from(value, 'utf8')
  let offset = 0
  while (offset < buffer.length) {
    const written = io.write(fd, buffer, offset, buffer.length - offset, offset)
    if (!Number.isInteger(written) || written < 1) throw new Error('Approval state short write.')
    offset += written
  }
}

const NODE_IO = Object.freeze({
  open: openSync, close: closeSync, fsync: fsyncSync, fstat: fstatSync,
  ftruncate: ftruncateSync, lstat: lstatSync, readFile: readFileSync, realpath: realpathSync.native ?? realpathSync,
  write: writeSync,
})

function createBudget({ stateFile, recoverExisting = false }, io) {
  if (typeof stateFile !== 'string' || !isAbsolute(stateFile) || typeof recoverExisting !== 'boolean') {
    throw new TypeError('An absolute stateFile is required.')
  }
  const absoluteStateFile = resolve(stateFile)
  const directory = dirname(absoluteStateFile)
  ensurePrivateDirectory(directory, io)
  const markerFile = `${absoluteStateFile}.attempt`
  let invocationId = randomUUID()
  let consumed = false
  let closed = false
  let consumedIdentity = null

  const created = {
    version: STATE_VERSION,
    invocation_id: invocationId,
    attempts: 0,
  }
  try {
    createExclusiveJson(absoluteStateFile, created, io)
    syncDirectory(directory, io)
  } catch (error) {
    if (error?.code !== 'EEXIST' || !recoverExisting) throw error
    const existing = parseBaseState(readPrivateJson(absoluteStateFile, io))
    invocationId = existing.invocationId
    const markerValue = readPrivateJson(markerFile, io)
    if (markerValue !== null) {
      consumedIdentity = parseMarker(markerValue, invocationId)
      if (consumedIdentity.status === 'invalidated_on_restart' && existing.attempts !== 0) throw corruptState()
      if (consumedIdentity.status === 'consumed' && existing.attempts === 0) {
        mirrorConsumedAttempt(absoluteStateFile, invocationId, io)
      }
    } else {
      const status = existing.attempts === 1 ? 'consumed' : 'invalidated_on_restart'
      const record = markerRecord(invocationId, status)
      try {
        createExclusiveJson(markerFile, record, io)
        syncDirectory(directory, io)
        if (existing.attempts === 1) mirrorConsumedAttempt(absoluteStateFile, invocationId, io)
        consumedIdentity = parseMarker(record, invocationId)
      } catch (markerError) {
        if (markerError?.code !== 'EEXIST') throw markerError
        consumedIdentity = parseMarker(readPrivateJson(markerFile, io), invocationId)
      }
    }
    consumed = true
  }

  return Object.freeze({
    invocationId,
    get consumed() { return consumed },
    get consumedIdentity() { return consumedIdentity },
    get recovered() { return recoverExisting && consumed },
    consume(binding = {}) {
      if (closed || consumed) return false
      // Burn in memory before persistence so every error path denies approval.
      consumed = true
      const record = markerRecord(invocationId, 'consumed', binding)
      try {
        createExclusiveJson(markerFile, record, io)
        syncDirectory(directory, io)
        consumedIdentity = parseMarker(record, invocationId)
        mirrorConsumedAttempt(absoluteStateFile, invocationId, io)
        return true
      } catch (error) {
        if (error?.code === 'EEXIST') {
          try { consumedIdentity = parseMarker(readPrivateJson(markerFile, io), invocationId) } catch {}
        }
        return false
      }
    },
    close() { closed = true },
  })
}

/**
 * Durable one-attempt state. Recovery never restores a grant: an existing
 * prepared record without a valid consumed marker is atomically invalidated.
 */
export function createInvocationAttemptBudget(options = {}) {
  return createBudget(options, NODE_IO)
}

/** Read-only budget inspection. This never repairs, invalidates, or consumes state. */
export function inspectInvocationAttemptBudget({ stateFile } = {}) {
  if (typeof stateFile !== 'string' || !isAbsolute(stateFile)) throw new TypeError('An absolute stateFile is required.')
  const absoluteStateFile = resolve(stateFile)
  const io = NODE_IO
  ensurePrivateDirectory(dirname(absoluteStateFile), io)
  const base = parseBaseState(readPrivateJson(absoluteStateFile, io))
  const markerValue = readPrivateJson(`${absoluteStateFile}.attempt`, io)
  if (markerValue === null) {
    return Object.freeze({
      invocationId: base.invocationId,
      status: base.attempts === 1 ? 'consumed_recovery_required' : 'pending',
      requestId: null,
      operationInvocationId: null,
    })
  }
  const marker = parseMarker(markerValue, base.invocationId)
  if (marker.status === 'invalidated_on_restart' && base.attempts !== 0) throw corruptState()
  return Object.freeze({
    invocationId: base.invocationId,
    status: marker.status === 'consumed' ? 'consumed' : 'invalidated',
    requestId: marker.requestId,
    operationInvocationId: marker.operationInvocationId,
  })
}

/** Test-only filesystem fault seam; do not pass custom I/O from runtime configuration. */
export function createInvocationAttemptBudgetForTest(options = {}, overrides = {}) {
  return createBudget(options, Object.freeze({ ...NODE_IO, ...overrides }))
}
