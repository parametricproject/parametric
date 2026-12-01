import { randomUUID } from 'node:crypto'
import {
  closeSync, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync,
  renameSync, unlinkSync, writeSync,
} from 'node:fs'
import { join, resolve } from 'node:path'
import { CAD_SESSION_CAPABILITIES, CAD_SESSION_MAX_ATTEMPTS, canonicalCadJson, createMountingPlateWorkflow, digestCadWorkflow } from './cad-session-policy.js'

const STATE_VERSION = 1

export function validCadSessionState(state) {
  if (!state || state.version !== STATE_VERSION || !state.sessions || typeof state.sessions !== 'object'
    || Array.isArray(state.sessions) || Object.getPrototypeOf(state.sessions) !== Object.prototype) return false
  for (const [sessionId, session] of Object.entries(state.sessions)) {
    if (!/^[0-9a-f-]{36}$/i.test(sessionId) || !session || typeof session !== 'object' || Array.isArray(session)) return false
    const expectedKeys = ['session_id', 'core_node_id', 'status', 'created_at', 'expires_at', 'workflow_digest', 'workflow', 'max_attempts', 'attempts', 'next_step', 'request_ids', 'in_flight', 'approval', ...(session.cancel_reason ? ['cancel_reason'] : [])]
    if (Reflect.ownKeys(session).length !== expectedKeys.length || Reflect.ownKeys(session).some((key) => !expectedKeys.includes(key))) return false
    if (session.session_id !== sessionId || typeof session.core_node_id !== 'string' || session.core_node_id.length < 1
      || !['active', 'completed', 'cancelled'].includes(session.status)
      || !Number.isInteger(session.max_attempts) || session.max_attempts !== CAD_SESSION_MAX_ATTEMPTS
      || !Number.isInteger(session.attempts) || session.attempts < 0 || session.attempts > session.max_attempts
      || !Number.isInteger(session.next_step) || session.next_step < 0 || session.next_step > CAD_SESSION_CAPABILITIES.length
      || !Array.isArray(session.request_ids) || session.request_ids.length > session.max_attempts
      || new Set(session.request_ids).size !== session.request_ids.length
      || !session.request_ids.every((id) => typeof id === 'string' && id.length > 0 && id.length <= 128)
      || typeof session.workflow_digest !== 'string' || !/^[a-f0-9]{64}$/.test(session.workflow_digest)) return false
    const createdMs = Date.parse(session.created_at)
    const expiresMs = Date.parse(session.expires_at)
    if (!Number.isFinite(createdMs) || !Number.isFinite(expiresMs) || expiresMs <= createdMs) return false
    if (!Array.isArray(session.workflow) || session.workflow.length !== CAD_SESSION_CAPABILITIES.length) return false
    const destination = session.workflow.at(-1)?.arguments?.output_destination
    if (typeof destination !== 'string') return false
    try {
      const expectedWorkflow = createMountingPlateWorkflow({ outputDestination: destination })
      if (canonicalCadJson(session.workflow) !== canonicalCadJson(expectedWorkflow)
        || digestCadWorkflow(session.workflow) !== session.workflow_digest) return false
    } catch { return false }
    if (!session.approval || typeof session.approval !== 'object'
      || session.approval.workflow_digest !== session.workflow_digest
      || typeof session.approval.request_id !== 'string'
      || !Number.isFinite(Date.parse(session.approval.decided_at))) return false
    if (session.in_flight !== null && (!session.in_flight || typeof session.in_flight !== 'object'
      || typeof session.in_flight.request_id !== 'string'
      || session.in_flight.step !== session.next_step
      || !session.request_ids.includes(session.in_flight.request_id))) return false
    if (session.status === 'active' && Boolean(session.cancel_reason)) return false
    if (session.status === 'completed' && (session.next_step !== CAD_SESSION_CAPABILITIES.length || session.in_flight !== null)) return false
    if (session.status === 'cancelled' && (typeof session.cancel_reason !== 'string' || session.cancel_reason.length === 0)) return false
  }
  return true
}

function assertPrivateDirectory(directory) {
  const parts = directory.split('/').filter(Boolean)
  let current = '/'
  for (const part of parts) {
    current = join(current, part)
    const component = lstatSync(current)
    if (component.isSymbolicLink() || !component.isDirectory()) throw new Error('CAD_SESSION_DIRECTORY_UNSAFE')
  }
  const stat = lstatSync(directory)
  if (!stat.isDirectory() || stat.isSymbolicLink()
    || (typeof process.getuid === 'function' && stat.uid !== process.getuid())
    || (stat.mode & 0o077) !== 0) throw new Error('CAD_SESSION_DIRECTORY_UNSAFE')
}

function encodeState(state) {
  return Buffer.from(JSON.stringify(state), 'utf8')
}

function writeAll(fd, data) {
  let offset = 0
  while (offset < data.length) offset += writeSync(fd, data, offset, data.length - offset)
}

export function createCadSessionStateStore({ stateDirectory } = {}) {
  if (typeof stateDirectory !== 'string' || !stateDirectory.startsWith('/')) throw new TypeError('An absolute CAD session state directory is required.')
  const directory = resolve(stateDirectory)
  mkdirSync(directory, { recursive: true, mode: 0o700 })
  assertPrivateDirectory(directory)
  const statePath = join(directory, 'cad-sessions.json')
  const lockPath = join(directory, 'cad-sessions.lock')
  const brokerLeasePath = join(directory, 'cad-sessions.broker.lock')

  function acquireBrokerLease() {
    let fd
    try {
      fd = openSync(brokerLeasePath, 'wx', 0o600)
      writeAll(fd, Buffer.from(`${process.pid}\n`, 'utf8'))
      fsyncSync(fd)
      // Keep the inode open so offline inspection can positively identify a live broker.
      return () => {
        if (fd === undefined) return
        try {
          const owned = fstatSync(fd,{bigint:true})
          const current = lstatSync(brokerLeasePath,{bigint:true,throwIfNoEntry:false})
          if (current?.dev === owned.dev && current.ino === owned.ino) unlinkSync(brokerLeasePath)
        } finally { closeSync(fd); fd = undefined }
      }
    } catch (error) {
      if (fd !== undefined) closeSync(fd)
      if (error?.code === 'EEXIST') throw new Error('CAD_SESSION_BROKER_ALREADY_RUNNING_OR_STALE')
      throw error
    }
  }

  function acquireLock() {
    let fd
    try {
      fd = openSync(lockPath, 'wx', 0o600)
      writeAll(fd, Buffer.from(`${process.pid}\n`, 'utf8'))
      fsyncSync(fd)
      return fd
    } catch (error) {
      if (fd !== undefined) closeSync(fd)
      if (error?.code === 'EEXIST') throw new Error('CAD_SESSION_STATE_BUSY')
      throw error
    }
  }

  function readState() {
    let stat
    try { stat = lstatSync(statePath) } catch (error) {
      if (error?.code !== 'ENOENT') throw error
      const initial = { version: STATE_VERSION, sessions: {} }
      let fd
      try {
        fd = openSync(statePath, 'wx', 0o600)
        writeAll(fd, encodeState(initial))
        fsyncSync(fd)
      } catch (createError) {
        if (createError?.code !== 'EEXIST') throw createError
      } finally {
        if (fd !== undefined) closeSync(fd)
      }
      stat = lstatSync(statePath)
    }
    if (!stat.isFile() || stat.isSymbolicLink()
      || (typeof process.getuid === 'function' && stat.uid !== process.getuid())
      || (stat.mode & 0o077) !== 0) throw new Error('CAD_SESSION_STATE_UNSAFE')
    let state
    try { state = JSON.parse(readFileSync(statePath, 'utf8')) } catch { throw new Error('CAD_SESSION_STATE_CORRUPT') }
    if (!validCadSessionState(state)) {
      throw new Error('CAD_SESSION_STATE_CORRUPT')
    }
    return state
  }

  function writeState(state) {
    const temporaryPath = join(directory, `.cad-sessions-${randomUUID()}.tmp`)
    let fd
    try {
      fd = openSync(temporaryPath, 'wx', 0o600)
      writeAll(fd, encodeState(state))
      fsyncSync(fd)
      closeSync(fd)
      fd = undefined
      renameSync(temporaryPath, statePath)
      const dirFd = openSync(directory, 'r')
      try { fsyncSync(dirFd) } finally { closeSync(dirFd) }
    } catch (error) {
      if (fd !== undefined) closeSync(fd)
      try { unlinkSync(temporaryPath) } catch {}
      throw error
    }
  }

  function transact(mutator) {
    const lockFd = acquireLock()
    try {
      const state = readState()
      const result = mutator(state)
      writeState(state)
      return result
    } finally {
      closeSync(lockFd)
      try { unlinkSync(lockPath) } catch {}
    }
  }

  function inspect() {
    const lockFd = acquireLock()
    try { return structuredClone(readState()) } finally {
      closeSync(lockFd)
      try { unlinkSync(lockPath) } catch {}
    }
  }

  return Object.freeze({ statePath, transact, inspect, acquireBrokerLease })
}
