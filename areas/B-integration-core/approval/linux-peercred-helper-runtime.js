import { createHash, randomBytes } from 'node:crypto'
import { spawn } from 'node:child_process'
import { chmod, lstat, mkdtemp, readFile, readdir, realpath, stat, rm } from 'node:fs/promises'
import { EventEmitter } from 'node:events'
import { join, resolve } from 'node:path'
import { Duplex } from 'node:stream'
import { inspectLinuxHelperExecutable } from './linux-executable-provenance.js'

const HEADER_BYTES = 44
const MAX_PAYLOAD = 16_384
const MAX_OPERATOR_FRAME = 64 * 1024
const MAX_EVENT_BUFFER = 1024 * 1024
const VERSION = 1
const INIT = 1
const STOP = 2
const READY = 16
const OPEN = 17
const DATA = 18
const CLOSE = 19
const STOPPED = 20
const FATAL = 21

function encodeRecord(kind, generation, connectionId, sequence, payload = Buffer.alloc(0)) {
  const header = Buffer.alloc(HEADER_BYTES)
  header.write('PABH', 0, 'ascii')
  header.writeUInt16BE(VERSION, 4)
  header.writeUInt16BE(kind, 6)
  generation.copy(header, 8)
  header.writeBigUInt64BE(BigInt(connectionId), 24)
  header.writeBigUInt64BE(BigInt(sequence), 32)
  header.writeUInt32BE(payload.length, 40)
  return Buffer.concat([header, payload])
}

function parseStatusValue(text, field) {
  const line = text.split('\n').find((item) => item.startsWith(`${field}:`))
  if (!line) throw new Error(`helper ${field} evidence missing`)
  return Number(line.slice(field.length + 1).trim().split(/\s+/)[0])
}

async function verifyChild(child, executableEvidence, descriptorSettleTimeoutMs = 500) {
  const executable = executableEvidence.path
  const root = `/proc/${child.pid}`
  const [exeStat, statusText, runningImage] = await Promise.all([
    stat(`${root}/exe`), readFile(`${root}/status`, 'utf8'), readFile(`${root}/exe`),
  ])
  const runningSha256 = createHash('sha256').update(runningImage).digest('hex')
  const deadline = Date.now() + descriptorSettleTimeoutMs
  let fds
  while (true) {
    const fdNames = await readdir(`${root}/fd`)
    fds = fdNames.map(Number).sort((a, b) => a - b)
    const expected = fds.length === 5 && fds.every((fd, index) => fd === index)
    if (expected) break
    const missing = [0, 1, 2, 3, 4].filter((fd) => !fds.includes(fd))
    if (missing.length > 0 || Date.now() >= deadline) {
      throw new Error(`helper descriptor allowlist mismatch (fds=${fds.join(',')})`)
    }
    // spawn's 'spawn' event can precede completion of ld.so startup. Keep
    // the exact descriptor allowlist and wait only for transient loader FDs.
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 5))
  }
  if (exeStat.dev !== executableEvidence.stat.dev || exeStat.ino !== executableEvidence.stat.ino
    || runningSha256 !== executableEvidence.sha256
    || parseStatusValue(statusText, 'PPid') !== process.pid
    || parseStatusValue(statusText, 'Uid') !== process.geteuid()
    || fds.length !== 5 || fds.some((fd, index) => fd !== index)) {
    throw new Error('peer-credential helper launch provenance check failed')
  }
  const [readPipe, writePipe] = await Promise.all([stat(`${root}/fd/3`), stat(`${root}/fd/4`)])
  if (!readPipe.isSocket() || !writePipe.isSocket()) {
    throw new Error('peer-credential helper expected its two inherited AF_UNIX stream socketpairs')
  }
  if (readPipe.dev === writePipe.dev && readPipe.ino === writePipe.ino) {
    throw new Error('peer-credential helper inherited channels are aliased')
  }
  if (!child.stdio[3] || !child.stdio[4] || typeof child.stdio[3].write !== 'function') {
    throw new Error('peer-credential helper inherited channels are unavailable')
  }
  return Object.freeze({ pid: child.pid, ppid: process.pid, uid: process.geteuid(), executable, dev: exeStat.dev, ino: exeStat.ino,
    executableSha256: runningSha256, trustedArtifact: executableEvidence.trusted })
}

class PeerConnection {
  constructor(id, identity, onClose) {
    this.id = id
    this.identity = Object.freeze(identity)
    this.buffer = Buffer.alloc(0)
    this.closed = false
    this.failure = null
    this.waiters = []
    this.onClose = onClose
  }

  push(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk])
    if (this.buffer.length > MAX_OPERATOR_FRAME + 4) return this.finish(new Error('peer helper connection buffer limit exceeded'))
    this.waiters.splice(0).forEach((resolveWaiter) => resolveWaiter())
  }

  finish(error = null) {
    if (this.closed) return
    this.closed = true
    this.failure = error
    this.waiters.splice(0).forEach((resolveWaiter) => resolveWaiter())
    this.onClose?.(this)
  }

  async readExact(length, { timeoutMs = 5_000, signal } = {}) {
    if (!Number.isInteger(length) || length < 0 || length > MAX_OPERATOR_FRAME + 4) throw new TypeError('invalid helper stream read length')
    const deadline = Date.now() + timeoutMs
    while (this.buffer.length < length) {
      if (this.closed) throw this.failure ?? new Error('peer helper connection closed')
      const remaining = deadline - Date.now()
      if (remaining <= 0) throw Object.assign(new Error('peer helper stream read timed out'), { code: 'APPROVAL_TIMEOUT' })
      await new Promise((resolvePromise, rejectPromise) => {
        let done = false
        const finish = (error) => {
          if (done) return
          done = true
          clearTimeout(timer)
          signal?.removeEventListener('abort', abort)
          const index = this.waiters.indexOf(wake)
          if (index >= 0) this.waiters.splice(index, 1)
          if (error) rejectPromise(error)
          else resolvePromise()
        }
        const wake = () => finish()
        const abort = () => finish(Object.assign(new Error('peer helper stream read cancelled'), { code: 'APPROVAL_CANCELLED' }))
        const timer = setTimeout(() => finish(Object.assign(new Error('peer helper stream read timed out'), { code: 'APPROVAL_TIMEOUT' })), remaining)
        if (signal?.aborted) return abort()
        signal?.addEventListener('abort', abort, { once: true })
        this.waiters.push(wake)
      })
    }
    const result = this.buffer.subarray(0, length)
    this.buffer = this.buffer.subarray(length)
    return result
  }

  async readChunk({ timeoutMs = 30_000, signal } = {}) {
    const deadline = Date.now() + timeoutMs
    while (this.buffer.length === 0) {
      if (this.closed) return null
      const remaining = deadline - Date.now()
      if (remaining <= 0) throw Object.assign(new Error('peer helper stream read timed out'), { code: 'APPROVAL_TIMEOUT' })
      await new Promise((resolvePromise, rejectPromise) => {
        let done = false
        const finish = (error) => {
          if (done) return
          done = true
          clearTimeout(timer)
          signal?.removeEventListener('abort', abort)
          const index = this.waiters.indexOf(wake)
          if (index >= 0) this.waiters.splice(index, 1)
          if (error) rejectPromise(error)
          else resolvePromise()
        }
        const wake = () => finish()
        const abort = () => finish(Object.assign(new Error('peer helper stream read cancelled'), { code: 'APPROVAL_CANCELLED' }))
        const timer = setTimeout(() => finish(Object.assign(new Error('peer helper stream read timed out'), { code: 'APPROVAL_TIMEOUT' })), remaining)
        if (signal?.aborted) return abort()
        signal?.addEventListener('abort', abort, { once: true })
        this.waiters.push(wake)
      })
    }
    const result = this.buffer
    this.buffer = Buffer.alloc(0)
    return result
  }

  async readFrame({ maxFrameBytes = 64 * 1024, timeoutMs = 5_000, signal } = {}) {
    const header = await this.readExact(4, { timeoutMs, signal })
    const length = header.readUInt32BE(0)
    if (length < 1 || length > maxFrameBytes) throw new Error('peer protocol frame length is invalid')
    const body = await this.readExact(length, { timeoutMs, signal })
    return JSON.parse(body.toString('utf8'))
  }
}

/**
 * Launch one bounded AF_UNIX SO_PEERCRED acceptor. The child is launched
 * directly with only its two control/event channels inherited; OPEN metadata
 * comes from the helper's getsockopt(SO_PEERCRED), never from peer payload.
 */
export async function startLinuxPeerCredentialEndpoint({
  helperExecutable, runtimeBaseDirectory, trustedArtifact, socketAccessPolicy, startupTimeoutMs = 5_000,
} = {}) {
  if (process.platform !== 'linux' || typeof helperExecutable !== 'string' || typeof runtimeBaseDirectory !== 'string'
    || !Number.isInteger(startupTimeoutMs) || startupTimeoutMs < 1 || startupTimeoutMs > 15_000) {
    throw new TypeError('Linux helper executable and private runtime base are required.')
  }
  const executableEvidence = await inspectLinuxHelperExecutable(helperExecutable, trustedArtifact)
  const executable = executableEvidence.path
  const runtimeBase = resolve(runtimeBaseDirectory)
  const runtimeBaseStat = await lstat(runtimeBase)
  const sharedGid = socketAccessPolicy?.groupGid
  const sharedMode = socketAccessPolicy !== undefined
    && socketAccessPolicy && typeof socketAccessPolicy === 'object' && !Array.isArray(socketAccessPolicy)
    && Reflect.ownKeys(socketAccessPolicy).length === 1 && Number.isInteger(sharedGid) && sharedGid >= 0
  if (socketAccessPolicy !== undefined && !sharedMode) throw new TypeError('Shared socket access requires one explicit group GID.')
  const baseModeValid = sharedMode
    ? runtimeBaseStat.gid === sharedGid && (runtimeBaseStat.mode & 0o7777) === 0o2710
      && await realpath(runtimeBase) === runtimeBase
    : (runtimeBaseStat.mode & 0o077) === 0
  if (!runtimeBaseStat.isDirectory() || runtimeBaseStat.isSymbolicLink()
    || runtimeBaseStat.uid !== process.geteuid() || !baseModeValid) {
    throw new Error('peer-credential helper runtime base is not a private caller-owned directory')
  }
  const runtimeDirectory = await mkdtemp(join(runtimeBase, 'pab-peer-'))
  try { await chmod(runtimeDirectory, sharedMode ? 0o2710 : 0o700) }
  catch (error) { await rm(runtimeDirectory, { recursive: true, force: true }).catch(() => {}); throw error }
  const runtimeDirectoryStat = await lstat(runtimeDirectory)
  if (runtimeDirectoryStat.uid !== process.geteuid()
    || (sharedMode
      ? runtimeDirectoryStat.gid !== sharedGid || (runtimeDirectoryStat.mode & 0o7777) !== 0o2710
      : (runtimeDirectoryStat.mode & 0o077) !== 0)) {
    await rm(runtimeDirectory, { recursive: true, force: true })
    throw new Error('peer-credential helper runtime directory ownership or mode invalid')
  }
  const socketPath = join(runtimeDirectory, 'p.sock')
  if (Buffer.byteLength(socketPath) > 100) {
    await rm(runtimeDirectory, { recursive: true, force: true })
    throw new Error('peer-credential helper socket path is too long')
  }
  const generation = randomBytes(16)
  if (generation.every((byte) => byte === 0)) generation[0] = 1
  const childArgs = sharedMode ? [socketPath, '--shared-group', String(sharedGid)] : [socketPath]
  const child = spawn(executable, childArgs, {
    shell: false,
    windowsHide: true,
    stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'],
  })
  const control = child.stdio[3]
  const events = child.stdio[4]
  let eventSequence = 0
  let buffer = Buffer.alloc(0)
  let ready = false
  let stopped = false
  let stopPromise
  let failure = null
  let stderrText = ''
  const queue = []
  const eventWaiters = []
  const connections = new Map()
  const seenIds = new Set()

  const fail = (error) => {
    if (failure) return
    failure = error
    for (const connection of connections.values()) connection.finish(error)
    eventWaiters.splice(0).forEach(({ reject }) => reject(error))
  }
  const publish = (event) => {
    const index = eventWaiters.findIndex((waiter) => waiter.predicate(event))
    if (index >= 0) eventWaiters.splice(index, 1)[0].resolve(event)
    else queue.push(event)
  }
  const acceptEvent = (event) => {
    const { kind, connectionId, payload } = event
    if (!ready) {
      if (kind !== READY || event.sequence !== 1 || connectionId !== 0 || payload.length !== 0) throw new Error('peer helper READY event invalid')
      ready = true
      publish(event)
      return
    }
    if (kind === OPEN) {
      if (connectionId === 0 || seenIds.has(connectionId) || payload.length !== 12) throw new Error('peer helper OPEN event invalid')
      seenIds.add(connectionId)
      const identity = { pid: payload.readUInt32BE(0), uid: payload.readUInt32BE(4), gid: payload.readUInt32BE(8) }
      if (identity.pid < 1) throw new Error('kernel peer PID invalid')
      const connection = new PeerConnection(connectionId, identity, (closed) => connections.delete(closed.id))
      connections.set(connectionId, connection)
      publish({ ...event, connection })
      return
    }
    if (kind === DATA) {
      const connection = connections.get(connectionId)
      if (!connection || payload.length < 1 || payload.length > MAX_PAYLOAD) throw new Error('peer helper DATA event invalid')
      connection.push(payload)
      return
    }
    if (kind === CLOSE) {
      const connection = connections.get(connectionId)
      if (!connection || payload.length !== 4) throw new Error('peer helper CLOSE event invalid')
      connection.finish()
      return
    }
    if (kind === STOPPED && connectionId === 0 && connections.size === 0) { stopped = true; publish(event); return }
    if (kind === FATAL) throw new Error(`peer helper fatal event (${payload.length === 4 ? payload.readUInt32BE(0) : 'malformed'})`)
    throw new Error('unexpected peer helper event')
  }
  const processRecords = () => {
    while (buffer.length >= HEADER_BYTES) {
      if (buffer.toString('ascii', 0, 4) !== 'PABH' || buffer.readUInt16BE(4) !== VERSION
        || !buffer.subarray(8, 24).equals(generation)) throw new Error('peer helper record header invalid')
      const kind = buffer.readUInt16BE(6)
      const connectionIdBig = buffer.readBigUInt64BE(24)
      const sequenceBig = buffer.readBigUInt64BE(32)
      const payloadLength = buffer.readUInt32BE(40)
      if (connectionIdBig > BigInt(Number.MAX_SAFE_INTEGER) || sequenceBig > BigInt(Number.MAX_SAFE_INTEGER)
        || payloadLength > MAX_PAYLOAD) throw new Error('peer helper record bounds invalid')
      if (sequenceBig !== BigInt(eventSequence + 1)) throw new Error('peer helper event sequence invalid')
      if (buffer.length < HEADER_BYTES + payloadLength) return
      const event = {
        kind,
        connectionId: Number(connectionIdBig),
        sequence: Number(sequenceBig),
        payload: Buffer.from(buffer.subarray(HEADER_BYTES, HEADER_BYTES + payloadLength)),
      }
      buffer = buffer.subarray(HEADER_BYTES + payloadLength)
      eventSequence = event.sequence
      acceptEvent(event)
    }
  }
  events.on('data', (chunk) => {
    if (failure) return
    buffer = Buffer.concat([buffer, chunk])
    if (buffer.length > MAX_EVENT_BUFFER) return fail(new Error('peer helper event buffer limit exceeded'))
    try { processRecords() } catch (error) { fail(error) }
  })
  child.stderr?.setEncoding('utf8')
  child.stderr?.on('data', (chunk) => { stderrText += chunk.slice(0, 2048 - stderrText.length) })
  events.once('error', (error) => fail(error))
  child.once('error', (error) => fail(error))
  child.once('exit', (code, signal) => {
    if (!stopped) fail(new Error(`peer helper exited unexpectedly (code=${code}, signal=${signal})`))
  })

  const waitEvent = (predicate, timeoutMs, signal) => {
    const found = queue.findIndex(predicate)
    if (found >= 0) return Promise.resolve(queue.splice(found, 1)[0])
    if (failure) return Promise.reject(failure)
    return new Promise((resolvePromise, rejectPromise) => {
      let done = false
      const finish = (error, event) => {
        if (done) return
        done = true
        clearTimeout(timer)
        signal?.removeEventListener('abort', abort)
        const index = eventWaiters.indexOf(waiter)
        if (index >= 0) eventWaiters.splice(index, 1)
        if (error) rejectPromise(error)
        else resolvePromise(event)
      }
      const waiter = {
        predicate,
        resolve: (event) => finish(null, event),
        reject: (error) => finish(error),
      }
      const abort = () => finish(Object.assign(new Error('peer helper event wait cancelled'), { code: 'APPROVAL_CANCELLED' }))
      const timer = setTimeout(() => finish(Object.assign(new Error('peer helper event wait timed out'), { code: 'APPROVAL_TIMEOUT' })), timeoutMs)
      if (signal?.aborted) return abort()
      signal?.addEventListener('abort', abort, { once: true })
      eventWaiters.push(waiter)
    })
  }

  try {
    await new Promise((resolvePromise, rejectPromise) => {
      const timer = setTimeout(() => rejectPromise(new Error('peer helper process startup timed out')), startupTimeoutMs)
      child.once('spawn', () => { clearTimeout(timer); resolvePromise() })
      child.once('error', (error) => { clearTimeout(timer); rejectPromise(error) })
    })
    const provenance = await verifyChild(child, executableEvidence)
    control.write(encodeRecord(INIT, generation, 0, 1))
    await waitEvent((event) => event.kind === READY, startupTimeoutMs)
    const socketStat = await lstat(socketPath)
    if (!socketStat.isSocket() || socketStat.uid !== process.geteuid()
      || (sharedMode
        ? socketStat.gid !== sharedGid || (socketStat.mode & 0o777) !== 0o660
        : (socketStat.mode & 0o077) !== 0)) {
      throw new Error('peer helper listener ownership or mode invalid')
    }
    return Object.freeze({
      socketPath,
      runtimeDirectory,
      provenance,
      waitForConnection({ timeoutMs = 5_000, signal } = {}) {
        return waitEvent((event) => event.kind === OPEN, timeoutMs, signal).then((event) => event.connection)
      },
      stop({ timeoutMs = 2_000 } = {}) {
        if (stopPromise) return stopPromise
        stopPromise = (async () => {
          try {
            if (!stopped && child.exitCode === null && child.signalCode === null) {
              try {
                control.write(encodeRecord(STOP, generation, 0, 2))
                await waitEvent((event) => event.kind === STOPPED, timeoutMs)
              } catch {}
            }
            if (child.exitCode === null && child.signalCode === null) {
              await Promise.race([
                new Promise((resolvePromise) => child.once('close', resolvePromise)),
                new Promise((resolvePromise) => setTimeout(resolvePromise, timeoutMs)),
              ])
            }
            if (child.exitCode === null && child.signalCode === null) {
              child.kill('SIGTERM')
              await Promise.race([
                new Promise((resolvePromise) => child.once('close', resolvePromise)),
                new Promise((resolvePromise) => setTimeout(resolvePromise, 500)),
              ])
            }
            if (child.exitCode === null && child.signalCode === null) {
              child.kill('SIGKILL')
              await new Promise((resolvePromise) => child.once('close', resolvePromise))
            }
          } finally {
          control.destroy()
          events.destroy()
          await rm(runtimeDirectory, { recursive: true, force: true })
          }
        })()
        return stopPromise
      },
      get failure() { return failure },
    })
  } catch (error) {
    if (child.exitCode === null && child.signalCode === null) {
      try { child.kill('SIGTERM') } catch {}
      await Promise.race([
        new Promise((resolvePromise) => child.once('close', resolvePromise)),
        new Promise((resolvePromise) => setTimeout(resolvePromise, 1_000)),
      ])
    }
    if (child.exitCode === null && child.signalCode === null) {
      try { child.kill('SIGKILL') } catch {}
      await new Promise((resolvePromise) => child.once('close', resolvePromise))
    }
    await rm(runtimeDirectory, { recursive: true, force: true }).catch(() => {})
    throw new Error(`${error.message}; helper diagnostic: ${stderrText.slice(0, 2048)}`)
  }
}
