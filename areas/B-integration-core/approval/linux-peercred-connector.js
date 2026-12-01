import { randomBytes } from 'node:crypto'
import { lstat } from 'node:fs/promises'
import { isAbsolute } from 'node:path'
import { createConnection } from 'node:net'
import { Duplex } from 'node:stream'
import { startLinuxPeerCredentialEndpoint } from './linux-peercred-helper-runtime.js'
import { matchesLinuxPeerIdentity } from './linux-peer-identity-policy.js'

const MAX_FRAME_BYTES = 64 * 1024
const VERSION = 1

function encodeFrame(value) {
  const body = Buffer.from(JSON.stringify(value), 'utf8')
  if (body.length < 1 || body.length > MAX_FRAME_BYTES) throw new Error('peer handshake frame exceeds its limit')
  const header = Buffer.allocUnsafe(4)
  header.writeUInt32BE(body.length)
  return Buffer.concat([header, body])
}

function writeBounded(socket, bytes, { timeoutMs, signal }) {
  return new Promise((resolve, reject) => {
    let settled = false
    const finish = (error) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      signal?.removeEventListener('abort', abort)
      socket.removeListener('error', onError)
      error ? reject(error) : resolve()
    }
    const abort = () => finish(Object.assign(new Error('peer connector cancelled'), { code: 'APPROVAL_CANCELLED' }))
    const onError = () => finish(Object.assign(new Error('peer connector write failed'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' }))
    const timer = setTimeout(() => finish(Object.assign(new Error('peer connector write timed out'), { code: 'APPROVAL_TIMEOUT' })), timeoutMs)
    if (signal?.aborted) return abort()
    signal?.addEventListener('abort', abort, { once: true })
    socket.once('error', onError)
    socket.write(bytes, (error) => error ? finish(Object.assign(new Error('peer connector write failed'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' })) : finish())
  })
}

function connectUnix(socketPath, { timeoutMs, signal }) {
  return new Promise((resolve, reject) => {
    const socket = createConnection({ path: socketPath })
    let settled = false
    const finish = (error) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      signal?.removeEventListener('abort', abort)
      socket.removeListener('connect', onConnect)
      socket.removeListener('error', onError)
      if (error) { socket.destroy(); reject(error) } else resolve(socket)
    }
    const abort = () => finish(Object.assign(new Error('peer connector cancelled'), { code: 'APPROVAL_CANCELLED' }))
    const onConnect = () => finish()
    const onError = () => finish(Object.assign(new Error('operator companion connection failed'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' }))
    const timer = setTimeout(() => finish(Object.assign(new Error('operator companion connection timed out'), { code: 'APPROVAL_TIMEOUT' })), timeoutMs)
    if (signal?.aborted) return abort()
    signal?.addEventListener('abort', abort, { once: true })
    socket.once('connect', onConnect)
    socket.once('error', onError)
  })
}

/**
 * Mutual peer authentication over two helper-accepted AF_UNIX connections.
 * Area B's initial connection carries only a random nonce and callback path.
 * The companion verifies Area B's SO_PEERCRED before connecting back. Area B
 * verifies the companion's SO_PEERCRED on its own helper before sending the
 * operation challenge. The callback nonce binds the two connections.
 */
export function createLinuxPeerCredentialConnector({
  helperExecutable,
  runtimeBaseDirectory,
  trustedArtifact,
  expectedCompanion,
  socketAccessPolicy,
} = {}) {
  const sharedGid = socketAccessPolicy?.groupGid
  const sharedMode = socketAccessPolicy !== undefined
    && socketAccessPolicy && typeof socketAccessPolicy === 'object' && !Array.isArray(socketAccessPolicy)
    && Reflect.ownKeys(socketAccessPolicy).length === 1 && Number.isInteger(sharedGid) && sharedGid >= 0
  if (typeof helperExecutable !== 'string' || !isAbsolute(helperExecutable)
    || typeof runtimeBaseDirectory !== 'string' || !isAbsolute(runtimeBaseDirectory)
    || !expectedCompanion || !Number.isInteger(expectedCompanion.uid) || expectedCompanion.uid < 0
    || !Number.isInteger(expectedCompanion.gid) || expectedCompanion.gid < 0
    || !Number.isInteger(expectedCompanion.pid) || expectedCompanion.pid < 1
    || (socketAccessPolicy !== undefined && !sharedMode)) {
    throw new TypeError('A helper executable, private runtime base, and exact companion UID/GID/PID identity are required.')
  }
  return async function connectAuthenticated({ socketPath, signal, timeoutMs }) {
    let endpoint
    let requestSocket
    let callback
    let proxy
    try {
      endpoint = await startLinuxPeerCredentialEndpoint({ helperExecutable, runtimeBaseDirectory, trustedArtifact, socketAccessPolicy })
      const pathStat = await lstat(socketPath).catch(() => null)
      if (!pathStat?.isSocket() || pathStat.uid !== expectedCompanion.uid
        || (sharedMode
          ? pathStat.gid !== sharedGid || (pathStat.mode & 0o777) !== 0o660
          : (pathStat.mode & 0o077) !== 0)) {
        throw Object.assign(new Error('operator companion socket is unavailable'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' })
      }
      requestSocket = await connectUnix(socketPath, { timeoutMs, signal })
      const nonce = randomBytes(32).toString('hex')
      await writeBounded(requestSocket, encodeFrame({ version: VERSION, type: 'area_b_hello', nonce, callback_socket_path: endpoint.socketPath }), { timeoutMs, signal })
      callback = await endpoint.waitForConnection({ timeoutMs, signal })
      if (!matchesLinuxPeerIdentity(callback.identity, expectedCompanion)) {
        throw Object.assign(new Error('operator companion kernel identity did not match policy'), { code: 'APPROVAL_PEER_UNVERIFIED' })
      }
      const greeting = await callback.readFrame({ maxFrameBytes: 1024, timeoutMs, signal })
      if (!greeting || Reflect.ownKeys(greeting).length !== 3 || greeting.version !== VERSION
        || greeting.type !== 'companion_hello' || greeting.nonce !== nonce) {
        throw Object.assign(new Error('operator companion did not bind the callback to the request nonce'), { code: 'APPROVAL_PEER_UNVERIFIED' })
      }

      let pumping = false
      let canPush = true
      let resumePush
      let cleanupPromise
      const cleanup = () => {
        if (cleanupPromise) return cleanupPromise
        requestSocket.destroy()
        cleanupPromise = endpoint.stop().catch(() => {})
        return cleanupPromise
      }
      proxy = new Duplex({
        read() { canPush = true; resumePush?.(); resumePush = null },
        write(chunk, _encoding, done) {
          if (requestSocket.destroyed) return done(Object.assign(new Error('operator request connection closed'), { code: 'APPROVAL_CHANNEL_UNAVAILABLE' }))
          requestSocket.write(chunk, done)
        },
        final(done) { requestSocket.end(done) },
        destroy(error, done) {
          void cleanup().then(() => done(error))
        },
      })
      const pump = async () => {
        if (pumping) return
        pumping = true
        try {
          while (!proxy.destroyed) {
            const chunk = await callback.readChunk({ timeoutMs, signal })
            if (chunk === null) { proxy.push(null); return }
            canPush = proxy.push(chunk)
            if (!canPush) await new Promise((resolve) => { resumePush = resolve })
          }
        } catch (error) {
          if (!proxy.destroyed) proxy.destroy(error)
        } finally { pumping = false }
      }
      void pump()
      requestSocket.once('error', (error) => { if (!proxy.destroyed) proxy.destroy(error) })
      return Object.freeze({ socket: proxy, peerIdentity: callback.identity, close: cleanup })
    } catch (error) {
      requestSocket?.destroy()
      await endpoint?.stop().catch(() => {})
      throw error
    }
  }
}
