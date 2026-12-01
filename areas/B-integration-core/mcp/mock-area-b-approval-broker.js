import { mkdirSync, lstatSync } from 'node:fs'
import { open } from 'node:fs/promises'
import { join, resolve } from 'node:path'
import { isatty } from 'node:tty'
import { createLocalApprovalBrokerServer } from '../approval/local-approval-broker.js'

const CORE_NODE_ID_ENV = 'PARAMETRIC_CORE_NODE_ID'

function trustedRuntimeDirectory() {
  const xdgRuntime = process.env.XDG_RUNTIME_DIR
  if (typeof xdgRuntime !== 'string' || !xdgRuntime.startsWith('/')) throw new Error('APPROVAL_RUNTIME_UNAVAILABLE')
  const parent = resolve(xdgRuntime)
  const parentStat = lstatSync(parent)
  if (!parentStat.isDirectory()
    || parentStat.isSymbolicLink()
    || (typeof process.getuid === 'function' && parentStat.uid !== process.getuid())
    || (parentStat.mode & 0o077) !== 0) throw new Error('APPROVAL_RUNTIME_UNSAFE')
  const directory = join(parent, 'parametric-area-b-approval')
  try { mkdirSync(directory, { mode: 0o700 }) } catch (error) { if (error?.code !== 'EEXIST') throw error }
  const stat = lstatSync(directory)
  if (!stat.isDirectory()
    || stat.isSymbolicLink()
    || (typeof process.getuid === 'function' && stat.uid !== process.getuid())
    || (stat.mode & 0o077) !== 0) throw new Error('APPROVAL_RUNTIME_UNSAFE')
  return directory
}

async function verifyControllingTerminal() {
  let handle
  try {
    handle = await open('/dev/tty', 'r+')
    if (!isatty(handle.fd)) throw new Error('APPROVAL_TTY_UNAVAILABLE')
  } finally {
    await handle?.close()
  }
}

let broker
try {
  await verifyControllingTerminal()
  const coreNodeId = process.env[CORE_NODE_ID_ENV]
  if (typeof coreNodeId !== 'string' || coreNodeId.length < 1 || coreNodeId.length > 256) {
    throw new Error('APPROVAL_CORE_NODE_ID_UNAVAILABLE')
  }
  const runtimeDirectory = trustedRuntimeDirectory()
  broker = await createLocalApprovalBrokerServer({ runtimeDirectory, coreNodeId, approvalTimeoutMs: 30_000 })
  process.stderr.write('Area B mock approval broker ready on its private local socket.\n')
  let stopping = false
  const stop = async () => {
    if (stopping) return
    stopping = true
    try {
      await broker.close()
      process.stderr.write('Area B mock approval broker stopped.\n')
    } catch {
      process.stderr.write('Area B mock approval broker cleanup failed.\n')
      process.exitCode = 1
    }
  }
  process.once('SIGINT', () => { void stop() })
  process.once('SIGTERM', () => { void stop() })
} catch {
  await broker?.close().catch(() => {})
  process.stderr.write('Area B mock approval broker could not start.\n')
  process.exitCode = 1
}
