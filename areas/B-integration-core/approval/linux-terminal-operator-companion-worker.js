import { startLinuxTerminalOperatorCompanion } from './linux-terminal-operator-companion.js'

async function main() {
  let options
  try { options = JSON.parse(process.argv[2]) } catch { process.exitCode = 2; return }
  const displayContext = (challenge) => {
    const key = JSON.stringify([challenge.module_id, challenge.capability_id])
    const value = options.displayMetadata?.[key]
    return value && typeof value === 'object' ? value : {}
  }
  const companion = await startLinuxTerminalOperatorCompanion({ ...options, displayContext })
  process.stdout.write(`${JSON.stringify({
    type: 'parametric-terminal-companion-ready',
    pid: process.pid,
    socketPath: companion.socketPath,
  })}\n`)
  const stop = async () => {
    process.removeListener('SIGINT', stop)
    process.removeListener('SIGTERM', stop)
    await companion.close()
  }
  process.once('SIGINT', stop)
  process.once('SIGTERM', stop)
}

main().catch((error) => {
  process.stderr.write(`Terminal companion stopped: ${error?.code ?? 'START_FAILED'}\n`)
  process.exitCode = 1
})
