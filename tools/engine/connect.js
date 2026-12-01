// Configure a compatible MCP client to launch this stdio connector.
import { connect } from 'node:net'
import { join } from 'node:path'
import { lstatSync, realpathSync, readFileSync, existsSync } from 'node:fs'
import {assertCurrentComponent,engineRoot,checkEndpoint} from './component-gate.js'
import {homedir} from 'node:os'
const instance=join(process.env.XDG_STATE_HOME || join(homedir(),'.local/state'),'parametric-platform/portable-engine')
assertCurrentComponent(instance,engineRoot)
const directory = join(process.env.XDG_RUNTIME_DIR ?? '', 'parametric-engine')
const path = join(directory, 'northbound.sock')
for (const name of [directory,path]) {
  const stat = lstatSync(name)
  if (realpathSync(name) !== name || stat.uid !== process.getuid() || (stat.mode & 0o077)
    || !(name === path ? stat.isSocket() : stat.isDirectory())) throw Error('Unsafe local Engine endpoint')
}
checkEndpoint(instance,path)
const socket = connect(path)
socket.on('error', error => { console.error(error.message); process.exitCode = 1 })
await new Promise((resolve,reject)=>{socket.once('connect',resolve);socket.once('error',reject)})
checkEndpoint(instance,path)
const credential = join(directory,'invoke.key')
if (existsSync(credential)) {
  const info = lstatSync(credential)
  if (!info.isFile() || info.uid !== process.getuid() || info.mode & 0o077 || info.size !== 32) throw Error('Invalid invocation credential')
  socket.write(readFileSync(credential))
}
process.stdin.pipe(socket).pipe(process.stdout)
socket.on('close', () => process.stdin.destroy())
