import {executionFloor} from '../../areas/B-integration-core/execution/provenance-floor.js'
import { randomUUID } from 'node:crypto'
import { closeSync, constants, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync, realpathSync, renameSync, rmdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { homedir } from 'node:os'

export function instanceDirectory({create = true} = {}) {
  const path = join(process.env.XDG_STATE_HOME || join(homedir(),'.local','state'),'parametric-platform','portable-engine')
  if (!create && !lstatSync(path,{throwIfNoEntry:false})) return path
  if (create) mkdirSync(path,{recursive:true,mode:0o700})
  const stat = lstatSync(path)
  if (realpathSync(path) !== path || !stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o077)) throw Error('Unsafe portable state directory')
  return path
}

export function ownInstance(path, {requireExisting = false} = {}) {
  const lock = join(path,'owner.lock')
  mkdirSync(lock,{mode:0o700}) // Fail closed after an interrupted owner; never steal a lock.
  try {
    const marker = join(path,'instance.json')
    if (!existsSync(marker)) {
      if (requireExisting) throw Error('Established installation identity required')
      if (readdirSync(path).length !== 1) throw Error('Established state missing installation identity')
      writeFileSync(marker,JSON.stringify({version:1,id:randomUUID()}),{flag:'wx',mode:0o600,flush:true})
    }
    const stat = lstatSync(marker)
    if (!stat.isFile() || stat.uid !== process.getuid() || stat.mode & 0o077) throw Error('Unsafe installation identity')
    const instance = JSON.parse(readFileSync(marker,'utf8'))
    if (instance.version !== 1 || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(instance.id)) throw Error('Invalid installation identity')
    if (requireExisting) {
      const fd = openSync(lock,constants.O_DIRECTORY | constants.O_NOFOLLOW)
      const owned = fstatSync(fd,{bigint:true})
      const assertOwned = () => {
        const current = lstatSync(lock,{bigint:true})
        if (current.ino !== owned.ino || current.dev !== owned.dev) throw Error('Offline Engine ownership changed. Inspect before restart.')
      }
      return {id:instance.id,assertOwned,close(){
        try { assertOwned(); rmdirSync(lock) } finally { closeSync(fd) }
      }}
    }
    return { id:instance.id, close:()=>rmdirSync(lock) }
  } catch (error) { rmdirSync(lock);throw error }
}

// A previous execution installation with a missing store requires operator
// recovery. The existing installation marker records the initial enrollment.
export function executionDirectories(directory, id) {
  const marker = join(directory,'instance.json')
  const instance = JSON.parse(readFileSync(marker,'utf8'))
  executionFloor(directory)
  if (instance.id !== id) throw Error('Execution installation identity mismatch')
  const stateDirectory = join(directory,'sessions')
  const invocationStateDirectory = join(directory,'invocations')
  for (const path of [stateDirectory,invocationStateDirectory]) {
    if (instance.executionStorage === undefined) mkdirSync(path,{mode:0o700})
    else if (instance.executionStorage !== instance.version) throw Error('Unsupported execution storage version')
    const stat = lstatSync(path)
    if (!stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o077)) throw Error('Unsafe execution storage')
  }
  if (instance.executionStorage === undefined) {
    const temporary = join(directory,'.enroll-'+randomUUID())
    writeFileSync(temporary,JSON.stringify({...instance,executionStorage:instance.version}),{flag:'wx',mode:0o600,flush:true})
    renameSync(temporary,marker)
  }
  return {stateDirectory,invocationStateDirectory}
}
