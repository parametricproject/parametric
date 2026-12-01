// The installation root is chosen by the operator. The digest identifies a
// resource within that trust boundary; it does not sandbox executable modules.
import { readFileSync, realpathSync, statSync } from 'node:fs'
import { resolve, sep, isAbsolute, dirname } from 'node:path'
import { createHash } from 'node:crypto'

export function installedFile(root, relative, digest) {
  if (!isAbsolute(root) || realpathSync(root) !== root || typeof relative !== 'string'
    || !relative.split('/').every(part => /^[A-Za-z0-9_-][A-Za-z0-9_.-]*$/.test(part))) throw Error('Unsafe package path')
  for (let parent = dirname(root); parent !== dirname(parent); parent = dirname(parent)) {
    const stat = statSync(parent)
    const stickyRoot = stat.uid === 0 && (stat.mode & 0o1000)
    if (![0,process.getuid()].includes(stat.uid) || ((stat.mode & 0o022) && !stickyRoot)) throw Error('Untrusted installation parent')
  }
  const path = resolve(root, relative)
  if (!path.startsWith(root + sep) || realpathSync(path) !== path) throw Error('Unsafe package reference')
  for (let cursor = root; ; ) {
    const stat = statSync(cursor)
    if (![0, process.getuid()].includes(stat.uid) || (stat.mode & 0o022)) throw Error('Untrusted package permissions')
    if (cursor === path) {
      if (!stat.isFile()) throw Error('Expected a regular package resource')
      break
    }
    cursor += sep + path.slice(cursor.length + 1).split(sep)[0]
  }
  const bytes = readFileSync(path)
  if (digest !== undefined && createHash('sha256').update(bytes).digest('hex') !== digest) throw Error('Package digest mismatch')
  return { path, text: bytes.toString('utf8') }
}

export function readPackage(root, descriptor, kind) {
  const pkg = JSON.parse(installedFile(root, descriptor).text)
  if (pkg.format !== 1 || pkg.kind !== kind || pkg.engine_api !== 1 || !Array.isArray(pkg.resources)) throw Error('Incompatible package')
  const resources = new Map()
  for (const { name, path, sha256 } of pkg.resources) {
    if (typeof name !== 'string' || resources.has(name) || !/^[0-9a-f]{64}$/.test(sha256)) throw Error('Invalid package resource')
    resources.set(name, installedFile(root, path, sha256))
  }
  return { pkg, resources }
}
