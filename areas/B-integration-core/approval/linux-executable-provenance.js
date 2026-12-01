import { createHash } from 'node:crypto'
import { constants, lstat, open, realpath } from 'node:fs/promises'
import { dirname, parse, resolve } from 'node:path'

function exactArtifactPolicy(policy) {
  return Boolean(policy && typeof policy === 'object' && !Array.isArray(policy)
    && Reflect.ownKeys(policy).length === 2
    && Reflect.ownKeys(policy).every((key) => key === 'ownerUid' || key === 'sha256')
    && policy.ownerUid === 0
    && typeof policy.sha256 === 'string' && /^[a-f0-9]{64}$/.test(policy.sha256))
}

export function validateExecutableEvidence({
  isFile, isSymbolicLink, uid, mode, realPathMatches, actualSha256, trustedArtifact, effectiveUid,
} = {}) {
  if (!isFile || isSymbolicLink || !realPathMatches || !Number.isInteger(uid)
    || !Number.isInteger(mode) || (mode & 0o022) !== 0
    || typeof actualSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(actualSha256)) return false
  if (trustedArtifact === undefined) return uid === effectiveUid
  return exactArtifactPolicy(trustedArtifact)
    && uid === trustedArtifact.ownerUid
    && actualSha256 === trustedArtifact.sha256
}

async function verifyRootOwnedPath(path) {
  const root = parse(path).root
  const relative = path.slice(root.length).split('/').filter(Boolean)
  let current = root
  for (const segment of relative.slice(0, -1)) {
    current = resolve(current, segment)
    const item = await lstat(current)
    if (!item.isDirectory() || item.isSymbolicLink() || item.uid !== 0 || (item.mode & 0o022) !== 0) {
      throw new Error('trusted helper path has an untrusted directory component')
    }
  }
}

export async function inspectLinuxHelperExecutable(helperExecutable, trustedArtifact) {
  if (typeof helperExecutable !== 'string' || !helperExecutable.startsWith('/')) {
    throw new TypeError('helper executable path must be absolute')
  }
  if (trustedArtifact !== undefined && !exactArtifactPolicy(trustedArtifact)) {
    throw new TypeError('trusted helper artifact must specify an owner UID and SHA-256')
  }
  const executable = resolve(helperExecutable)
  const item = await lstat(executable)
  const canonical = await realpath(executable)
  const expectedOwner = trustedArtifact?.ownerUid ?? process.geteuid()
  if (!item.isFile() || item.isSymbolicLink() || item.uid !== expectedOwner || (item.mode & 0o022) !== 0
    || canonical !== executable || item.size < 1 || item.size > 4 * 1024 * 1024) {
    throw new Error('peer-credential helper executable ownership, mode, or path is unsafe')
  }
  if (trustedArtifact?.ownerUid === 0) await verifyRootOwnedPath(executable)
  const handle = await open(executable, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0))
  try {
    const opened = await handle.stat()
    if (!opened.isFile() || opened.dev !== item.dev || opened.ino !== item.ino || opened.uid !== item.uid
      || (opened.mode & 0o022) !== 0) throw new Error('helper executable changed during provenance inspection')
    const bytes = await handle.readFile()
    const sha256 = createHash('sha256').update(bytes).digest('hex')
    const evidence = {
      isFile: opened.isFile(), isSymbolicLink: false, uid: opened.uid, mode: opened.mode,
      realPathMatches: canonical === executable, actualSha256: sha256, trustedArtifact,
      effectiveUid: process.geteuid(),
    }
    if (!validateExecutableEvidence(evidence)) throw new Error('peer-credential helper artifact identity is not trusted')
    return Object.freeze({ path: executable, stat: opened, sha256, trusted: trustedArtifact !== undefined })
  } finally {
    await handle.close()
  }
}
