/** Pure policy predicate. Production callers must supply SO_PEERCRED evidence from the exact socket. */
export function matchesLinuxPeerIdentity(actual, expected) {
  return Boolean(actual && expected
    && Number.isInteger(actual.pid) && actual.pid > 0
    && Number.isInteger(actual.uid) && actual.uid >= 0
    && Number.isInteger(actual.gid) && actual.gid >= 0
    && Number.isInteger(expected.pid) && expected.pid > 0
    && actual.uid === expected.uid && actual.gid === expected.gid
    && actual.pid === expected.pid)
}
