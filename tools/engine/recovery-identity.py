"""Offline host-admin enrollment/rotation. Inputs are public; no signing key is read."""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile

ETC = Path('/etc')
ACTIVE = ETC / 'parametric-recovery.pub'
HISTORY = ETC / 'parametric-recovery-history'
DIGEST = re.compile('[0-9a-f]{64}')
ED25519 = bytes.fromhex('302a300506032b6570032100')


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def key_id(pem):
    lines = pem.strip().splitlines()
    require(len(lines) >= 3 and lines[0] == b'-----BEGIN PUBLIC KEY-----'
            and lines[-1] == b'-----END PUBLIC KEY-----', 'Expected a public SPKI PEM')
    der = base64.b64decode(b''.join(lines[1:-1]), validate=True)
    require(len(der) == len(ED25519) + 32 and der.startswith(ED25519), 'Expected Ed25519')
    return hashlib.sha256(der).hexdigest()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def trusted(path, directory=False):
    st = path.lstat()
    require((stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode))
            and st.st_uid == 0 and not st.st_mode & 0o022, 'Unsafe trust material')


def publish(path, data, replace=False):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(data)
            os.fchmod(out.fileno(), 0o644)
            out.flush()
            os.fsync(out.fileno())
        if replace:
            os.replace(name, path)
        else:
            os.link(name, path)
        sync_dir(path.parent)
    finally:
        Path(name).unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=['enroll', 'rotate'])
    parser.add_argument('public_pem', type=Path)
    parser.add_argument('expected_new_fingerprint')
    parser.add_argument('--from-fingerprint')
    parser.add_argument('--reviewed-status', action='append', nargs=2,
                        metavar=('JSON_FILE', 'REVIEWED_SHA256'))
    args = parser.parse_args()
    require(os.geteuid() == 0, 'Host administrator required')
    pem = args.public_pem.read_bytes()
    require(len(pem) <= 4096 and key_id(pem) == args.expected_new_fingerprint, 'New key mismatch')
    # Serialize administrators. Engine verification remains read-only; keep all
    # affected instances offline from inventory through cutover.
    with_fd = os.open(ETC, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(with_fd, fcntl.LOCK_EX)
        if args.mode == 'enroll':
            require(not args.from_fingerprint and not args.reviewed_status, 'Unexpected rotation options')
            publish(ACTIVE, pem)
            return
        trusted(ACTIVE)
        previous = ACTIVE.read_bytes()
        old = key_id(previous)
        require(old == args.from_fingerprint and old != args.expected_new_fingerprint,
                'Expected distinct new and current fingerprints')
        require(args.reviewed_status, 'Supply integrity-checked offline status for each installation')
        pins = set()
        for filename, expected in args.reviewed_status:
            data = Path(filename).read_bytes()
            require(hashlib.sha256(data).hexdigest() == expected, 'Reviewed inventory changed')
            report = json.loads(data)
            require(report['version'] == 1 and report['owner_lock'] is False and report['errors'] == []
                    and report['identity'] == {'state':'enrolled', 'sha256':old}, 'Invalid status inventory')
            for row in report['receipts']:
                require(DIGEST.fullmatch(row['receipt_sha256']) and DIGEST.fullmatch(row['signer_sha256']),
                        'Invalid receipt inventory')
                if row['signer_sha256'] == old:
                    pins.add(row['receipt_sha256'])
        if pins:
            if not HISTORY.exists():
                HISTORY.mkdir(mode=0o755)
                HISTORY.chmod(0o755)
                sync_dir(ETC)
            trusted(HISTORY, directory=True)
        for receipt in sorted(pins):
            destination = HISTORY / (receipt + '.pem')
            if destination.exists():
                trusted(destination)
                require(key_id(destination.read_bytes()) == old, 'Conflicting archived key')
            else:
                publish(destination, previous)
        publish(ACTIVE, pem, replace=True)
    finally:
        os.close(with_fd)


if __name__ == '__main__':
    main()
