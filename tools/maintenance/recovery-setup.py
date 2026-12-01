"""Interactive, protected local recovery identity setup; no operational state access."""
import fcntl
import getpass
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import warnings

DIRECTORY = Path('/root/parametric-recovery')
KEY = DIRECTORY / 'admin-private.pem'
ANCHOR = Path('/etc/parametric-recovery.pub')
SPKI = bytes.fromhex('302a300506032b6570032100')


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def inspect(path, *, directory=False, private=False):
    try:
        st = path.lstat()
    except FileNotFoundError:
        return False
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    require(expected(st.st_mode) and st.st_uid == 0 and not st.st_mode & (0o077 if private else 0o022)
            and path.resolve() == path, 'Unsafe administrative path: '+str(path))
    return True


def crypto(*args, data=b''):
    return subprocess.run(['/usr/bin/openssl', *args], input=data, check=True, stdout=subprocess.PIPE,
                          env={'PATH':'/usr/bin','LC_ALL':'C'}).stdout


def publish(path, data, mode):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as stream:
            stream.write(data)
            os.fchmod(stream.fileno(),mode)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(tmp,path)  # Never overwrite, including after interrupted setup.
        sync(path.parent)
    finally:
        os.unlink(tmp)


def sync(directory):
    fd = os.open(directory,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def setup(tty, keyboard):
    has_dir = inspect(DIRECTORY,directory=True,private=True)
    has_key = inspect(KEY,private=True) if has_dir else False
    has_anchor = inspect(ANCHOR)
    require(not has_anchor or has_key,
            'Host already enrolled; use its signer or restore its protected private key.')
    if has_key:
        require(KEY.read_bytes().startswith(b'-----BEGIN ENCRYPTED PRIVATE KEY-----'), 'Expected encrypted PKCS8')
    else:
        print('Create a persistent local recovery identity only for a new enrollment. If a prior key is missing, restore it first.',file=tty)
        require(not os.path.lexists('/etc/parametric-recovery-history'), 'Historical trust exists; use identity restoration.')
    print('Type SETUP to continue:',file=tty,flush=True)
    require(keyboard.readline().rstrip('\n') == 'SETUP','Cancelled')
    warnings.simplefilter('error',getpass.GetPassWarning)
    secret = getpass.getpass('Recovery key passphrase: ',stream=tty)
    require(secret and '\n' not in secret and '\x00' not in secret,'Invalid passphrase')
    if not has_key:
        require(getpass.getpass('Confirm new passphrase: ',stream=tty) == secret,'Passphrases differ')
    password = secret.encode()+b'\n'
    if not has_key:
        encrypted = crypto('genpkey','-algorithm','ED25519','-aes-256-cbc','-pass','stdin',data=password)
        if not has_dir:
            DIRECTORY.mkdir(mode=0o700)
            sync(DIRECTORY.parent)
        publish(KEY,encrypted,0o600)
    public = crypto('pkey','-in',KEY,'-passin','stdin','-pubout',data=password)
    der = crypto('pkey','-pubin','-outform','DER',data=public)
    require(len(der) == 44 and der.startswith(SPKI),'Expected Ed25519')
    fingerprint = hashlib.sha256(der).hexdigest()
    if has_anchor:
        require(ANCHOR.read_bytes().strip().startswith(b'-----BEGIN PUBLIC KEY-----')
                and crypto('pkey','-pubin','-in',ANCHOR,'-outform','DER') == der,'Trust anchor mismatch; refusing replacement')
    else:
        print('Public fingerprint (SHA-256): '+fingerprint,file=tty)
        print('Type ENROLL to trust this identity on this host:',file=tty,flush=True)
        require(keyboard.readline().rstrip('\n') == 'ENROLL','Enrollment cancelled; protected key retained for retry')
        publish(ANCHOR,public,0o644)
    print(json.dumps({'version':1,'state':'enrolled','sha256':fingerprint,
                      'created_key':not has_key,'created_anchor':not has_anchor}))


if __name__ == '__main__':
    require(len(sys.argv) == 1 and os.geteuid() == 0,'Use a protected administrative login; no arguments')
    os.umask(0o077)
    # Same host-admin serialization used by the qualified enrollment/rotation tool.
    fd = os.open('/etc',os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX)
        with open('/dev/tty','w') as tty, open('/dev/tty') as keyboard:
            require(os.isatty(keyboard.fileno()),'Trusted interactive terminal required')
            setup(tty,keyboard)
    finally:
        os.close(fd)
