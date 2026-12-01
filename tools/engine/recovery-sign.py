"""Protected local signer. Run with isolated system Python in a trusted admin terminal."""
import base64
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import warnings

KEY = Path('/root/parametric-recovery/admin-private.pem')
ANCHOR = Path('/etc/parametric-recovery.pub')
UUID = re.compile(r'[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}')
SHA256 = re.compile('[0-9a-f]{64}')


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), 'Duplicate JSON field')
    return obj


def openssl(*args, password=None):
    return subprocess.run(['/usr/bin/openssl', *args], input=password or b'', check=True,
                          stdout=subprocess.PIPE, env={'PATH':'/usr/bin', 'LC_ALL':'C'}).stdout


def main():
    require(os.geteuid() == 0 and len(sys.argv) == 1, 'Use protected administrator login; no arguments')
    os.umask(0o077)
    for path in [KEY.parent, KEY, ANCHOR]:
        st = path.lstat()
        require(path.resolve() == path and st.st_uid == 0 and
                (stat.S_ISDIR(st.st_mode) if path == KEY.parent else stat.S_ISREG(st.st_mode))
                and not st.st_mode & (0o022 if path == ANCHOR else 0o077), 'Unsafe signing material')
    require(KEY.read_bytes().startswith(b'-----BEGIN ENCRYPTED PRIVATE KEY-----'), 'Expected encrypted PKCS8')
    packet = sys.stdin.buffer.read(65537)
    require(len(packet) <= 65536, 'Oversized signing request')
    req = json.loads(packet, object_pairs_hook=unique)
    require(set(req) == {'version','decisions'} and type(req['version']) is int and req['version'] == 1
            and isinstance(req['decisions'], list) and 1 <= len(req['decisions']) <= 8, 'Invalid request')
    batch = {}
    with open('/dev/tty','w',encoding='utf-8') as screen, open('/dev/tty',encoding='utf-8') as keyboard:
        require(os.isatty(keyboard.fileno()), 'Trusted interactive terminal required')
        for item in req['decisions']:
            raw = base64.b64decode(item,validate=True)
            require(len(raw) <= 4096, 'Oversized decision')
            d = json.loads(raw.decode('utf8'),object_pairs_hook=unique)
            require(set(d) == {'action','installation','invocation','journal','retirement','quiescence','authorization'}
                    and d['action'] == 'accept-residual-unknown-v1' and all(isinstance(v,str) for v in d.values())
                    and UUID.fullmatch(d['installation']) and UUID.fullmatch(d['invocation'])
                    and SHA256.fullmatch(d['journal']) and SHA256.fullmatch(d['retirement'])
                    and all(0 < len(d[k].strip()) <= 512 for k in ['quiescence','authorization'])
                    and d['invocation'] not in batch, 'Invalid or duplicate recovery decision')
            batch[d['invocation']] = raw
            print(json.dumps(d, ensure_ascii=True, indent=2),file=screen)
        print('Review these bindings against independent evidence of shutdown and disabled resumption. '
              'Historical effects remain unknown. Type ACCEPT to sign:',file=screen,flush=True)
        require(keyboard.readline().rstrip('\n') == 'ACCEPT', 'Review cancelled')
        warnings.simplefilter('error',getpass.GetPassWarning)
        phrase = getpass.getpass('Private recovery key passphrase: ',stream=screen).encode()+b'\n'
        public = openssl('pkey','-pubin','-in',ANCHOR,'-outform','DER')
        derived = openssl('pkey','-in',KEY,'-passin','stdin','-pubout','-outform','DER',password=phrase)
        require(derived == public and len(public) == 44 and public.startswith(bytes.fromhex('302a300506032b6570032100')),
                'Key differs from active Ed25519 identity')
        signatures = []
        with tempfile.TemporaryDirectory(dir='/run') as temp:
            path = Path(temp)/'decision'
            for invocation, raw in batch.items():
                path.write_bytes(raw)
                sig = openssl('pkeyutl','-sign','-rawin','-passin','stdin','-inkey',KEY,'-in',path,password=phrase)
                signatures.append({'invocation':invocation,'signature':base64.b64encode(sig).decode()})
        print(json.dumps({'version':1,'signer_sha256':hashlib.sha256(public).hexdigest(),'signatures':signatures}))


if __name__ == '__main__':
    main()
