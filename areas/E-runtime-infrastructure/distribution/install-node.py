"""Explicitly install or repair a reviewed Core Node into this Launcher installation."""
import argparse
from contextlib import contextmanager
import hashlib
import shutil
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from install import unpack, sha

ROOT = Path(__file__).resolve().parents[3]
IDENTITY = re.compile(r'[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+')
RELATIVE = re.compile(r'[a-zA-Z0-9_-][a-zA-Z0-9_.-]*(?:/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*)*')


@contextmanager
def at_rest():
    base = Path(os.environ.get('XDG_STATE_HOME', Path.home()/'.local/state'))/'parametric-platform/portable-engine'
    base.mkdir(mode=0o700, parents=True, exist_ok=True)
    if base.resolve() != base or base.stat().st_uid != os.getuid() or base.stat().st_mode & 0o077:
        raise SystemExit('Unsafe Engine state directory')
    lock = base/'owner.lock'
    try:
        lock.mkdir(mode=0o700)
    except FileExistsError:
        raise SystemExit('Stop the Engine before component installation. An existing ownership lock requires operator review.')
    try:
        yield
    finally:
        lock.rmdir()


def install(product, expected, *, lock=at_rest):
    manifest = product/'product.json'
    payload=manifest.read_bytes()
    if not re.fullmatch('[0-9a-f]{64}', expected) or hashlib.sha256(payload).hexdigest()!=expected:
        raise SystemExit('Product manifest differs from the independently trusted digest')
    spec = json.loads(payload)
    key = spec['id']+'@'+spec['version']
    if (not IDENTITY.fullmatch(key) or spec.get('kind') != 'core-node' or spec.get('format') != 1
            or not re.fullmatch('[0-9a-f]{40}', spec['source']) or not (ROOT/'launcher-product.json').is_file()):
        raise SystemExit('Incompatible Node or Launcher')
    launcher = json.loads((ROOT/'launcher-product.json').read_text())
    predecessor = launcher.get('compatiblePredecessor', {})
    reviewed = launcher.get('reviewedNodeEditions', {}).get(key)
    issued_match = (reviewed is not None and reviewed['receipt'] == expected
                    and spec.get('compatibility') == reviewed['compatibility'])
    if (spec.get('compatibility') != launcher['compatibility'] and not issued_match
            and not (expected == predecessor.get('receipts', {}).get(spec['id'])
                     and spec.get('compatibility') == predecessor.get('compatibility'))):
        raise SystemExit('Incompatible Node or Launcher')
    nodes = ROOT/'nodes'
    nodes.mkdir(mode=0o700, exist_ok=True)
    if nodes.resolve() != nodes or nodes.stat().st_uid != os.getuid() or nodes.stat().st_mode & 0o022:
        raise SystemExit('Unsafe Node installation root')
    target = nodes/key
    with lock(), tempfile.TemporaryDirectory(dir=nodes,prefix='.import-') as tmp:
        stage = Path(tmp)/'tree'
        stage.mkdir(mode=0o700)
        for component in spec['artifacts']:
            name = component['file']
            if not RELATIVE.fullmatch(name) or not name.endswith('.tar.gz'):
                raise SystemExit('Invalid Node archive name')
            archive = product/name
            if archive.resolve()!=archive:
                raise SystemExit('Unsafe archive source')
            snapshot=Path(tmp)/'archive'
            shutil.copyfile(archive,snapshot)
            if sha(snapshot) != component['sha256']:
                raise SystemExit('Component checksum mismatch: '+name)
            unpack(snapshot,stage)
            snapshot.unlink()
        # Legacy definition archives include an empty Git directory marker, never a resource.
        for marker in stage.rglob('.gitkeep'):
            if marker.stat().st_size:
                raise SystemExit('Unexpected nonempty directory marker')
            marker.unlink()
        binding=json.loads((stage/'node.json').read_text())
        if binding['id']+'@'+binding['version'] != key or binding['engine_api']!=1 or binding['contracts']!='v1':
            raise SystemExit('Invalid installed Node identity')
        for kind in ('application','agent','panel'):
            item=binding[kind]
            if not RELATIVE.fullmatch(item['file']) or sha(stage/item['file'])!=item['sha256']:
                raise SystemExit('Invalid '+kind+' binding')
        # Check descriptors, declarations and registration before making this product discoverable.
        subprocess.run(['node',str(ROOT/'tools/launcher/validate-node.js'),str(stage)],check=True)
        hashes={str(f.relative_to(stage)):sha(f) for f in stage.rglob('*') if f.is_file() and not f.relative_to(stage).parts[0]=='offline'}
        (stage/'installation-files.json').write_text(json.dumps(hashes,sort_keys=True))
        receipt = stage/'.product-digest'
        receipt.write_text(expected)
        if (nodes/('.withdrawn-'+key)).exists():
            raise SystemExit('Restore this withdrawn edition before repair')
        if target.exists():
            if target.resolve()!=target or not (target/receipt.name).is_file() or (target/receipt.name).read_text()!=expected:
                raise SystemExit('Existing Node edition has different provenance. Install a distinct version.')
            paths=list(stage.rglob('*'))
            for path in paths:
                dest=target/path.relative_to(stage)
                if dest.resolve()!=dest or (dest.exists() and dest.is_dir()!=path.is_dir()):
                    raise SystemExit('Unsafe repair target')
            for path in paths:
                dest=target/path.relative_to(stage)
                if path.is_dir():
                    dest.mkdir(mode=0o700,exist_ok=True)
                elif not dest.exists() or sha(dest)!=sha(path) or dest.stat().st_mode & 0o022:
                    path.replace(dest)
        else:
            stage.rename(target)
    print('Installed '+key+' in '+str(target))


def change_availability(key,restore, *, lock=at_rest):
    if not IDENTITY.fullmatch(key):
        raise SystemExit('Enter an installed Node identity')
    base=ROOT/'nodes'
    current=base/key
    parked=base/('.withdrawn-'+key)
    source,target=(parked,current) if restore else (current,parked)
    with lock():
        if source.resolve()!=source or not source.is_dir() or target.exists() or target.is_symlink():
            raise SystemExit('Node unavailable or destination occupied')
        source.rename(target)
    print('Restored '+key if restore else 'Withdrawn '+key+'; files and operational state retained')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--trust',help='Owner-reviewed SHA-256 of product.json')
    mode.add_argument('--withdraw',metavar='NODE')
    mode.add_argument('--restore',metavar='NODE')
    parser.add_argument('directory',type=Path,nargs='?')
    args=parser.parse_args()
    if args.trust and args.directory:
        install(args.directory.resolve(strict=True),args.trust)
    elif not args.trust and not args.directory:
        change_availability(args.restore or args.withdraw,bool(args.restore))
    else:
        parser.error('Provide a directory only for --trust')
