"""Verify an offline release and stage its Launcher with existing issued Nodes."""
import argparse
from contextlib import contextmanager, nullcontext, redirect_stdout
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import zipfile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def extract(source, pin, workspace):
    with tempfile.TemporaryFile(dir=workspace) as snapshot:
        with source.open('rb') as stream:
            shutil.copyfileobj(stream, snapshot)
        snapshot.seek(0)
        require(hashlib.file_digest(snapshot, 'sha256').hexdigest() == pin, 'Product ZIP digest mismatch')
        snapshot.seek(0)
        with zipfile.ZipFile(snapshot) as archive:
            for member in archive.infolist():
                parts = member.filename.split('/')
                require(parts[0] == source.stem and len(parts) > 1 and
                        all(re.fullmatch(r'[a-zA-Z0-9_-][a-zA-Z0-9_.-]*', part) for part in parts),
                        'Invalid product ZIP path')
                target = workspace.joinpath(*parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(member) as reader, target.open('xb') as writer:
                    shutil.copyfileobj(reader, writer)
    return workspace/source.stem


@contextmanager
def exclusive_update(state):
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(state.resolve() == state and state.stat().st_uid == os.getuid()
            and not state.stat().st_mode & 0o077, 'Unsafe Engine state directory')
    lock = state/'owner.lock'
    try:
        lock.mkdir(mode=0o700)
    except FileExistsError:
        raise ValueError('Stop the Engine before staging; inspect any surviving ownership lock') from None
    try:
        yield
    finally:
        lock.rmdir()


def run_installer(launcher, *options):
    # Let the child unwind its temporary staging directory on an ordinary cancellation.
    child = subprocess.Popen([sys.executable, 'install.py', *options], cwd=launcher, stdout=sys.stderr)
    try:
        result = child.wait()
    except (InterruptedError, KeyboardInterrupt):
        child.send_signal(signal.SIGINT)
        child.wait()
        raise
    if result:
        raise ValueError('Component installation failed; inspect the installed files and verified media')


def stage(args, workspace):
    manifest = (args.release/'SHA256SUMS').read_bytes()
    require(hashlib.sha256(manifest).hexdigest() == args.digest, 'Release manifest digest mismatch')
    products = {}
    launcher = None
    notes = None
    for line in manifest.decode().splitlines():
        pin, name = line.split('  ', 1)
        require(re.fullmatch(r'[a-zA-Z0-9_-][a-zA-Z0-9_.-]*', name), 'Invalid release filename')
        if name == 'RELEASE-NOTES.md':
            with (args.release/name).open('rb') as stream:
                content = stream.read(65537)
            require(len(content) <= 65536 and hashlib.sha256(content).hexdigest() == pin,
                    'Release notes digest or size mismatch')
            notes = content.decode()[:4096]
        if name.endswith('.zip'):
            product = extract(args.release/name, pin, workspace)
            if name.startswith('parametric-launcher-'):
                require(launcher is None, 'Multiple Launchers in release')
                launcher = product
            else:
                receipt = hashlib.sha256((product/'product.json').read_bytes()).hexdigest()
                products[receipt] = product
    require(notes is not None, 'Missing verified release notes')
    require(launcher is not None, 'Missing Launcher')
    spec = json.loads((launcher/'distribution-manifest.json').read_bytes())
    version = spec['version']
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z]+\.[0-9]+)?', version), 'Invalid version')
    base = Path(os.environ.get('XDG_DATA_HOME', Path.home()/'.local/share'))/'parametric-platform/installations'
    require(args.current.resolve().parent == base.resolve() and (args.current/'launcher-product.json').is_file(),
            'Expected current installed Launcher')
    require(re.fullmatch('[a-f0-9]{40}', spec['checkpoint']), 'Invalid target checkpoint')
    target = base/spec['checkpoint']
    require(target != args.current.resolve(), 'Select a distinct update')
    def carry_forward():
        carry = []
        nodes = args.current/'nodes'
        for directory in sorted(nodes.iterdir()) if nodes.exists() else ():
            withdrawn = directory.name.startswith('.withdrawn-')
            identity = directory.name.removeprefix('.withdrawn-')
            require(directory.resolve() == directory and directory.is_dir(), 'Unsafe installed Node')
            receipt = (directory/'.product-digest').read_text()
            require(receipt in products, 'Missing verified original media for '+identity)
            node = json.loads((products[receipt]/'product.json').read_bytes())
            require(identity == node['id']+'@'+node['version'], 'Installed Node identity mismatch')
            carry.append((identity, receipt, withdrawn))
        return carry

    if args.action == 'check':
        carry_forward()
        return {'version': version, 'notes': notes}
    require(args.expected == version, 'Selected update version changed')
    state = Path(os.environ.get('XDG_STATE_HOME', Path.home()/'.local/state'))/'parametric-platform/portable-engine'
    with exclusive_update(state):
        carry = carry_forward()
        run_installer(launcher, '--defer-entry')
        directory = target/'areas/E-runtime-infrastructure/distribution'
        sys.path.insert(0, str(directory))
        loader = importlib.util.spec_from_file_location('node_installer', directory/'install-node.py')
        importer = importlib.util.module_from_spec(loader)
        loader.loader.exec_module(importer)
        with redirect_stdout(sys.stderr):
            for identity, receipt, withdrawn in carry:
                parked = target/'nodes'/('.withdrawn-'+identity)
                if parked.exists():
                    require(withdrawn and (parked/'.product-digest').read_text() == receipt,
                            'Existing withdrawal differs')
                    importer.change_availability(identity, True, lock=nullcontext)
                try:
                    importer.install(products[receipt], receipt, lock=nullcontext)
                finally:
                    if withdrawn and (target/'nodes'/identity).exists():
                        importer.change_availability(identity, False, lock=nullcontext)
        run_installer(launcher)
    start = Path.home()/'.local/bin'/('parametric-launcher-'+version)
    require(start.is_file(), 'Expected version-specific start command')
    return {'version': version, 'start': str(start)}


if __name__ == '__main__':
    def interrupted(signum, frame):
        raise InterruptedError('Update interrupted; rerun staging before starting the successor')

    signal.signal(signal.SIGTERM, interrupted)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['check', 'install'])
    parser.add_argument('current', type=Path)
    parser.add_argument('digest')
    parser.add_argument('release', type=Path)
    parser.add_argument('expected', nargs='?')
    args = parser.parse_args()
    try:
        with tempfile.TemporaryDirectory() as scratch:
            print(json.dumps(stage(args, Path(scratch))))
    except (ValueError, OSError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        print(json.dumps({'error': str(error)[:512]}), file=sys.stderr)
        sys.exit(1)
