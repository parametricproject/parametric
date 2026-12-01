"""Install a verified Linux x86-64 development distribution on local storage."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import sys
import shutil
import signal
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
DATA = Path(os.environ.get('XDG_DATA_HOME', Path.home()/'.local/share'))/'parametric-platform'
if platform.system() != 'Linux' or platform.machine() != 'x86_64':
    raise SystemExit('This distribution was built for x86-64 Linux.')
if subprocess.check_output(['node', '-p', 'process.versions.node.split(".")[0]'], text=True).strip() != '24':
    raise SystemExit('Install Node 24 before import.')
os.umask(0o077)

def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()

DEFAULT_BACKEND_PYTHON = '/usr/bin/python3.12'


def validate_backend_python(selected):
    executable = Path(selected).expanduser().absolute()
    if not executable.is_file() or not os.access(executable, os.X_OK):
        raise SystemExit(f'Backend Python missing or not executable: {executable}. Select CPython 3.12.16 with --backend-python PATH.')
    executable = executable.resolve(strict=True)
    owner = executable.stat().st_uid
    if (owner not in (0, os.getuid()) or executable.stat().st_mode & 0o022
            or (executable == Path(DEFAULT_BACKEND_PYTHON) and owner != 0)):
        raise SystemExit(f'Unsafe backend interpreter owner or permissions: {executable}')
    for parent in executable.parents:
        info = parent.stat()
        if info.st_uid not in (0, owner) or info.st_mode & 0o022:
            raise SystemExit(f'Unsafe backend interpreter directory: {parent}')
    try:
        identity = subprocess.check_output([executable, '-I', '-B', '-S', '-c',
            'import platform; print(platform.python_implementation(), platform.python_version())'],
            text=True, timeout=15).strip()
    except (OSError, subprocess.SubprocessError) as error:
        raise SystemExit(f'Cannot invoke backend Python {executable}: {error}') from error
    if identity != 'CPython 3.12.16':
        raise SystemExit(f'Expected CPython 3.12.16 at {executable}, found {identity!r}. Select --backend-python PATH.')
    return executable


def provision_native_backend(inputs, runtime, executable, identity):
    runtime.mkdir(parents=True,exist_ok=False)
    for name, commit in [('server','b6a510a8004b68d42d675fae3593978067c24282'),('workbench','b5101a8ec482112c2923ffc750c4d9e3d81b6f6e')]:
        subprocess.run(['git','clone','--branch','robust-mcp-'+name+'-v0.7.0',inputs/(name+'-v0.7.0.bundle'),runtime/name],check=True)
        if subprocess.check_output(['git','-C',runtime/name,'rev-parse','HEAD'],text=True).strip()!=commit:
            raise SystemExit('Unexpected upstream '+name+' commit')
    subprocess.run(['uv','venv','--offline','--python',executable,runtime/'venv'],check=True)
    python = runtime/'venv/bin/python'
    if python.resolve(strict=True) != executable or sha(executable) != identity['sha256'] or executable.stat().st_uid != identity['uid']:
        raise SystemExit('Created venv does not match the validated backend interpreter.')
    with (runtime/'backend-python.json').open('x') as record:
        json.dump(identity, record)
    install=['uv','pip','install','--no-cache','--offline','--no-index','--python',runtime/'venv/bin/python']
    subprocess.run(install+['--require-hashes','--find-links',inputs/'wheelhouse','-r',inputs/'runtime-requirements.txt'],check=True)
    subprocess.run(install+['--no-deps',inputs/'wheelhouse/freecad_robust_mcp-0.7.0-py3-none-any.whl'],check=True)

# Components can arrive on separate media. Only selected payloads are required.
def selected_artifacts(components):
    groups = {
        'launcher': 'launcher/', 'native-engine': 'engine/native-', 'podman-engine': 'engine/engine-',
        'freecad': 'modules/', 'designer': 'agents/', 'opencode': 'integrations/opencode-', 'goose': 'integrations/goose-',
        'fixtures': 'fixtures/', 'node': 'dependencies/node24-', 'backend': 'dependencies/robust-',
    }
    if any(name not in groups for name in components):
        raise SystemExit('Components: ' + ', '.join(groups))
    packages = [item for item in manifest['artifacts'] if item['kind'] in ('package', 'oci')]
    if manifest.get('engineModes') == ['native']:
        if any(item['kind'] == 'oci' or item['file'].startswith(groups['podman-engine']) for item in packages):
            raise SystemExit('A native-only distribution cannot include an OCI Engine.')
        if 'podman-engine' in components:
            raise SystemExit('This distribution delivers the native Linux Engine. Use the default install or select native-engine.')
    for component in components:
        if not any(item['file'].startswith(groups[component]) for item in packages):
            raise SystemExit(f'Component {component} is absent from this distribution.')
    prefixes = tuple(groups[name] for name in components)
    return [f for f in packages if (f['file'].startswith(prefixes) if components else not f['file'].startswith('fixtures/'))]


def unpack(archive_path, stage):
    with tarfile.open(archive_path) as archive:
        for member in archive:
            dest = stage/member.name
            if not dest.resolve().is_relative_to(stage) or dest.resolve() != dest or not member.isfile():
                raise SystemExit('Invalid archive member: '+member.name)
            if dest.exists():
                # The native Engine and standalone Launcher share a few identical resources.
                with archive.extractfile(member) as src:
                    if hashlib.file_digest(src, 'sha256').hexdigest() != sha(dest):
                        raise SystemExit('Conflicting archive member: '+member.name)
                continue
            dest.parent.mkdir(parents=True,exist_ok=True)
            with archive.extractfile(member) as src, dest.open('xb') as out:
                shutil.copyfileobj(src,out)
            dest.chmod(member.mode & 0o755)


def publish_container_package(source, kind, key, marker):
    folder = DATA/'container-packages'/manifest['version']/kind
    folder.mkdir(parents=True,exist_ok=True)
    destination = folder/key
    with tempfile.TemporaryDirectory(dir=folder) as temporary:
        copy = Path(temporary)/'package'
        if kind == 'agent':
            descriptor = source/marker
            for name in [marker,*[r['path'] for r in json.loads(descriptor.read_text())['resources']]]:
                if not (source/name).resolve().is_relative_to(source):
                    raise SystemExit('Invalid agent resource path')
                path = copy/name
                path.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(source/name,path)
        else:
            shutil.copytree(source,copy)
        if destination.exists():
            def hashes(tree):
                return {p.relative_to(tree):sha(p) for p in tree.rglob('*') if p.is_file()}
            if destination.is_symlink() or hashes(copy)!=hashes(destination):
                raise SystemExit('Conflicting installed package: '+str(destination))
        else:
            copy.rename(destination)


def import_selected(base, target, artifacts, defer_entry=False):
    launcher = Path.home()/'.local/bin/parametric-launcher'
    command = '#!/bin/sh\ncd '+shlex.quote(str(target))+' || exit 1\nexec node tools/launch-parametric.js "$@"\n'
    if launcher.is_symlink() or (launcher.exists() and launcher.read_text() != command):
        launcher = launcher.with_name('parametric-launcher-'+manifest['version'])
        if launcher.is_symlink() or (launcher.exists() and launcher.read_text()!=command):
            raise SystemExit('Existing versioned launcher requires explicit replacement: '+str(launcher))
    with tempfile.TemporaryDirectory(dir=base) as tmp:
        stage = Path(tmp)/'components'
        stage.mkdir()
        if 'platform' in manifest:
            (stage/'installation-identity.json').write_text(json.dumps({k:manifest[k] for k in ('platform','version','checkpoint')}))
        for item in artifacts:
            path = HERE/item['file']
            if not path.resolve().is_relative_to(HERE) or sha(path) != item['sha256']:
                raise SystemExit('Distribution checksum failed: '+str(path))
            if item['kind'] == 'package':
                unpack(path,stage)
        staged = [p for p in stage.rglob('*') if p.is_file()]
        for path in staged:
            dest = target/path.relative_to(stage)
            if dest.resolve() != dest or (dest.exists() and (not dest.is_file() or sha(path)!=sha(dest))):
                raise SystemExit('Conflicting installed file: '+str(dest))
        for image in [a for a in artifacts if a['kind']=='oci']:
            subprocess.run(['podman','load','-i',str(HERE/image['file'])],check=True)
            result=subprocess.check_output(['podman','image','inspect','--format','{{.Id}}',manifest['image']],text=True).strip()
            if result.removeprefix('sha256:') != manifest['image_id'].removeprefix('sha256:'):
                raise SystemExit('Imported image identity mismatch')
        for rel,kind,key,marker in manifest['container_packages']:
            if (kind not in ('application','agent') or not re.fullmatch(r'[a-zA-Z0-9_.-]+@[a-zA-Z0-9_.-]+',key)
                    or not re.fullmatch(r'[a-zA-Z0-9_-][a-zA-Z0-9_.-]*',marker)
                    or not (stage/rel).resolve().is_relative_to(stage)):
                raise SystemExit('Invalid component installation metadata')
            if (stage/rel/marker).is_file():
                publish_container_package(stage/rel,kind,key,marker)
        for path in staged:
            dest = target/path.relative_to(stage)
            dest.parent.mkdir(parents=True,exist_ok=True)
            if not dest.exists():
                os.link(path,dest)
        if (stage/'tests/fixtures/area-c/mock.package.json').exists():
            # This catalog is scoped to a specific installation and installed fixtures.
            records = {kind: [] for kind in ('applications','agents')}
            for rel,kind,key,marker in manifest['container_packages']:
                if rel.startswith('tests/fixtures/'):
                    records['applications' if kind=='application' else 'agents'].append(
                        {'root': str(target/rel), 'descriptor': marker})
            installed = target/'tools/engine/fixture-catalog.json'
            installed.parent.mkdir(parents=True, exist_ok=True)
            contents = json.dumps({'format':1,**records})
            if installed.exists() and installed.read_text() != contents:
                raise SystemExit('Conflicting installed fixture catalog')
            if not installed.exists():
                with installed.open('x') as stream:
                    stream.write(contents)
        if not defer_entry and (target/'tools/launch-parametric.js').is_file() and not launcher.exists():
            launcher.parent.mkdir(parents=True,exist_ok=True)
            with launcher.open('x') as stream:
                stream.write(command)
            launcher.chmod(0o700)
    print('Installed components at', target)
    if not defer_entry and launcher.exists():
        print('Start with:',launcher)


if __name__=='__main__':
    def stop_installation(signum, frame):
        raise InterruptedError('Installation interrupted')

    signal.signal(signal.SIGTERM, stop_installation)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--from-directory', type=Path, default=HERE, help='Trusted local distribution directory')
    parser.add_argument('--components', nargs='+', default=[],
                        help='Select launcher, native-engine, podman-engine, node, freecad, designer, opencode, goose, fixtures or backend')
    parser.add_argument('--with-native-backend', action='store_true')
    parser.add_argument('--backend-python', type=Path, metavar='PATH',
                        help='CPython 3.12.16 executable for --with-native-backend (default /usr/bin/python3.12)')
    parser.add_argument('--defer-entry', action='store_true', help='Stage components before Node carry-forward')
    options = parser.parse_args()
    if options.backend_python is not None and not options.with_native_backend:
        parser.error('--backend-python requires --with-native-backend')
    HERE = options.from_directory.resolve(strict=True)
    manifest = json.loads((HERE/'distribution-manifest.json').read_text())
    if manifest.get('format') != 1 or manifest.get('architecture')!='amd64' or not re.fullmatch('[0-9a-f]{40}', manifest.get('checkpoint','')):
        raise SystemExit('Unsupported distribution manifest or checkpoint')
    if not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-(?:dev|beta)\.[0-9]+)?',manifest.get('version','')):
        raise SystemExit('Invalid distribution version')
    components = list(options.components)
    if components and options.with_native_backend and 'backend' not in components:
        components.append('backend')
    artifacts = selected_artifacts(components)
    runtime = DATA/'runtime/applications/freecad/robust-mcp-v0.7.0'
    if options.with_native_backend:
        if not any(item['file'].startswith('dependencies/robust-') for item in artifacts):
            raise SystemExit('Install the FreeCAD Core Node and use its guided setup to provision the backend.')
        if runtime.exists():
            raise SystemExit('Existing backend protected at '+str(runtime))
        executable = validate_backend_python(options.backend_python or DEFAULT_BACKEND_PYTHON)
        identity = dict(path=str(executable), uid=executable.stat().st_uid, sha256=sha(executable))
        for tool in ('uv', 'git'):
            if not shutil.which(tool):
                raise SystemExit(f'Install {tool} before provisioning the native backend.')
    base = DATA/'installations'
    base.mkdir(parents=True, exist_ok=True)
    target = base/manifest['checkpoint']
    with (base/'.import.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        import_selected(base, target, artifacts, options.defer_entry)
        if options.with_native_backend:
            provision_native_backend(target/'offline/robust-mcp-v0.7.0', runtime, executable, identity)
