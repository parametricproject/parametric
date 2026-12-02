"""Stage reviewed software and switch a complete selection under Engine maintenance ownership."""
import argparse
import base64
import datetime
from contextlib import contextmanager
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from zipfile import ZipFile, BadZipFile

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import component_store as objects

DATA = Path(os.environ.get('XDG_DATA_HOME', Path.home()/'.local/share'))/'parametric-platform'
STORE = DATA/'components'
STATE = Path(os.environ.get('XDG_STATE_HOME', Path.home()/'.local/state'))/'parametric-platform/portable-engine'
ENTRY = Path.home()/'.local/bin/parametric-launcher'
HERE = Path(__file__).resolve().parent
EMPTY = {'format': 1, 'current': None, 'previous': None}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def identifier(value):
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value), 'Expected a SHA-256 identity')
    return value


def secure(path, directory=False):
    info = path.lstat()
    require(path.resolve() == path and info.st_uid == os.getuid() and not info.st_mode & 0o022
            and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)),
            'Unsafe installation path: '+str(path))
    return info


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace(path, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        name = Path(temp.name)
        try:
            temp.write(data)
            temp.flush()
            os.fchmod(temp.fileno(), mode)
            os.fsync(temp.fileno())
            os.replace(name, path)
            sync_dir(path.parent)
        finally:
            name.unlink(missing_ok=True)


def write_json(path, value):
    replace(path, (json.dumps(value, sort_keys=True)+'\n').encode())


def read(path):
    secure(path)
    return json.loads(path.read_bytes())


def selection(*, for_inspection=False):
    path = STORE/'active.json'
    if not os.path.lexists(path):
        return EMPTY.copy()
    data = read(path)
    require(isinstance(data,dict) and type(data.get('format')) is int, 'Invalid active selection')
    if data['format'] in (2,3,4):
        require(for_inspection, 'Security-managed selection requires an admission-aware maintenance transition')
        fields = set(EMPTY) | {'minimum_reader','policy'}
        history_reader = data.get('minimum_reader')
        require(type(history_reader) is int, 'Unsupported execution history reader')
        if data['format'] == 4:
            fields.add('admission_reader')
            require(type(data.get('admission_reader')) is int and data['admission_reader'] == 2
                    and history_reader in (1,2), 'Unsupported admission or execution history reader')
        else:
            require(history_reader == data['format'] - 1, 'Unsupported security selection reader')
        require(set(data) == fields, 'Invalid security selection fields')
        policy = data['policy']
        require(isinstance(policy,dict) and set(policy) == {'revision','sha256'} and
                type(policy['revision']) is int and 0 < policy['revision'] <= 2**53-1,
                'Invalid security policy revision')
        identifier(policy['sha256'])
    else:
        require(set(data) == set(EMPTY) and type(data['format']) is int and data['format'] == 1,
                'Invalid active selection')
    identifier(data['current'])
    if data['previous'] is not None:
        identifier(data['previous'])
    return data


@contextmanager
def staging(*, refresh=False):
    # Serializes writers of inert local objects, prepared trees and plans. Engine ownership
    # is separate. Nothing inside a running generation is changed by preparation.
    STORE.mkdir(mode=0o700, parents=True, exist_ok=True)
    secure(STORE, True)
    require(not STORE.stat().st_mode & 0o077, 'Component store must be private')
    for name in ('plans','generations','verified','staging','quarantine','sources'):
        path = STORE/name
        path.mkdir(mode=0o700, exist_ok=True)
        secure(path, True)
    fd = os.open(STORE/'staging.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if refresh:
                raise PromotionRefused('ADMISSION_BUSY','indeterminate',None) from None
            raise
        yield
    finally:
        os.close(fd)


def root(generation):
    return STORE/'generations'/identifier(generation)


def plan(generation):
    item = read(STORE/'plans'/(identifier(generation)+'.json'))
    require(objects.composition_id(item['index'], item['withdrawn'], selected=item['selected']) == generation,
            'Prepared identity mismatch')
    return item


def snapshot(tree):
    files = {}
    for path in tree.rglob('*'):
        if path.is_dir() and not path.is_symlink():
            continue
        info = secure(path)
        with path.open('rb') as stream:
            files[path.relative_to(tree).as_posix()] = [hashlib.file_digest(stream,'sha256').hexdigest(),stat.S_IMODE(info.st_mode)]
    return files


def check_tree(tree, item):
    objects.verify(STORE, item['index'], tree, item['withdrawn'], selected=item['selected'])


def build_tree(item, destination):
    return objects.assemble(STORE, item['index'], destination, item['withdrawn'], selected=item['selected'])


def save_prepared(item):
    gen = objects.composition_id(item['index'], item['withdrawn'], selected=item['selected'])
    dest = root(gen)
    if os.path.lexists(dest):
        check_tree(dest,item)
    else:
        with tempfile.TemporaryDirectory(dir=STORE/'staging') as work:
            tree = Path(work)/'tree'
            require(build_tree(item,tree) == gen, 'Inconsistent staged identity')
            check_tree(tree,item)
            os.rename(tree,dest)
            sync_dir(dest.parent)
    write_json(STORE/'verified'/(gen+'.json'),snapshot(dest))
    write_json(STORE/'plans'/(gen+'.json'),item)
    return gen


def legacy_nodes(install):
    secure(install, True)
    require(install.parent == DATA/'installations' and re.fullmatch('[a-f0-9]{40}',install.name),
            'Select an existing versioned installation under this data root')
    identity = read(install/'installation-identity.json')
    require(identity.get('checkpoint') == install.name,'Legacy installation identity mismatch')
    nodes = install/'nodes'
    selected, withdrawn = {}, []
    if os.path.lexists(nodes):
        secure(nodes,True)
        for path in nodes.iterdir():
            secure(path,True)
            edition = path.name.removeprefix('.withdrawn-')
            require(edition not in selected,'Duplicate Node edition')
            receipt = path/'.product-digest'
            secure(receipt)
            selected[edition] = identifier(receipt.read_text())
            if edition != path.name:
                withdrawn.append(edition)
    return selected,sorted(withdrawn)


def retain_legacy(install, media, expected):
    """Preserve the predecessor as issued, including its original Engine and Launcher."""
    require(media and expected, 'Supply --legacy-media DIR and --legacy-pin trusted SHA256SUMS digest from the predecessor publisher')
    identifier(expected)
    manifest = media/'SHA256SUMS'
    require(manifest.is_file() and not manifest.is_symlink() and manifest.stat().st_size < 1024*1024,
            'Missing predecessor checksum manifest; obtain its original release media')
    data = manifest.read_bytes()
    require(hashlib.sha256(data).hexdigest() == expected, 'Predecessor release manifest mismatch')
    ident = read(install/'installation-identity.json')
    version = ident['version']
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z]+\.[0-9]+)?',version),'Unsafe legacy edition')
    name = 'parametric-launcher-'+version+'.zip'
    pins = [x.split('  ',1)[0] for x in data.decode().splitlines() if x.endswith('  '+name)]
    require(len(pins) == 1, 'Acquire the exact original '+name+' and its trusted release manifest')
    pin = identifier(pins[0])
    cache = STORE/'legacy-media'
    cache.mkdir(mode=0o700,exist_ok=True)
    secure(cache,True)
    target = cache/pin
    if not target.exists():
        archive = media/name
        require(archive.is_file() and not archive.is_symlink() and archive.stat().st_size <= 2**31,
                'Missing original '+name+'; download this asset from the reviewed release')
        with tempfile.NamedTemporaryFile(dir=cache) as tmp:
            with archive.open('rb') as stream:
                shutil.copyfileobj(stream,tmp)
            tmp.flush()
            tmp.seek(0)
            require(hashlib.file_digest(tmp,'sha256').hexdigest() == pin,'Wrong legacy Launcher ZIP')
            os.fsync(tmp.fileno())
            os.link(tmp.name,target)
            sync_dir(cache)
    secure(target)
    with target.open('rb') as stream:
        require(hashlib.file_digest(stream,'sha256').hexdigest() == pin,'Damaged retained legacy ZIP')
    with ZipFile(target) as archive:
        record = archive.getinfo(name[:-4]+'/distribution-manifest.json')
        require(record.file_size < 1024*1024,'Oversized predecessor manifest')
        issued = json.loads(archive.read(record))
        require(issued['checkpoint'] == install.name and issued['version'] == version,
                'Predecessor ZIP does not match installed checkpoint')
    replace(cache/expected,data)
    return pin


def trusted_entry():
    # A retained beta may own the unversioned entry while the selected beta uses its
    # own versioned command. Recognize only an exact script the installer generated.
    if not os.path.lexists(ENTRY):
        return None
    secure(ENTRY)
    data = ENTRY.read_bytes()
    if data == (HERE/'component-entry.py').read_bytes():
        return data
    for install in (DATA/'installations').glob('*'):
        if re.fullmatch('[0-9a-f]{40}', install.name) and install.resolve() == install:
            script = '#!/bin/sh\ncd '+shlex.quote(str(install))+' || exit 1\nexec node tools/launch-parametric.js "$@"\n'
            if data == script.encode():
                return data
    raise ValueError('Existing parametric-launcher is not a recognized installed entry; preserve it and resolve its path')


def bootstrap():
    original = trusted_entry()
    if original is not None and original != (HERE/'component-entry.py').read_bytes():
        backup = STORE/'legacy-entry'
        if backup.exists():
            require(backup.read_bytes() == original,'Different legacy entry already preserved')
        else:
            replace(backup,original,0o700)
    ENTRY.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    secure(ENTRY.parent,True)
    replace(ENTRY,(HERE/'component-entry.py').read_bytes(),0o700)


def clean_env():
    return {k:v for k,v in os.environ.items() if k in
            ('HOME','PATH','LANG','TMPDIR','XDG_DATA_HOME','XDG_CONFIG_HOME','XDG_STATE_HOME','XDG_RUNTIME_DIR')}


def trusted_program(name):
    found = shutil.which(name)
    require(found, 'Missing '+name+' on PATH. Install it in a trusted system or user-owned bin directory and reopen the terminal.')
    path = Path(found)
    require(path.is_absolute(), 'Use an absolute trusted PATH directory for '+name)
    # Inspect each link and each real ancestor, including intermediate symlink targets.
    def trusted(path, depth=0):
        require(depth < 40, 'Too many symbolic links resolving '+name)
        for entry in reversed((path, *path.parents)):
            info = entry.lstat()
            require(info.st_uid in (0, os.getuid()), 'Untrusted executable path for '+name)
            if stat.S_ISLNK(info.st_mode):
                target = Path(os.readlink(entry))
                trusted((entry.parent/target) if not target.is_absolute() else target, depth+1)
            else:
                require(not info.st_mode & 0o022, 'Use a trusted executable directory for '+name+
                        '. Its path must be free of group- or world-writable ancestors.')
    trusted(path)
    return str(path)


def runtime_check():
    require(sys.version_info >= (3,11), 'Python 3.11 or later is required.')
    executable = trusted_program('node')
    probe = subprocess.run([executable,'--version'],env=clean_env(),capture_output=True,timeout=8)
    version = re.fullmatch(rb'v(\d{1,3})\.\d{1,4}\.\d{1,4}',probe.stdout.strip())
    require(probe.returncode == 0 and version, 'Cannot identify the Node.js runtime on PATH.')
    require(version.group(1) == b'24', 'Required runtime: Node.js 24.x. Detected: Node.js '+
            version.group().decode()[1:]+'. Install Node.js 24 in your account, place its bin directory first on PATH and reopen the Launcher.')


def readiness(tree,item):
    require(not item['selected'] or not (tree/'tools/engine/component-admission.js').is_file(),
            'This Node selection needs an authenticated first-policy transition. Existing software and state are retained.')
    for edition in item['selected']:
        prefix = '.withdrawn-' if edition in item['withdrawn'] else ''
        result = subprocess.run(['node',tree/'tools/launcher/validate-node.js',tree/'nodes'/(prefix+edition)],
                       env=clean_env(),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=45)
        require(result.returncode == 0, 'Node validation failed for '+edition+
                ' (validator exit '+str(result.returncode)+'). Check the issued edition and its runtime requirements.')


def current_caller(current):
    # A standalone helper may run from verified distribution media. A managed
    # Launcher must use the helper from the generation shown during confirmation.
    if HERE.is_relative_to(STORE/'generations'):
        require(HERE.relative_to(STORE/'generations').parts[0] == current,
                'Launcher selection changed; reopen the permanent entry')


def acquisition(args, selected, withdrawn, previous, *, migration=False):
    source = str(args.media)
    if source.startswith('github:'):
        def cancelled(signum, frame):
            raise InterruptedError('Component acquisition cancelled')
        with tempfile.TemporaryDirectory(dir=STORE/'staging') as tmp:
            media = Path(tmp)
            editions = set(selected).union(getattr(args,'add_node',[]))
            original = signal.signal(signal.SIGTERM,cancelled)
            try:
                objects.fetch_release(STORE,source.removeprefix('github:'),args.digest,media,editions)
            finally:
                signal.signal(signal.SIGTERM,original)
            return prepare_local(args,media,selected,withdrawn,previous,migration)
    return prepare_local(args,args.media,selected,withdrawn,previous,migration)


def prepare_local(args,media,selected,withdrawn,previous,migration):
    indexfile = media/'component-index.json'
    # Validate trust before using any metadata (including edition/receipt selection).
    identifier(args.digest)
    require(not indexfile.is_symlink() and indexfile.is_file() and indexfile.stat().st_size <= 4*1024*1024,
            'Expected a bounded regular component-index.json')
    contents = indexfile.read_bytes()
    require(hashlib.sha256(contents).hexdigest() == args.digest,'Component index differs from independently trusted digest')
    index = json.loads(contents)
    additions = set(getattr(args,'add_node',[])) | set(getattr(args,'restore_node',[]))
    cur = selection(for_inspection=True)
    guided = any(getattr(args,key,None) is not None for key in
                 ('expected_current','expected_policy_revision','expected_policy_sha256'))
    if guided:
        check_review(args,cur)
    def check_additions():
        require(cur['current'] == previous, 'Component selection changed; browse again')
        _, receipts = official_offers(cur,args.digest)
        for edition in additions:
            receipt = index['nodes'].get(edition,{}).get('receipt')
            require(receipt and receipts.get(edition) == receipt and
                    index['qualification']['nodes'].get(edition) == receipt,
                    'Requested Node receipt lacks current official admission')
    if additions:
        check_additions()
    for edition in getattr(args,'add_node',[]):
        require(edition in index['nodes'],'Requested Node edition missing in reviewed index: '+edition)
        selected[edition] = index['nodes'][edition]['receipt']
    for edition,receipt in selected.items():
        require(index['nodes'].get(edition,{}).get('receipt') == receipt,
                'Missing reviewed original Node '+edition+' receipt '+receipt+'; supply its exact published media and index')
    for edition in getattr(args,'withdraw_node',[]):
        require(edition in selected,'Unknown Node edition')
        withdrawn.add(edition)
    for edition in getattr(args,'restore_node',[]):
        require(edition in selected,'Unknown Node edition')
        withdrawn.discard(edition)
    if migration:
        require(all(index['nodes'][edition].get('envelope') for edition in selected),
                'Migration requires the authenticated original ZIP for every installed Node')
    objects.acquire(STORE,indexfile,args.digest,media,selected=selected)
    item = dict(index=args.digest,selected=selected,withdrawn=sorted(withdrawn),base=previous)
    if additions:
        check_additions()
    generation = save_prepared(item)
    source = str(args.media) if str(args.media).startswith('github:') else str(args.media.resolve())
    write_json(STORE/'sources'/(args.digest+'.json'), {'source':source})
    return generation,item


@contextmanager
def gate(tree, action, expected):
    helper = tree/'tools/engine/component-admin.js'
    require(helper.is_file(),'Selection lacks managed Engine ownership support')
    with subprocess.Popen(['node',helper,'gate',action,expected or '-'],stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=clean_env()) as proc:
        proc.publishing = False
        completed = False
        try:
            line = proc.stdout.readline()
            if not line:
                # Only report recognized Engine reasons to the operator. Never
                # copy arbitrary subprocess output into retained diagnostics.
                lines = proc.stderr.read(16384).splitlines()
                reasons = {
                    'Component ownership busy':'Another operation owns the installation. Stop the Engine or finish setup, then review the selection again.',
                    'Managed owner recovery required':'A retained owner blocks component maintenance. Inspect m outer.',
                    'Resolve existing session ownership before component maintenance':'Existing session ownership blocks activation. Inspect m lease.',
                    'Active or in-flight session requires investigation before component maintenance':'Active or in-flight work blocks activation. Inspect m recovery and the session before continuing.',
                    'Stale maintenance proposal':'Selection changed. Inspect c inventory and review a fresh proposal.',
                    'Invalid recovery trust state':'The administrative verification identity needs attention. Inspect m identity.',
                }
                raise ValueError(next((detail for reason,detail in reasons.items()
                                       if 'Error: '+reason in lines),
                                      'Engine refused maintenance ownership. Inspect m outer and m recovery.'))
            ready = json.loads(line)
            proc.selection = ready.get('selection')
            proc.target_confirmation = ready.get('target_confirmation') is True
            proc.repair_confirmation = ready.get('repair_confirmation') is True
            require(ready.get('ready') is True,'Engine maintenance readiness could not be established')
            yield proc
            completed = True
        finally:
            if proc.poll() is None:
                try:
                    if completed or not proc.publishing:
                        proc.stdin.write('done\n')
                        proc.stdin.flush()
                except BrokenPipeError:
                    pass
                proc.stdin.close()
            status = proc.wait(timeout=20)
            if completed:
                require(status == 0, 'Maintenance owner did not release cleanly; inspect retained evidence')


def inspect_state(tree,minimum_reader=1):
    marker = STATE/'instance.json'
    # Engine enrollment may precede first execution; this absence of a store is
    # valid only while the Engine gate owns the established installation.
    instance = read(marker)
    if minimum_reader == 1 and 'executionStorage' not in instance:
        require(not (STATE/'invocations').exists() and not (STATE/'sessions').exists(),
                'Unmarked execution store; inspect before continuing')
        return None
    output = subprocess.run(['node',tree/'tools/engine/recovery-admin.js','status',STATE],env=clean_env(),
                            capture_output=True,check=True,text=True,timeout=30)
    report = json.loads(output.stdout)
    require(report['installation'] == instance['id'] and type(report['storage_version']) is int
            and report['storage_version'] == minimum_reader
            and report['errors'] == [] and report['identity']['state'] != 'invalid',
            'State reader refused existing recovery history')
    history = {k:report[k] for k in ('installation','storage_version','identity','holds','receipts')}
    if minimum_reader == 2:
        evidence = report.get('provenance')
        require(isinstance(evidence,dict) and set(evidence) == {'count','sha256'}
                and type(evidence['count']) is int and evidence['count'] >= 0,
                'Reader did not verify private authority history')
        identifier(evidence['sha256'])
        history['provenance'] = evidence
    return history


def publish(gen,current):
    write_json(STORE/'active.json',dict(format=1,current=gen,previous=current))


class WithdrawnTargetError(ValueError):
    def __init__(self, edition):
        super().__init__('Target selects a security-withdrawn Node: '+edition+'. Selection retained.')
        self.edition = edition


def target_confirmation(current, target):
    expected = dict(target=target,policy=current['policy'],minimum_reader=current['minimum_reader'])
    if current['format'] == 4:
        expected['admission_reader'] = current['admission_reader']
    return expected


def check_target(owner,command,target,current,item):
    owner.stdin.write(command+' '+target+'\n')
    owner.stdin.flush()
    line = owner.stdout.readline()
    require(line, 'Engine target admission unavailable; selection retained')
    reply = json.loads(line)
    if reply == {'error':'ADMISSION_HISTORY_READER'}:
        raise ValueError('Target reader could not verify the required admission or private authority history; selection retained')
    if isinstance(reply,dict) and set(reply) == {'error','edition'} and reply['error'] == 'ADMISSION_WITHDRAWN':
        edition = reply['edition']
        if isinstance(edition,str) and edition in item['selected'] and edition not in item['withdrawn']:
            raise WithdrawnTargetError(edition)
    require(reply == target_confirmation(current,target),
            'Engine refused target admission; inspect security status and review again')


def check_review(args,current):
    require(not args.expected_current or current['current'] == identifier(args.expected_current),
            'Selection changed since review')
    revision = args.expected_policy_revision
    digest = args.expected_policy_sha256
    if current['format'] in (2,3,4):
        require(args.expected_current == current['current'] and revision == str(current['policy']['revision'])
                and digest == current['policy']['sha256'],
                'Security policy changed or the reviewed policy head is missing; review again')
    else:
        require(revision is None and digest is None, 'Reviewed security policy is missing; inspect before continuing')


def change(args,current):
    previous = current['current']
    require(previous, 'Initialize or migrate this installation first')
    check_review(args,current)
    target = args.generation if args.command == 'activate' else current['previous']
    require(target and target != previous,'No distinct selected generation for this action')
    item = plan(target)
    if args.command == 'activate':
        require(item['base'] == previous,'Stale preparation; prepare against the current selection')
    # Both trees stay immutable. Verify before invoking any code from either.
    check_tree(root(target),item)
    check_tree(root(previous),plan(previous))
    with gate(root(previous),args.command,previous) as owner:
        require(selection(for_inspection=True) == current, 'Selection changed during maintenance')
        current_caller(previous)
        protected = current['format'] in (2,3,4)
        if protected:
            require(owner.selection == current, 'Engine owner did not confirm the reviewed security policy')
            require(owner.target_confirmation, 'Engine lacks final target confirmation; selection retained')
            check_target(owner,'validate-target',target,current,item)
        reader = current.get('minimum_reader',1)
        require(inspect_state(root(previous),reader) == inspect_state(root(target),reader),
                'Target reader disagrees about live administrative history; activation refused')
        if protected:
            check_target(owner,'confirm-target',target,current,item)
        else:
            readiness(root(target),item)
        require(owner.poll() is None,'Maintenance helper exited')
        require(selection(for_inspection=True) == current, 'Selection changed before publication')
        owner.publishing = True
        write_json(STORE/'active.json', dict(current,current=target,previous=previous))
    return dict(generation=target,state='active')


def establish_provenance(args,current):
    require(current['format'] in (2,3,4) and args.generation == current['current']
            and current['policy'] == {'revision':args.revision,'sha256':args.policy_pin},
            'Generation or security head changed; inspect before establishing the history floor')
    item = plan(args.generation)
    require(item['index'] == args.index_pin, 'Selected generation differs from the independently reviewed index')
    tree = root(args.generation)
    check_tree(tree,item)
    require(selection(for_inspection=True) == current, 'Selection changed during verification')
    result = subprocess.run([trusted_program('node'),tree/'tools/engine/component-admin.js',
                             'establish-provenance',args.generation,str(args.revision),args.policy_pin],
                            env=clean_env(),capture_output=True,text=True,timeout=120)
    require(result.returncode == 0, 'History floor was not confirmed; inspect the retained owner and exact transition')
    reply = json.loads(result.stdout)
    expected = dict(current,format=4 if current['format'] == 4 else 3,minimum_reader=2)
    require(isinstance(reply,dict) and reply.get('selection') == expected
            and selection(for_inspection=True) == expected,
            'History transition acknowledgement differs from selected generation')
    return reply


def enroll_official_root(authority_path, expected_pin, current):
    data = objects.limited_file(authority_path,4096)
    require(objects.digest(data) == identifier(expected_pin), 'Official installation authority digest mismatch')
    descriptor = objects.decode(data)
    require(descriptor.get('mode') == 'official-pnap', 'Official bootstrap requires PNAP authority')
    path = STORE/'installation-authority.json'
    if os.path.lexists(path):
        secure(path)
        require(path.read_bytes() == data, 'Installation belongs to another authority')
    else:
        require(not current['current'] and not os.path.lexists(STATE/'instance.json'),
                'Existing installation requires separate recovery or migration')
        replace(path,data)


def initialize(args,current):
    previous = current['current']
    if args.command == 'init':
        if not previous:
            require(not any(os.path.lexists(p) for p in
                            (STORE/'installation-authority.json', STORE/'bootstrap.json', STATE/'instance.json')),
                    'Incomplete enrollment or mismatched installation locations. Preserve the store and inspect recovery.')
        enroll_official_root(args.authority,args.authority_pin,current)
        if previous:
            item = plan(previous)
            require(item['index'] == args.digest,
                    'Existing installation uses a different index. Reopen the permanent Launcher for managed updates.')
            tree = root(previous)
            check_tree(tree,item)
            require(trusted_entry() == (HERE/'component-entry.py').read_bytes() and os.access(ENTRY,os.X_OK),
                    'Permanent entry is incomplete. Inspect the installation and use supported repair.')
            report = subprocess.run([trusted_program('node'),tree/'tools/engine/component-admin.js','authority-info'],
                                    env=clean_env(),capture_output=True,timeout=30)
            require(report.returncode == 0 and json.loads(report.stdout) ==
                    {'protocol':1,'authority_sha256':args.authority_pin},
                    'Installation enrollment is inconsistent. Check the data and state locations and inspect recovery.')
            inspect_state(tree,current.get('minimum_reader',1))
            require(selection(for_inspection=True) == current,'Selection changed during inspection. Inspect again.')
            return dict(generation=previous,state='already-installed',securityEstablished='policy' in current)
    is_migration = args.command == 'migrate'
    identity = str(args.install) if is_migration else None
    origin = {'install':identity,'index':args.digest}
    if is_migration:
        legacy_nodes(args.install)
        origin['original'] = retain_legacy(args.install,args.legacy_media,args.legacy_pin)
    if previous:
        require(read(STORE/'bootstrap.json') == origin and current['previous'] is None
                and plan(previous)['index'] == args.digest, 'Installation already managed; use prepare or rollback')
        check_tree(root(previous),plan(previous))
        with gate(root(previous),'activate',previous) as owner:
            owner.publishing = True
            bootstrap()
        return dict(generation=previous,state='active')
    entry = trusted_entry()
    if not is_migration:
        require(entry is None and not any((DATA/'installations').glob('*/launcher-product.json')),
                'Existing legacy installation; choose migrate with its original media')
    selected,withdrawn = legacy_nodes(args.install) if is_migration else ({},[])
    original = selected.copy(), sorted(withdrawn)
    gen,item = acquisition(args,selected,set(withdrawn),None,migration=is_migration)
    if (STORE/'bootstrap.json').exists():
        require(read(STORE/'bootstrap.json') == origin,'An interrupted bootstrap has different inputs')
    write_json(STORE/'bootstrap.json',origin)
    with gate(root(gen),'enroll',None) as owner:
        require(selection() == EMPTY and trusted_entry() == entry,'Bootstrap inputs changed')
        if is_migration:
            require(legacy_nodes(args.install) == original,'Legacy inventory changed during preparation')
        readiness(root(gen),item)
        new_observation = inspect_state(root(gen))
        if is_migration and new_observation is not None:
            # The trusted managed reader must accept the extant state. Do not
            # execute an old installation merely because its receipt exists.
            require(new_observation['installation'] == read(STATE/'instance.json')['id'],
                    'Existing administrative identity changed')
        require(owner.poll() is None,'Maintenance helper exited')
        owner.publishing = True
        publish(gen,None)
        bootstrap()
    return dict(generation=gen,state='active')


def repair(args,current):
    gen = identifier(current['current'])
    item = plan(gen)
    protected = current['format'] in (2,3,4)
    if protected:
        require(args.media and args.digest, 'Use verified offline repair media and its independently trusted index digest')
    if args.media or args.digest:
        require(args.media and args.digest == item['index'],'Use the selected generation’s exact trusted index')
        objects.acquire(STORE,args.media/'component-index.json',args.digest,args.media,selected=item['selected'])
    # Build a clean, authenticated sibling before invoking the gate. The
    # actual gate must be run from verified software; damaged authority
    # code requires separately verified installation media.
    tmp = Path(tempfile.mkdtemp(dir=STORE/'staging'))
    retain_staging = False
    try:
        fresh = tmp/'repaired'
        build_tree(item,fresh)
        check_tree(fresh,item)
        ref = snapshot(fresh)
        # The Engine's offline gate accepts an authenticated reader outside the
        # damaged active tree. Execute only the freshly verified repair copy.
        with gate(fresh,'repair',gen) as owner:
            require(selection(for_inspection=True) == current,'Selection changed before repair')
            if protected:
                require(owner.repair_confirmation and owner.selection == current,
                        'Engine lacks matching protected repair confirmation; installation retained')
                owner.stdin.write('confirm-repair '+gen+'\n')
                owner.stdin.flush()
                line = owner.stdout.readline()
                require(line and json.loads(line) == dict(target_confirmation(current,gen),operation='restore-bytes'),
                        'Engine refused protected repair; installation retained')
            else:
                readiness(fresh,item)
            require(owner.poll() is None and selection(for_inspection=True) == current,
                    'Ownership or selection changed before repair')
            # Linux rename exchange preserves the old and repaired trees even
            # across a crash. A stale generation is never repaired in-place.
            exchange = ctypes.CDLL(None,use_errno=True).renameat2
            retain_staging = True
            owner.publishing = True
            if exchange(-100,os.fsencode(fresh),-100,os.fsencode(root(gen)),2):
                raise OSError(ctypes.get_errno(),'Atomic generation exchange failed')
            sync_dir(root(gen).parent)
            sync_dir(tmp)
            saved = STORE/'quarantine'/Path(tmp).name
            os.rename(fresh,saved)
            sync_dir(fresh.parent)
            sync_dir(saved.parent)
            write_json(STORE/'verified'/(gen+'.json'),ref)
            retain_staging = False
    finally:
        if not retain_staging:
            # Before exchange this is our disposable, read-only assembled copy.
            # After a successful exchange the prior tree is already in quarantine.
            for directory, _, _ in os.walk(tmp):
                os.chmod(directory, 0o700, follow_symlinks=False)
            shutil.rmtree(tmp)
    return dict(generation=gen,state='active',repair='bytes-restored') if protected else dict(generation=gen,state='active')


def software_inventory(item, index):
    versions = {}
    for archive in index['launcher']['artifacts']:
        name = archive['file']
        version = index['launcher']['componentSources'][name]['version']
        family = name.split('/', 1)[0]
        if family in ('integrations', 'dependencies'):
            family = name.split('/', 1)[1].split('-', 1)[0]
        versions[family] = version+' ('+archive['sha256'][:12]+')'
    for edition, receipt in item['selected'].items():
        status = 'withdrawn' if edition in item['withdrawn'] else 'installed'
        versions[edition] = status+' ('+receipt[:12]+')'
    return versions


def version_changes(current, proposed):
    return [{'component':key,'before':current.get(key),'after':proposed.get(key)}
            for key in sorted(current.keys() | proposed.keys()) if current.get(key) != proposed.get(key)]


def stage_security_status(source, pin, signature=None):
    """Retain authenticated input. Only the Engine may accept a policy head."""
    identifier(pin)
    name = 'component-security-status.json'
    if source.startswith('github:'):
        tag = source.removeprefix('github:')
        require(objects.RELEASE_TAG.fullmatch(tag), 'Invalid security status release tag')
        trusted_program('gh')
        with tempfile.TemporaryDirectory(dir=STORE/'staging') as tmp:
            path = Path(tmp)/name
            objects.download_asset(tag,name,path,pin,objects.MAX_INDEX,time.monotonic()+120)
            data = objects.limited_file(path,objects.MAX_INDEX)
    else:
        path = Path(source)
        require(path.is_absolute(), 'Supply an absolute security status file or github:TAG')
        data = objects.limited_file(path,objects.MAX_INDEX)
    require(objects.digest(data) == pin, 'Security status differs from the independently trusted digest')
    objects.decode(data)
    # Signed proposals are immutable pairs. An invalid signature for known
    # status bytes gets its own name and cannot replace acknowledged evidence.
    if signature is not None:
        sig = objects.limited_file(signature,64)
        require(len(sig) == 64,'Expected a detached Ed25519 security status signature')
        folder = objects.private_dir(STORE/'status-pending',create=True)
        sig_pin = objects.digest(sig)
        retain_input(folder/pin,data)
        retain_input(folder/(sig_pin+'.sig'),sig)
        sync_dir(STORE)
        return {'state':'pending','sha256':pin,'signature_sha256':sig_pin}
    folder = objects.private_dir(STORE/'status-inputs',create=True)
    retain_input(folder/pin,data)
    sync_dir(STORE)
    return {'state':'staged','sha256':pin}


def retain_input(path,data):
    # All staging callers hold staging.lock. The Engine only reads proposals.
    if os.path.lexists(path):
        require(objects.limited_file(path,len(data),cached=True) == data,
                'Retained security input is damaged; inspect before recovery')
    else:
        replace(path,data,0o400)


class PromotionRefused(ValueError):
    def __init__(self,code,effect,head):
        self.reply = {'error':'Security refresh refused. Inspect current security status.',
                      'code':code,'effect':effect,'head':head}
        super().__init__(self.reply['error'])


def refresh_offline(args, cur):
    require(cur['current'], 'Initialize the installation first')
    authority = read(STORE/'installation-authority.json')
    if not isinstance(authority,dict) or authority.get('mode') != 'official-pnap':
        raise PromotionRefused('ADMISSION_AUTHORITY','indeterminate',None)
    proposal = stage_security_status(str(args.source),args.digest,args.signature)
    status = read(STORE/'status-pending'/args.digest)
    require(isinstance(status,dict),'Expected a security status object')
    if status.get('purpose') != 'production':
        raise PromotionRefused('ADMISSION_AUTHORITY','indeterminate',None)
    tree = root(cur['current'])
    check_tree(tree,plan(cur['current']))
    base = cur.get('policy')
    command = [trusted_program('node'),tree/'tools/engine/component-admin.js','promote-pending',
               cur['current'],str(base['revision']) if base else '0',base['sha256'] if base else '-',
               args.digest,proposal['signature_sha256']]
    unknown = PromotionRefused('ADMISSION_UNAVAILABLE','indeterminate',None)
    try:
        result = subprocess.run(command,env=clean_env(),capture_output=True,timeout=120)
        if result.returncode or len(result.stdout) > 1024:
            raise unknown
        reply = json.loads(result.stdout)
        if not isinstance(reply,dict):
            raise unknown
        head = reply.get('head')
        if head is not None and not (isinstance(head,dict) and set(head) == {'revision','sha256'} and
                type(head['revision']) is int and 0 < head['revision'] <= 2**53-1 and
                isinstance(head['sha256'],str) and re.fullmatch('[0-9a-f]{64}',head['sha256'])):
            raise unknown
        if reply.get('state') == 'refused':
            code = reply.get('code')
            effect = reply.get('effect')
            if (code not in ('ADMISSION_SIGNATURE','ADMISSION_AUTHORITY','ADMISSION_EXPIRED','ADMISSION_STALE',
                             'ADMISSION_BUSY','ADMISSION_RECOVERY','ADMISSION_PIN','ADMISSION_REQUIREMENT',
                             'ADMISSION_WITHDRAWN','ADMISSION_TIME','ADMISSION_FLOOR','ADMISSION_INVALID',
                             'ADMISSION_UNAVAILABLE') or
                    effect not in ('unchanged','changed','indeterminate') or
                    (effect == 'indeterminate' and head is not None) or
                    (effect == 'unchanged' and head != base) or (effect == 'changed' and head == base)):
                raise unknown
            raise PromotionRefused(code,effect,head)
        if reply.get('state') != 'acknowledged' or head != {'revision':status.get('revision'),'sha256':args.digest}:
            raise unknown
        observed = selection(for_inspection=True)
        if observed['current'] != cur['current'] or observed.get('policy') != head:
            raise unknown
        return head
    except (OSError,subprocess.SubprocessError,json.JSONDecodeError,UnicodeDecodeError):
        raise unknown from None


def official_offers(cur, index_pin):
    """Read the installed Engine's authenticated offer set without loading a Node."""
    require(cur.get('policy') and cur.get('current'), 'Official security status unavailable; inspect c security')
    tree = root(cur['current'])
    check_tree(tree, plan(cur['current']))
    result = query_offers(tree, cur, index_pin)
    require(selection(for_inspection=True) == cur, 'Component selection changed; browse again')
    return result


def verified_json(folder,pin):
    identifier(pin)
    raw=objects.limited_file(folder/pin,8*1024**2,cached=True)
    require(objects.digest(raw)==pin,'Local record digest mismatch')
    return objects.decode(raw)


def local_data(status):
    if not status['status']:
        return {},{},{}
    packet=verified_json(STATE/'local-admission',status['status']['sha256'])
    index=verified_json(STORE/'local/indexes',packet['index_sha256'])
    require(index['installation']==status['installation'],'Local installation mismatch')
    rows=verified_json(STORE/'local/decisions',index['decisions_sha256'])
    return rows,packet['subjects'],packet['history']


def local_manager(args,cur):
    local=objects.private_dir(STORE/'local',create=True)
    head=local_kernel(cur,'local-status')
    context=dict(generation=cur['current'],official_sha256=cur['policy']['sha256'],local_base=head['base'] or '-')
    rows,subjects,history=local_data(head)
    if args.command=='local-inventory':
        return dict(context=context,decisions=[{k:r[k] for k in ('edition','receipt','zip_sha256','state')} for r in rows.values()])
    require([args.generation,args.official_sha256,args.local_base]==list(context.values()),'Reviewed local context changed')
    op=args.command
    pending=objects.private_dir(local/'pending',create=True)
    indexes=objects.private_dir(local/'indexes',create=True)
    decisions=objects.private_dir(local/'decisions',create=True)
    generations=objects.private_dir(local/'generations',create=True)
    def blob(folder,data,suffix=''):
        pin=objects.digest(data)
        replace(folder/(pin+suffix),data,0o400)
        return pin
    def crypto(*cmd):
        process=subprocess.run([trusted_program('openssl'),*cmd],capture_output=True,env=clean_env(),timeout=30)
        require(process.returncode==0,'Local operator signing operation failed')
        return process.stdout
    key=local/'operator-ed25519.pem'
    if op=='local-trust':
        item=objects.review_local_zip(STORE,args.target)
        ed=item['edition']
        require(item['receipt']==args.receipt and item['details']['evidence_sha256']==args.evidence,'Package or evidence changed since review')
        official=verified_json(STATE/'component-policy',context['official_sha256'])
        require(all(v['edition']!=ed and k!=args.receipt for k,v in official['history'].items()),'Official identity reserved')
        require(ed not in rows or rows[ed]['state']=='revoked' and rows[ed]['receipt']==args.receipt,'Edition already managed')
        rows[ed]=dict(edition=ed,receipt=args.receipt,zip_sha256=args.target,evidence=args.evidence,state='trusted')
    else:
        ed=args.target
        require(ed in rows and rows[ed]['receipt']==args.receipt,'Review the exact local receipt')
        row=rows[ed]
        require(row['state'] in (('trusted',) if op=='local-activate' else ('trusted','active')),'Local decision changed')
        row['state']='active' if op=='local-activate' else 'revoked'
    if not head['authority']:
        require(op=='local-trust','Missing local authority')
        if not key.exists():
            replace(key,crypto('genpkey','-algorithm','ed25519'))
        secure(key)
        der=crypto('pkey','-in',key,'-pubout','-outform','DER')
        descriptor=dict(format=1,issuer='Installation operator',mode='standalone-operator',
                        scope='local/'+head['installation']+'/'+str(head['sequence']+1),
                        root_sha256=objects.digest(der),spki=base64.b64encode(der).decode())
        pin=blob(pending,objects.document(descriptor))
        head=local_kernel(cur,'local-enroll',cur['current'],context['official_sha256'],context['local_base'],pin)
    secure(key)
    rev=(head['status'] or {}).get('revision',0)+1
    row=rows[ed]
    event_pin=objects.digest(objects.document(dict(operation=op,context=context,review=row)))
    if op=='local-activate':
        ev=verified_json(STORE/'local-staging/evidence',row['evidence'])
        entry={k:ev[k] for k in ('product_receipt_sha256','binding_sha256','assignment','catalog','files','callers','requirements','assessment_sha256','native_boundary_sha256')}
        term={'kind':'persistent'}
        entry.update(producer='Local package review',reviewer='Installation operator',disposition='admitted',owner_disposition_sha256=event_pin,validity=term)
        events=history.setdefault(row['receipt'],dict(edition=ed,events=[]))['events']
        event=dict(revision=rev,action='reinstate' if events else 'admit',disposition_sha256=event_pin,validity=term)
        if events:event['withdrawn_revision']=events[-1]['revision']
        events.append(event)
        subjects[ed]=entry
    elif op=='local-revoke' and subjects.get(ed,{}).get('disposition')=='admitted':
        history[row['receipt']]['events'].append(dict(revision=rev,action='withdraw',disposition_sha256=event_pin))
        subjects[ed]=dict(product_receipt_sha256=row['receipt'],disposition='withdrawn',owner_disposition_sha256=event_pin)
    active={ed:{'receipt':r['receipt']} for ed,r in rows.items() if r['state']=='active'}
    idx=dict(format=1,installation=head['installation'],nodes=active,decisions_sha256=blob(decisions,objects.document(rows)))
    indexpin=blob(indexes,objects.document(idx))
    final=generations/indexpin
    if not final.exists():
        with tempfile.TemporaryDirectory(dir=generations) as tmp:
            target=Path(tmp)/'generation';target.mkdir(mode=0o700)
            nodes=target/'nodes';nodes.mkdir(mode=0o700)
            for edition in active:
                r=rows[edition];cache=STORE/'local-staging'
                with objects.regular_file(cache/r['zip_sha256'],cached=True) as src, ZipFile(src) as z:
                    raw=z.read(next(n for n in z.namelist() if n.count('/')==1 and n.endswith('/product.json')))
                objects.materialize_local_node(cache,dict(receipt=r['receipt'],productJson=raw.decode()),edition,nodes)
                measured={str(f.relative_to(target)):objects.digest(f.read_bytes()) for f in (nodes/edition).rglob('*') if f.is_file()}
                require(measured==subjects[edition]['files'],'Local payload differs from review evidence')
            nodes.chmod(0o500);os.rename(target,final);final.chmod(0o500);sync_dir(generations)
    official=verified_json(STATE/'component-policy',context['official_sha256'])
    packet=dict(format=2,reader=2,issuer=head['authority']['issuer'],scope=head['authority']['scope'],purpose='operator',revision=rev,
                issued_at=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z'),
                index_sha256=indexpin,subjects=subjects,history=history,common_files=official['common_files'],verifier_sha256=official['verifier_sha256'])
    data=objects.document(packet);pin=blob(pending,data)
    with tempfile.NamedTemporaryFile(dir=pending) as msg:
        msg.write(b'parametric-admission/v2\0standalone-operator\0'+data);msg.flush()
        signature=crypto('pkeyutl','-sign','-rawin','-inkey',key,'-in',msg.name)
    sig=blob(pending,signature,'.sig')
    local_kernel(cur,'local-promote',cur['current'],context['official_sha256'],head['base'],pin,sig)
    return dict(state=row['state'],edition=ed,receipt=row['receipt'])


def local_kernel(cur, command, *arguments):
    check_tree(root(cur['current']),plan(cur['current']))
    reply = subprocess.run([trusted_program('node'),root(cur['current'])/'tools/engine/component-admin.js',
                            command,*arguments],env=clean_env(),capture_output=True,timeout=45)
    require(reply.returncode==0 and 0<len(reply.stdout)<=objects.MAX_INDEX,'Local Kernel unavailable')
    result = json.loads(reply.stdout)
    require(isinstance(result,dict),'Invalid local Kernel response')
    code = result.get('error')
    if code is not None:
        raise ValueError(code if isinstance(code,str) and re.fullmatch(r'ADMISSION_[A-Z_]{1,48}',code)
                         else 'Local Kernel refused')
    return result


def local_context(cur):
    status = local_kernel(cur,'local-status')
    require('base' in status and (status['base'] is None or objects.matches(objects.HASH,status['base'])),
            'Invalid local Kernel head')
    require(selection(for_inspection=True)==cur,'Selection changed since review')
    return dict(generation=cur['current'],official_sha256=cur['policy']['sha256'],local_base=status['base'] or '-')


def query_offers(tree, cur, index_pin):
    proc = subprocess.run([trusted_program('node'), tree/'tools/engine/component-admin.js', 'offers', index_pin],
                          capture_output=True, env=clean_env(), timeout=45)
    require(proc.returncode == 0 and len(proc.stdout) <= objects.MAX_INDEX,
            'Official Node eligibility unavailable; inspect c security')
    reply = json.loads(proc.stdout)
    require(isinstance(reply,dict), 'Invalid Engine eligibility reply')
    error = reply.get('error')
    if isinstance(error,str) and re.fullmatch(r'ADMISSION_[A-Z_]{1,48}',error):
        raise ValueError('Official Node eligibility refused ('+error+'); inspect c security')
    head = {'mode':'official-pnap','index_sha256':index_pin,**cur['policy']}
    receipts = reply.get('nodeOffers')
    require(reply.get('admission') == head and isinstance(receipts,dict),
            'Official security policy changed; browse again')
    return head, receipts


def available(media, digest):
    if str(media).startswith('github:'):
        tag = str(media).removeprefix('github:')
        require(objects.RELEASE_TAG.fullmatch(tag), 'Invalid private release tag')
        trusted_program('gh')
        with tempfile.TemporaryDirectory() as directory:
            indexfile = Path(directory)/'component-index.json'
            objects.download_asset(tag,indexfile.name,indexfile,digest,objects.MAX_INDEX,time.monotonic()+120)
            index = objects.load_index(indexfile,digest)
    else:
        index = objects.load_index(media/'component-index.json',digest)
    cur = selection(for_inspection=True)
    active = plan(cur['current']) if cur['current'] else {'selected':{},'withdrawn':[]}
    current = software_inventory(active,objects.read_index(STORE,active['index'])) if cur['current'] else {}
    eligible = index['qualification']['nodes']
    blockers = ['Missing exact compatible receipt for '+edition
                for edition, receipt in active['selected'].items() if eligible.get(edition) != receipt]
    result = {'state':'available','changes':version_changes(current,software_inventory(active,index)),
              'nodeOffers':[],'blockers':blockers}
    try:
        head, receipts = official_offers(cur,digest)
    except ValueError as error:
        # Keep the catalog inspectable while suppressing all executable offers.
        message = str(error)
        blockers.append(message if message.startswith('Official Node eligibility refused (ADMISSION_')
                        else 'Official Node eligibility unavailable; inspect c security')
        return result
    result['admission'] = head
    result['nodeOffers'] = [{'edition':edition,'receipt':receipt} for edition,receipt in sorted(eligible.items())
                            if edition not in active['selected'] and receipts.get(edition) == receipt
                            and index['nodes'].get(edition,{}).get('receipt') == receipt]
    return result


def inventory():
    cur = selection(for_inspection=True)
    result = {**cur,'prepared':[],'proposals':[],'rollbackProposal':None,'components':{},'nodes':[]}
    if not cur['current']:
        return result
    active = plan(cur['current'])
    index = objects.read_index(STORE,active['index'])
    source = STORE/'sources'/(active['index']+'.json')
    if source.exists():
        result.update(trustedSource=read(source)['source'],trustedIndex=active['index'])
    result['components'] = index['launcher']
    result['nodes'] = [{'edition':k,'receipt':v,'withdrawn':k in active['withdrawn']}
                       for k,v in active['selected'].items()]
    current = software_inventory(active,index)
    for filename in sorted((STORE/'plans').glob('*.json')):
        gen = filename.stem
        if gen == cur['current']:
            continue
        item = plan(gen)
        prepared = item['base'] == cur['current']
        if not prepared and gen != cur['previous']:
            continue
        proposed = software_inventory(item,objects.read_index(STORE,item['index']))
        proposal = {'generation':gen,'changes':version_changes(current,proposed)}
        if prepared:
            result['prepared'].append(gen)
            result['proposals'].append(proposal)
        if gen == cur['previous']:
            result['rollbackProposal'] = proposal
    require(selection(for_inspection=True) == cur,'Component selection changed; refresh inventory')
    return result


def inspect_selection():
    # Observe a completed publication without creating a lock, filling in missing
    # records or invoking any program from the tree under examination.
    path = STORE/'staging.lock'
    secure(path)
    fd = os.open(path,os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_SH | fcntl.LOCK_NB)
        cur = selection(for_inspection=True)
        current = identifier(cur['current'])
        item = plan(current)
        tree = root(current)
        check_tree(tree,item)
        require(snapshot(tree) == read(STORE/'verified'/(current+'.json')),
                'Selected files and startup verification inventory disagree')
        secure(ENTRY)
        expected = tree/'areas/E-runtime-infrastructure/distribution/component-entry.py'
        require(ENTRY.read_bytes() == expected.read_bytes() and os.access(ENTRY,os.X_OK),
                'Permanent entry requires separately verified bootstrap repair')
        require(selection(for_inspection=True) == cur,'Selection changed during inspection; inspect again')
        result = {'state':'verified','current':current,'previous':cur['previous']}
        if cur['format'] in (2,3,4):
            result.update(policy=cur['policy'],verificationScope='installed-files')
        return result
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command',required=True)
    commands.add_parser('inventory')
    commands.add_parser('inspect-selection')
    status = commands.add_parser('stage-security-status',help='stage independently pinned input for Engine review')
    status.add_argument('source')
    status.add_argument('digest',type=identifier)
    status.add_argument('--signature',type=Path)
    evidence = commands.add_parser('local-evidence')
    evidence.add_argument('source',type=Path)
    evidence.add_argument('digest',type=identifier)
    evidence.add_argument('receipt',type=identifier)
    commands.add_parser('local-inventory')
    for op in ('local-trust','local-activate','local-revoke'):
        cmd=commands.add_parser(op)
        cmd.add_argument('target')
        for name in ('receipt','generation','official_sha256'):
            cmd.add_argument(name,type=identifier)
        cmd.add_argument('local_base')
        if op=='local-trust':cmd.add_argument('evidence',type=identifier)
    commands.add_parser('local-context')
    commands.add_parser('local-list')
    commands.add_parser('local-review').add_argument('digest',type=identifier)
    commands.add_parser('local-stage').add_argument('source',type=Path)
    refresh = commands.add_parser('refresh-offline')
    refresh.add_argument('source',type=Path)
    refresh.add_argument('digest',type=identifier)
    refresh.add_argument('signature',type=Path)
    preview = commands.add_parser('available')
    preview.add_argument('media',type=Path)
    preview.add_argument('digest',type=identifier)
    for name in ('init','migrate','prepare'):
        sub = commands.add_parser(name)
        if name == 'init':
            sub.add_argument('--authority',type=Path,required=True)
            sub.add_argument('--authority-pin',type=identifier,required=True)
        if name == 'migrate':
            sub.add_argument('install',type=Path)
            sub.add_argument('--legacy-media',type=Path,required=True)
            sub.add_argument('--legacy-pin',required=True)
        sub.add_argument('media',type=Path)
        sub.add_argument('digest')
        if name == 'prepare':
            sub.add_argument('--expected-current',type=identifier)
            sub.add_argument('--expected-policy-revision')
            sub.add_argument('--expected-policy-sha256',type=identifier)
        if name != 'migrate':
            for action in ('add-node','withdraw-node','restore-node'):
                sub.add_argument('--'+action,action='append',default=[])
    for name in ('activate','rollback'):
        sub = commands.add_parser(name)
        if name == 'activate':
            sub.add_argument('generation',type=identifier)
        sub.add_argument('--expected-current')
        sub.add_argument('--expected-policy-revision')
        sub.add_argument('--expected-policy-sha256',type=identifier)
    sub = commands.add_parser('establish-provenance',help='establish or resume the exact private history floor')
    sub.add_argument('generation',type=identifier)
    sub.add_argument('revision',type=int)
    sub.add_argument('policy_pin',type=identifier)
    sub.add_argument('index_pin',type=identifier)
    sub = commands.add_parser('repair')
    sub.add_argument('media',nargs='?',type=Path)
    sub.add_argument('digest',nargs='?')
    args = parser.parse_args()
    os.umask(0o077)
    if args.command == 'inventory':
        return inventory()
    if args.command == 'available':
        return available(args.media,args.digest)
    if args.command == 'inspect-selection':
        return inspect_selection()
    if args.command in ('init','migrate','activate','rollback','establish-provenance'):
        try:
            runtime_check()
        except ValueError as error:
            if args.command == 'activate':
                raise ValueError(str(error)+' Activation did not start. Your prepared generation is retained.') from None
            raise
    if args.command == 'init' and not os.path.lexists(STORE/'active.json'):
        require(not os.path.lexists(ENTRY) and not os.path.lexists(STATE/'instance.json'),
                'Existing entry or Engine state without an active selection. Check XDG locations and inspect recovery or legacy migration.')
    if str(getattr(args,'media','')).startswith('github:') and not (
            args.command == 'init' and os.path.lexists(STORE/'active.json')):
        trusted_program('gh')
    with staging(refresh=args.command == 'refresh-offline'):
        if args.command == 'stage-security-status':
            return stage_security_status(args.source,args.digest,args.signature)
        # Preparation materializes inert bytes. Only a compatible Engine owner
        # can validate a protected target and commit a format-2 transition.
        cur = selection(for_inspection=args.command.startswith('local-') or args.command in ('init','prepare','activate','rollback','repair','establish-provenance','refresh-offline'))
        current_caller(cur['current'])
        if args.command in ('local-inventory','local-trust','local-activate','local-revoke'):
            return local_manager(args,cur)
        if args.command == 'local-context':
            return local_context(cur)
        if args.command == 'local-evidence':
            return objects.local_evidence(STORE,args.source,args.digest,args.receipt)
        if args.command == 'local-review':
            return objects.review_local_zip(STORE,args.digest)
        if args.command == 'local-list':
            return objects.list_local_zips(STORE)
        if args.command == 'local-stage':
            return objects.stage_local_zip(STORE,args.source)
        if args.command == 'refresh-offline':
            return refresh_offline(args,cur)
        if args.command == 'establish-provenance':
            return establish_provenance(args,cur)
        if args.command in ('init','migrate'):
            return initialize(args,cur)
        if args.command == 'prepare':
            require(cur['current'],'Initialize or migrate before preparing an update')
            active = plan(cur['current'])
            gen,_ = acquisition(args,active['selected'].copy(),set(active['withdrawn']),cur['current'])
            return dict(generation=gen,state='prepared')
        if args.command == 'repair':
            return repair(args,cur)
        return change(args,cur)


if __name__ == '__main__':
    try:
        print(json.dumps(main()))
    except PromotionRefused as error:
        print(json.dumps(error.reply),file=sys.stderr)
        sys.exit(1)
    except WithdrawnTargetError as error:
        print(json.dumps({'error':str(error),'code':'ADMISSION_WITHDRAWN','edition':error.edition}),file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError, BadZipFile) as error:
        print(json.dumps({'error':str(error)[:512]}),file=sys.stderr)
        sys.exit(1)
