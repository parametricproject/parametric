"""Retain publisher-pinned component objects and materialize a native installation.

The controller owns execution exclusion, Node registration, activation and selection.
These functions only inspect bytes. A digest received independently of the media
authenticates the complete index, including the exact composition qualification.
"""
import contextlib
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import tarfile
import tempfile
import time
import zipfile


MAX_INDEX = 4 * 1024**2
MAX_ARCHIVE = 128 * 1024**2
MAX_EXPANDED = 256 * 1024**2
MAX_GENERATION = 1024**3
MAX_MEMBERS = 16384
CHUNK = 128 * 1024
HASH = re.compile(r'[0-9a-f]{64}')
COMMIT = re.compile(r'[0-9a-f]{40}')
EDITION = re.compile(r'[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+')
PART = re.compile(r'[A-Za-z0-9.@_+-]{1,255}')
VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def matches(pattern, value):
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def document(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def decode(data):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'Duplicate property in component metadata')
            result[key] = value
        return result
    result = json.loads(data, object_pairs_hook=unique)
    require(isinstance(result, dict), 'Expected a component metadata object')
    return result


def safe_name(name):
    require(isinstance(name, str) and len(name) <= 1024 and
            all(matches(PART, part) and part not in ('.', '..') for part in name.split('/')),
            'Unsafe component member path')
    return name


def private_dir(path, *, create=False):
    path = Path(path).absolute()
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    require(path.resolve() == path and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and not info.st_mode & 0o077, 'Expected a private owned component directory')
    return path


def sync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@contextlib.contextmanager
def regular_file(path, *, cached=False):
    path = Path(path).absolute()
    require(path.parent.resolve(strict=True) == path.parent, 'Unsafe component input parent')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode), 'Expected a regular component input')
        if cached:
            require(info.st_uid == os.getuid() and info.st_nlink == 1 and
                    stat.S_IMODE(info.st_mode) == 0o400, 'Unsafe retained component object')
        yield source


def limited_file(path, limit, *, cached=False):
    with regular_file(path, cached=cached) as source:
        data = source.read(limit + 1)
    require(len(data) <= limit, 'Component metadata exceeds size limit')
    return data


def check_tuple(value):
    require(isinstance(value, dict) and set(value) == {'engine_api','bc_contracts','engine_checkpoint','contract_tree'}
            and type(value['engine_api']) is int and value['engine_api'] == 1 and value['bc_contracts'] == 'v1'
            and value['contract_tree'] == '7ed5bc60b947032711bdf77a6c6f2fee2373b8c7'
            and matches(COMMIT, value['engine_checkpoint']), 'Unsupported Engine/API/contract compatibility tuple')


def check_artifacts(items):
    require(isinstance(items, list) and 0 < len(items) <= 64, 'Invalid component artifact count')
    names = set()
    for row in items:
        require(isinstance(row, dict) and row.get('kind') == 'package'
                and matches(HASH, row.get('sha256')) and type(row.get('bytes')) is int
                and 0 < row['bytes'] <= MAX_ARCHIVE, 'Invalid component artifact metadata')
        name = safe_name(row.get('file'))
        require(name.endswith('.tar.gz') and name not in names, 'Duplicate or unsupported component archive')
        names.add(name)


def node_product(edition, record):
    require(matches(EDITION, edition) and isinstance(record, dict) and set(record) in ({'receipt','productJson'}, {'receipt','productJson','envelope'})
            and isinstance(record['productJson'], str) and matches(HASH, record['receipt']),
            'Invalid reviewed Node record')
    if 'envelope' in record:
        outer = record['envelope']
        require(isinstance(outer,dict) and set(outer) == {'file','bytes','sha256'}
                and matches(PART,outer['file']) and outer['file'].endswith('.zip')
                and matches(HASH,outer['sha256']) and type(outer['bytes']) is int
                and 0 < outer['bytes'] <= MAX_ARCHIVE, 'Invalid original Node ZIP declaration')
    data = record['productJson'].encode()
    require(digest(data) == record['receipt'], 'Reviewed Node receipt mismatch for ' + edition)
    node = decode(data)
    require(node.get('format') == 1 and node.get('kind') == 'core-node' and matches(COMMIT, node.get('source'))
            and [node.get('id'),node.get('version')] == edition.split('@'), 'Invalid Node identity for ' + edition)
    check_tuple(node.get('compatibility'))
    check_artifacts(node.get('artifacts'))
    return node


def exact_dependencies(launcher, eligible):
    groups = {'engine':{}, 'launcher':{}, 'clients':{}, 'shared':{}}
    roles = {'engine':'engine', 'launcher':'launcher', 'integrations':'clients', 'dependencies':'shared'}
    for item in launcher['artifacts']:
        name = item['file']
        role = roles.get(name.split('/')[0])
        require(role and not (role == 'engine' and not name.startswith('engine/native-')),
                'Unsupported component role for ' + name)
        groups[role][name] = item['sha256']
    for singleton in ('engine', 'launcher'):
        require(len(groups[singleton]) == 1, 'Expected one native ' + singleton + ' archive')
        groups[singleton] = next(iter(groups[singleton].values()))
    require(groups['shared'], 'Missing shared runtime dependencies')
    return {**groups, 'nodes':dict(eligible), 'compatibility':launcher['compatibility']}


def validate_index(index):
    require(index.get('format') == 1 and index.get('kind') == 'parametric-component-index',
            'Unknown component index format')
    launcher = index.get('launcher')
    require(isinstance(launcher, dict) and matches(COMMIT, launcher.get('checkpoint'))
            and matches(VERSION, launcher.get('version')) and matches(VERSION, launcher.get('platform')),
            'Invalid Launcher identity')
    check_tuple(launcher.get('compatibility'))
    check_artifacts(launcher.get('artifacts'))
    names = {i['file'] for i in launcher['artifacts']}
    sources = launcher.get('componentSources')
    require(isinstance(sources,dict) and set(sources) == names, 'Missing component source declarations')
    for item in launcher['artifacts']:
        provenance = sources[item['file']]
        require(isinstance(provenance,dict) and matches(COMMIT, provenance.get('source'))
                and matches(VERSION, provenance.get('version')), 'Invalid component source or version')
        if item['file'].startswith('engine/'):
            require(provenance['source'] == launcher['compatibility']['engine_checkpoint'],
                    'Selected Engine source differs from component compatibility')
    nodes = index.get('nodes')
    require(isinstance(nodes, dict) and len(nodes) <= 128, 'Invalid Node inventory')
    for edition, record in nodes.items():
        node_product(edition, record)
    qualification = index.get('qualification')
    require(isinstance(qualification, dict) and isinstance(qualification.get('nodes'), dict),
            'Missing exact composition qualification')
    eligible = qualification['nodes']
    for edition, receipt in eligible.items():
        require(edition in nodes and nodes[edition]['receipt'] == receipt, 'Qualification Node receipt mismatch')
    require(qualification == exact_dependencies(launcher,eligible), 'Qualification differs from selected components')
    return index


def load_index(path, expected):
    require(matches(HASH, expected), 'Supply the independently reviewed component index SHA-256')
    data = limited_file(path, MAX_INDEX)
    require(digest(data) == expected, 'Component index differs from independently trusted digest')
    return validate_index(decode(data))


def write_index(index, path):
    validate_index(index)
    data = document(index)
    require(len(data) <= MAX_INDEX, 'Component index exceeds size limit')
    with Path(path).open('xb') as output:
        output.write(data)
    return digest(data)


def read_index(store, index_sha256):
    require(matches(HASH, index_sha256), 'Invalid component index digest')
    directory = private_dir(private_dir(store)/'indexes')
    data = limited_file(directory/index_sha256, MAX_INDEX, cached=True)
    require(digest(data) == index_sha256, 'Retained component index is corrupt')
    return validate_index(decode(data))


def validate_selection(index, selected=None, withdrawn=()):
    nodes = index['nodes']
    if selected is None:
        selected = {key:node['receipt'] for key,node in nodes.items()}
    require(isinstance(selected,dict), 'Expected exact Node edition/receipt selections')
    for edition, receipt in selected.items():
        require(matches(EDITION,edition) and edition in nodes and matches(HASH,receipt)
                and receipt == nodes[edition]['receipt'], 'Selected Node receipt is absent or changed')
        require(index['qualification']['nodes'].get(edition) == receipt,
                'Node edition lacks reviewed compatibility with this exact Engine and dependencies: ' + edition)
    require(set(withdrawn).issubset(selected), 'Withdrawn Node is absent from selected receipts')
    return selected


def composition_id(index_sha256, withdrawn=(), *, selected=None):
    require(matches(HASH,index_sha256), 'Invalid composition index digest')
    return digest(document({'index':index_sha256, 'selected':selected, 'withdrawn':sorted(set(withdrawn))}))


def copy_checked(source, output, size, pin):
    remaining = size
    checksum = hashlib.sha256()
    while remaining:
        data = source.read(min(CHUNK, remaining))
        require(data, 'Component input ended before declared size')
        checksum.update(data)
        if output is not None:
            output.write(data)
        remaining -= len(data)
    require(not source.read(1) and checksum.hexdigest() == pin, 'Component input digest or size mismatch: ' + pin)


def cache_valid(directory, pin, size):
    try:
        with regular_file(directory/pin, cached=True) as source:
            copy_checked(source, None, size, pin)
        return True
    except (ValueError, FileNotFoundError):
        return False


def retain(directory, source, size, pin):
    # A writer never opens an existing object for modification. Readers with a
    # verified snapshot can finish even during explicit repair of a corrupt cache.
    with tempfile.NamedTemporaryFile(dir=directory, prefix='.partial-', delete=False) as out:
        tmp = Path(out.name)
        try:
            copy_checked(source, out, size, pin)
            out.flush()
            os.fchmod(out.fileno(), 0o400)
            os.fsync(out.fileno())
            os.replace(tmp, directory/pin)
            sync_dir(directory)
        finally:
            tmp.unlink(missing_ok=True)


def acquire(store, index_path, expected_sha256, media=None, *, selected=None):
    data = limited_file(index_path, MAX_INDEX)
    require(matches(HASH, expected_sha256) and digest(data) == expected_sha256,
            'Component index differs from independently trusted digest')
    index = validate_index(decode(data))
    selected = validate_selection(index,selected)
    store = private_dir(store,create=True)
    objects = private_dir(store/'objects', create=True)
    indexes = private_dir(store/'indexes', create=True)
    artifacts = list(index['launcher']['artifacts'])
    for key in selected:
        record = index['nodes'][key]
        if 'envelope' in record:
            retain_envelope(objects,media,key,record)
        artifacts.extend(node_product(key,index['nodes'][key])['artifacts'])
    seen = {}
    for item in artifacts:
        pin, size = item['sha256'], item['bytes']
        if pin in seen:
            require(seen[pin] == size, 'Inconsistent size for a shared archive')
            continue
        seen[pin] = size
        if cache_valid(objects,pin,size):
            continue
        require(media is not None, 'Supply verified media for missing or corrupt '+item['file']+' '+pin)
        try:
            with regular_file(Path(media)/'media'/pin) as source:
                retain(objects,source,size,pin)
        except FileNotFoundError:
            raise ValueError('Missing component archive '+item['file']+' '+pin) from None
    if not cache_valid(indexes,expected_sha256,len(data)):
        retain(indexes,io.BytesIO(data),len(data),expected_sha256)
    sync_dir(store)
    return index


@contextlib.contextmanager
def checked_snapshot(path, row, *, cached=False):
    with tempfile.TemporaryFile() as snapshot, regular_file(path,cached=cached) as source:
        copy_checked(source,snapshot,row['bytes'],row['sha256'])
        snapshot.seek(0)
        yield snapshot


def retain_envelope(objects, media, edition, record):
    outer = record['envelope']
    pin = outer['sha256']
    components = node_product(edition,record)['artifacts']
    cached = cache_valid(objects,pin,outer['bytes'])
    if cached and all(cache_valid(objects,item['sha256'],item['bytes']) for item in components):
        return
    if cached:
        source = objects/pin
    else:
        require(media is not None, 'Supply verified original ZIP for '+edition+' '+pin)
        source = Path(media)/'media'/pin
        require(source.exists(), 'Missing original ZIP for '+edition+' '+pin)
    with checked_snapshot(source,outer,cached=cached) as snapshot, zipfile.ZipFile(snapshot) as archive:
        entries = archive.infolist()
        require(len(entries) <= 512 and sum(e.file_size for e in entries) <= MAX_EXPANDED,
                'Original ZIP exceeds component package limits')
        prefix = outer['file'][:-4] + '/'
        members = {}
        for entry in entries:
            require(entry.filename.startswith(prefix) and not entry.is_dir()
                    and stat.S_IFMT(entry.external_attr >> 16) in (stat.S_IFREG,0)
                    and not entry.flag_bits & 1 and entry.file_size <= MAX_ARCHIVE,
                    'Unsafe original Node ZIP member')
            name = safe_name(entry.filename[len(prefix):])
            require(name not in members, 'Duplicate original Node ZIP member')
            members[name] = entry
        require('product.json' in members and members['product.json'].file_size <= MAX_INDEX and
                archive.read(members['product.json']) == record['productJson'].encode(),
                'Original Node ZIP differs from reviewed receipt')
        for item in components:
            entry = members.get(item['file'])
            require(entry is not None and entry.file_size == item['bytes'], 'Missing declared archive in original ZIP')
            with archive.open(entry) as src:
                if cache_valid(objects,item['sha256'],item['bytes']):
                    copy_checked(src,None,item['bytes'],item['sha256'])
                else:
                    retain(objects,src,item['bytes'],item['sha256'])
        if not cached:
            snapshot.seek(0)
            retain(objects,snapshot,outer['bytes'],pin)


class BoundedTar:
    def __init__(self, raw):
        self.stream = raw
        self.remaining = MAX_EXPANDED

    def read(self, size):
        require(size >= 0, 'Unbounded tar read')
        data = self.stream.read(min(size,self.remaining+1))
        self.remaining -= len(data)
        require(self.remaining >= 0, 'Expanded archive exceeds size limit')
        return data


@contextlib.contextmanager
def archive_members(path, row, *, cached=False):
    with checked_snapshot(path,row,cached=cached) as snapshot, gzip.GzipFile(fileobj=snapshot,mode='rb') as compressed:
        bounded = BoundedTar(compressed)
        with tarfile.open(fileobj=bounded,mode='r|') as archive:
            seen = set()
            def members():
                for member in archive:
                    name = safe_name(member.name)
                    require(name not in seen and len(seen) < MAX_MEMBERS,
                            'Duplicate member or too many files in component archive')
                    seen.add(name)
                    require(member.type in (tarfile.REGTYPE,tarfile.AREGTYPE) and
                            not member.sparse and not member.mode & ~0o755 and member.mode & 0o400
                            and 0 <= member.size <= MAX_ARCHIVE,
                            'Unsafe type, mode or size for archive member '+name)
                    with archive.extractfile(member) as reader:
                        yield name,member.mode,member.size,reader
            yield members()
        # tarfile stops at the first end marker. Reject a hidden second archive
        # or nonzero data there, and force gzip CRC/trailer validation.
        require(not any(archive.fileobj.buf), 'Nonzero data after tar end marker')
        while data := bounded.read(CHUNK):
            require(not any(data), 'Nonzero data after tar end marker')


def build_index(launcher_dir, node_dirs, *, compatibility=None, reviewed_nodes=None, node_zips=None):
    """Publisher side. Callers authenticate the input release/ZIPs before issuance."""
    launcher_dir = Path(launcher_dir)
    manifest = decode(limited_file(launcher_dir/'distribution-manifest.json',MAX_INDEX))
    require(manifest.get('os') == 'linux' and manifest.get('architecture') == 'amd64'
            and manifest.get('engineModes') == ['native'] and manifest.get('container_packages') == []
            and all(item.get('kind') in ('package','guide') for item in manifest['artifacts']),
            'Expected a native-only Linux distribution')
    artifacts = [item for item in manifest['artifacts'] if item['kind'] == 'package']
    check_artifacts(artifacts)
    launch = [row for row in artifacts if row['file'].startswith('launcher/')]
    require(len(launch) == 1, 'Expected one Launcher archive')
    descriptor = None
    with archive_members(launcher_dir/launch[0]['file'],launch[0]) as members:
        for filename,_,size,src in members:
            if filename == 'launcher-product.json':
                require(size <= MAX_INDEX,'Oversized Launcher descriptor')
                descriptor = decode(src.read())
    require(descriptor is not None and descriptor.get('engineModes') == ['native'],
            'Missing reviewed native Launcher descriptor')
    original = descriptor['compatibility']
    check_tuple(original)
    effective = original if compatibility is None else compatibility
    check_tuple(effective)
    require(effective['engine_checkpoint'] == manifest['engine_checkpoint'], 'Review the changed Engine source tuple')
    if effective != original:
        require(reviewed_nodes is not None, 'Review Node compatibility for the independent Engine change')
    sources = manifest.get('componentSources')
    if sources is None:
        sources = {item['file']:{
            'source':manifest['engine_checkpoint'] if item['file'].startswith('engine/') else manifest['checkpoint'],
            'version':Path(item['file']).name.removesuffix('.tar.gz'),
        } for item in artifacts}
    launcher = {k:manifest[k] for k in ('platform','version','checkpoint')}
    launcher.update(compatibility=effective, artifacts=artifacts, componentSources=sources)
    nodes, eligible = {}, {}
    denied = descriptor.get('incompatibleNodeReceipts',[])
    predecessor = descriptor.get('compatiblePredecessor',{})
    for directory in node_dirs:
        data = limited_file(Path(directory)/'product.json',MAX_INDEX)
        product = decode(data)
        key = product['id']+'@'+product['version']
        require(key not in nodes, 'Duplicate published Node edition')
        record = {'receipt':digest(data),'productJson':data.decode()}
        if node_zips and key in node_zips:
            path = Path(node_zips[key])
            with regular_file(path) as source:
                size = os.fstat(source.fileno()).st_size
                require(0 < size <= MAX_ARCHIVE, 'Oversized original Node ZIP')
                record['envelope'] = {'file':path.name,'bytes':size,'sha256':hashlib.file_digest(source,'sha256').hexdigest()}
        node_product(key,record)
        nodes[key] = record
        receipt = record['receipt']
        reviewed = descriptor.get('reviewedNodeEditions',{}).get(key,{})
        if reviewed_nodes is not None:
            supported = reviewed_nodes.get(key) == receipt
        else:
            supported = (product['compatibility'] == original or
                         (reviewed.get('receipt') == receipt and reviewed.get('compatibility') == product['compatibility']) or
                         (predecessor.get('receipts',{}).get(product['id']) == receipt and
                          predecessor.get('compatibility') == product['compatibility']))
        if receipt not in denied and supported:
            eligible[key] = receipt
    if reviewed_nodes is not None:
        require(eligible == reviewed_nodes, 'Blocked or missing Node in explicit qualification')
    return validate_index({'format':1,'kind':'parametric-component-index','launcher':launcher,
                           'nodes':nodes,'qualification':exact_dependencies(launcher,eligible)})


class Generation:
    """Expected bytes and source modes, independent of any installed inventories."""
    def __init__(self, directory, writing):
        self.root = directory
        self.writing = writing
        self.files = {}
        self.directories = {''}
        self.size = 0

    def file(self, name, source, size, mode):
        self.size += size
        require(self.size <= MAX_GENERATION and len(self.files) < MAX_MEMBERS * 4,
                'Generation exceeds installation limits')
        path = Path(name)
        parents = [p.as_posix() for p in path.parents if p != Path('.')]
        require(name not in self.directories and all(p not in self.files for p in parents),
                'File/directory collision at '+name)
        self.directories.update(parents)
        target = self.root/path
        write = self.writing and name not in self.files
        if write:
            target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        h = hashlib.sha256()
        remaining = size
        with (target.open('xb') if write else contextlib.nullcontext()) as output:
            while remaining:
                block = source.read(min(CHUNK,remaining))
                require(block, 'Truncated component member')
                h.update(block)
                if write:
                    output.write(block)
                remaining -= len(block)
            if write:
                output.flush()
                os.fchmod(output.fileno(), mode & 0o555)
                os.fsync(output.fileno())
        actual = (mode,h.hexdigest())
        require(name not in self.files or self.files[name] == actual, 'Conflicting archive member: '+name)
        self.files[name] = actual

    def bytes(self, name, data, mode=0o644):
        self.file(name,io.BytesIO(data),len(data),mode)

    def finish(self):
        if self.writing:
            for name in sorted(self.directories,key=lambda p:len(Path(p).parts),reverse=True):
                directory = self.root/name
                # Linux requires owner write on a directory being renamed
                # across parents, including staging -> generations/quarantine.
                # Keep only the generation root privately movable.
                directory.chmod(0o500 if name else 0o700)
                sync_dir(directory)
            return
        for name in self.directories:
            directory = self.root/name
            info = directory.lstat()
            require(directory.resolve() == directory and info.st_uid == os.getuid() and
                    stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == (0o500 if name else 0o700),
                    'Unsafe or changed generation directory: '+(name or '.'))
            with os.scandir(directory) as entries:
                for entry in entries:
                    relative = name+'/'+entry.name if name else entry.name
                    require(relative in self.files or relative in self.directories,
                            'Unexpected generation member: '+relative)
        for name,(mode,expected) in self.files.items():
            with regular_file(self.root/name) as source:
                info = os.fstat(source.fileno())
                require(info.st_uid == os.getuid() and info.st_nlink == 1 and
                        stat.S_IMODE(info.st_mode) == mode & 0o555 and
                        hashlib.file_digest(source,'sha256').hexdigest() == expected,
                        'Damaged generation member: '+name)


def effective_descriptor(raw, index, selected):
    descriptor = decode(raw)
    require(descriptor.get('format') == 1 and descriptor.get('engineModes') == ['native'],
            'Expected a native Launcher descriptor')
    check_tuple(descriptor.get('compatibility'))
    target = index['launcher']['compatibility']
    changed = descriptor['compatibility'] != target
    if changed:
        descriptor['compatibility'] = target
        descriptor.pop('compatiblePredecessor',None)
        descriptor.pop('reviewedNodeEditions',None)
    predecessor = descriptor.get('compatiblePredecessor',{})
    denied = descriptor.get('incompatibleNodeReceipts',[])
    require(isinstance(denied,list) and all(matches(HASH,r) for r in denied), 'Invalid receipt exclusion')
    for key, receipt in selected.items():
        require(receipt not in denied,'Node edition blocked by native Launcher: '+key)
        node = node_product(key,index['nodes'][key])
        old = descriptor.get('reviewedNodeEditions',{}).get(key,{})
        compat = node['compatibility']
        if (compat != target and old != {'compatibility':compat,'receipt':receipt}
                and not (predecessor.get('compatibility') == compat and
                         predecessor.get('receipts',{}).get(node['id']) == receipt)):
            descriptor.setdefault('reviewedNodeEditions',{})[key] = {'compatibility':compat,'receipt':receipt}
            changed = True
    return document(descriptor) if changed else raw


def materialize(tree, store, index, selected, withdrawn):
    objects = private_dir(private_dir(store)/'objects')
    launcher = index['launcher']
    raw_descriptor = None
    for row in launcher['artifacts']:
        with archive_members(objects/row['sha256'],row,cached=True) as members:
            for name,mode,size,src in members:
                require(name.split('/')[0] not in ('installation-identity.json','nodes'),
                        'Launcher component overlaps reserved installation metadata')
                if name == 'launcher-product.json':
                    require(not raw_descriptor and row['file'].startswith('launcher/') and size <= MAX_INDEX,
                            'Invalid Launcher descriptor source')
                    raw_descriptor = src.read(),mode
                else:
                    tree.file(name,src,size,mode)
    require(raw_descriptor is not None,'Missing Launcher descriptor')
    raw,mode = raw_descriptor
    tree.bytes('launcher-product.json',effective_descriptor(raw,index,selected),mode)
    tree.bytes('installation-identity.json',document({k:launcher[k] for k in ('platform','version','checkpoint')}))
    for edition, receipt in sorted(selected.items()):
        prefix = 'nodes/'+('.withdrawn-' if edition in withdrawn else '')+edition+'/'
        node = node_product(edition,index['nodes'][edition])
        binding = None
        for row in node['artifacts']:
            with archive_members(objects/row['sha256'],row,cached=True) as members:
                for name,mode,size,src in members:
                    require(name.split('/')[0] not in ('.product-digest','installation-files.json'),
                            'Node component overlaps reserved receipt or integrity metadata')
                    if Path(name).name == '.gitkeep':
                        require(size == 0,'Nonempty legacy directory marker')
                        continue
                    if name == 'node.json':
                        require(binding is None and size <= MAX_INDEX,'Duplicate or oversized Node binding')
                        raw = src.read()
                        binding = decode(raw)
                        tree.bytes(prefix+name,raw,mode)
                    else:
                        tree.file(prefix+name,src,size,mode)
        require(binding is not None and binding.get('format') == 1 and binding.get('engine_api') == 1 and
                binding.get('contracts') == 'v1' and [binding.get('id'),binding.get('version')] == edition.split('@'),
                'Invalid installed Node identity: '+edition)
        for kind in ('application','agent','panel'):
            named = binding.get(kind)
            require(isinstance(named,dict),'Missing '+kind+' binding')
            name = safe_name(named.get('file'))
            found = tree.files.get(prefix+name)
            require(found and found[1] == named.get('sha256'),'Invalid '+kind+' binding: '+edition)
        local = {name[len(prefix):]:info[1] for name,info in tree.files.items()
                 if name.startswith(prefix) and not name.startswith(prefix+'offline/')}
        tree.bytes(prefix+'installation-files.json',document(local))
        tree.bytes(prefix+'.product-digest',receipt.encode(),0o600)
    tree.finish()


def assemble(store, index_sha256, destination, withdrawn=(), *, selected=None):
    """Build a fresh generation. The caller activates or repairs by selection."""
    index = read_index(store,index_sha256)
    withdrawn = set(withdrawn)
    selected = validate_selection(index,selected,withdrawn)
    target = Path(destination).absolute()
    private_dir(target.parent)
    require(not os.path.lexists(target),'Generation destination must be fresh')
    # Publish only a complete tree; failure cleanup stays limited to this staging area.
    with tempfile.TemporaryDirectory(dir=target.parent,prefix='.compose-') as stage:
        candidate = Path(stage)/'tree'
        candidate.mkdir(mode=0o700)
        materialize(Generation(candidate,True),store,index,selected,withdrawn)
        candidate.rename(target)
        sync_dir(target.parent)
    return composition_id(index_sha256,withdrawn,selected=selected)


def verify(store, index_sha256, destination, withdrawn=(), *, selected=None):
    """Check every actual file, ownership, mode and directory against cached bytes."""
    index = read_index(store,index_sha256)
    withdrawn = set(withdrawn)
    selected = validate_selection(index,selected,withdrawn)
    target = Path(destination).absolute()
    require(target.resolve(strict=True) == target,'Unsafe generation root')
    materialize(Generation(target,False),store,index,selected,withdrawn)
    return composition_id(index_sha256,withdrawn,selected=selected)


RELEASE_REPOSITORY = 'github.com/parametricproject/parametric'
RELEASE_TAG = re.compile(r'v[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(?:-(?:dev|beta)\.[0-9]{1,5})?')


def download_asset(tag, name, target, expected, limit, deadline, *, size=None):
    # gh uses the operator's existing login and credential store. Never inherit
    # provider keys, token overrides, host overrides, shell hooks or user proxies.
    keep = ('HOME','PATH','LANG','XDG_CONFIG_HOME','XDG_RUNTIME_DIR','GH_CONFIG_DIR','DBUS_SESSION_BUS_ADDRESS')
    env = {key:os.environ[key] for key in keep if key in os.environ}
    env.update(GH_PROMPT_DISABLED='1',GH_NO_UPDATE_NOTIFIER='1',GH_NO_EXTENSION_UPDATE_NOTIFIER='1')
    args = ['gh','release','download',tag,'--repo',RELEASE_REPOSITORY,'--pattern',name,'--output','-']
    deadline = min(deadline,time.monotonic()+120)
    require(deadline > time.monotonic(),'Release download timed out')
    with target.open('xb') as output:
        try:
            child = subprocess.Popen(args,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL,start_new_session=True)
        except FileNotFoundError:
            raise ValueError('Install and authenticate GitHub CLI for component release downloads') from None
        try:
            result = hashlib.sha256()
            received = 0
            with selectors.DefaultSelector() as ready:
                ready.register(child.stdout,selectors.EVENT_READ)
                while True:
                    seconds = deadline-time.monotonic()
                    require(seconds > 0 and ready.select(seconds), 'Release download timed out')
                    data = os.read(child.stdout.fileno(),CHUNK)
                    if not data:
                        break
                    received += len(data)
                    require(received <= limit, 'Release asset exceeds its byte limit')
                    result.update(data)
                    output.write(data)
            status = child.wait(timeout=max(0,deadline-time.monotonic()))
            require(status == 0,'Release download failed; check GitHub CLI login, tag and asset availability')
            require((size is None or received == size) and result.hexdigest() == expected,
                    'Release asset digest or size mismatch: '+name)
        except BaseException:
            try:
                os.killpg(child.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait()
            raise
        finally:
            child.stdout.close()


def fetch_release(store, tag, pin, media, editions):
    """Explicitly fetch a pinned release into a fresh private offline bundle.

    Asset names are component-index.json and bare SHA-256 hex digests. Cache hits
    have no network dependency. A cached original Node ZIP can repair its members.
    The caller owns the temporary bundle and runs acquire through its normal path.
    """
    require(matches(RELEASE_TAG,tag) and matches(HASH,pin),'Expected a versioned release tag and reviewed SHA-256 pin')
    destination = private_dir(media,create=True)
    require(not any(destination.iterdir()), 'Release download requires an empty private directory')
    deadline = time.monotonic()+300
    with tempfile.TemporaryDirectory(dir=destination,prefix='.download-') as temp:
        stage = Path(temp)
        index_file = stage/'component-index.json'
        download_asset(tag,'component-index.json',index_file,pin,MAX_INDEX,deadline)
        index = load_index(index_file,pin)
        requested = {}
        for key in editions:
            require(matches(EDITION,key) and key in index['nodes'],'Requested Node missing from reviewed component index')
            requested[key] = editions[key] if isinstance(editions,dict) else index['nodes'][key]['receipt']
        validate_selection(index,requested)
        rows = list(index['launcher']['artifacts'])
        for key in requested:
            node = index['nodes'][key]
            if 'envelope' in node:
                rows.append(node['envelope'])
            else:
                rows.extend(node_product(key,node)['artifacts'])
        cache = Path(store)/'objects'
        if os.path.lexists(cache):
            private_dir(cache)
        needed = {}
        for row in rows:
            sha, size = row['sha256'],row['bytes']
            if not cache_valid(cache,sha,size):
                require(sha not in needed or needed[sha] == size,'Inconsistent size for a release asset')
                needed[sha] = size
        require(sum(needed.values()) <= MAX_GENERATION and len(needed) <= 256,
                'Requested release exceeds the bounded download capacity')
        inputs = stage/'media'
        inputs.mkdir(mode=0o700)
        for sha,size in needed.items():
            download_asset(tag,sha,inputs/sha,sha,size,deadline,size=size)
        inputs.rename(destination/'media')
        index_file.rename(destination/'component-index.json')
    return index


import shutil


def stage_local_zip(store, path, *, details=False):
    """Measure an untrusted package as data. No authority or selection is created."""
    require(path.is_absolute(), 'Supply an absolute ZIP path')
    private_dir(store)
    cache = private_dir(store/'local-staging', create=True)
    data = limited_file(path, MAX_ARCHIVE)
    pin = digest(data)
    with tempfile.TemporaryDirectory(dir=cache) as temporary:
        media = Path(temporary)/'media'
        media.mkdir(mode=0o700)
        (media/pin).write_bytes(data)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            require(len(entries) <= 512, 'Too many ZIP members')
            receipts = [e for e in entries if e.filename.count('/') == 1 and e.filename.endswith('/product.json')]
            require(len(receipts) == 1 and receipts[0].file_size <= MAX_INDEX, 'Expected one product receipt')
            raw = archive.read(receipts[0])
            product = decode(raw)
            edition = str(product.get('id'))+'@'+str(product.get('version'))
            envelope = dict(file=safe_name(receipts[0].filename.split('/')[0])+'.zip', bytes=len(data), sha256=pin)
        record = dict(receipt=digest(raw), productJson=raw.decode(), envelope=envelope)
        product = node_product(edition, record)
        retain_envelope(cache, Path(temporary), edition, record)
    seen = set()
    binding = None
    for artifact in product['artifacts']:
        with archive_members(cache/artifact['sha256'], artifact, cached=True) as members:
            for name, mode, size, reader in members:
                require(name not in seen, 'Overlapping component members')
                seen.add(name)
                if name == 'node.json':
                    require(size <= MAX_INDEX, 'Oversized Node binding')
                    binding = reader.read()
    require(binding is not None, 'Missing Node binding')
    definition = decode(binding)
    caps = definition.get('capabilities')
    require(definition.get('id') == product['id'] and definition.get('version') == product['version']
            and isinstance(caps, list) and 0 < len(caps) <= 512
            and all(isinstance(c, str) and matches(PART, c) for c in caps)
            and len(set(caps)) == len(caps), 'Invalid Node identity or capability declarations')
    markers = private_dir(cache/'reviewed-zips', create=True)
    marker = markers/pin
    if not marker.exists():
        with tempfile.NamedTemporaryFile(dir=markers, delete=False) as tmp:
            tmp.write(pin.encode('ascii'))
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o400)
            os.fsync(tmp.fileno())
        os.replace(tmp.name, marker)
        sync_dir(markers)
    result = dict(edition=edition, receipt=record['receipt'], zip_sha256=pin, binding_sha256=digest(binding),
                capabilities=caps, authority='local', state='staged')

    if details:
        sections = {}
        for key in ('application','agent','panel'):
            item = definition.get(key)
            require(isinstance(item,dict) and matches(HASH,item.get('sha256')), 'Invalid binding reference')
            sections[key] = dict(file=safe_name(item.get('file')),sha256=item['sha256'])
            if key != 'panel':
                identity = item.get('identity')
                require(isinstance(identity,str) and 0 < len(identity) <= 256, 'Invalid package identity')
                sections[key]['identity'] = identity
        result['details'] = dict(**sections,artifacts=product['artifacts'],effects=None,native_requirements=None,evidence_sha256=None)
        evidence = cache/'evidence'
        if evidence.exists():
            selector = private_dir(evidence)/(pin+'.selected')
            if selector.exists():
                selected = limited_file(selector,64,cached=True).decode('ascii')
                require(matches(HASH,selected), 'Invalid review input selector')
                raw = limited_file(evidence/selected, MAX_INDEX, cached=True)
                require(digest(raw)==selected, 'Review input digest mismatch')
                supplied = decode(raw)
                require(supplied.get('product_receipt_sha256')==record['receipt'] and
                        supplied.get('binding_sha256')==digest(binding), 'Review binding differs')
                result['details'].update(evidence_sha256=selected, effects={key:row['effects'] for key,row in supplied['catalog'].items()},
                                         native_requirements=supplied.get('native_requirements'))
    return result


def review_local_zip(store, pin, *, details=True):
    require(matches(HASH, pin), 'Invalid staged ZIP digest')
    cache = private_dir(store/'local-staging')
    markers = private_dir(cache/'reviewed-zips')
    require(limited_file(markers/pin, 64, cached=True) == pin.encode('ascii'), 'Invalid staging marker')
    with checked_snapshot(cache/pin, dict(bytes=(cache/pin).lstat().st_size, sha256=pin), cached=True) as snapshot:
        # Keep verified bytes independent of replacements to the cache path.
        with tempfile.TemporaryDirectory(dir=cache) as temporary:
            path = Path(temporary)/'candidate.zip'
            with path.open('xb') as output:
                shutil.copyfileobj(snapshot, output)
            return stage_local_zip(store, path, details=details)


def list_local_zips(store):
    cache = store/'local-staging'
    if not cache.exists() or not (private_dir(cache)/'reviewed-zips').exists():
        return {'staged': []}
    markers = private_dir(cache/'reviewed-zips')
    return {'staged': [review_local_zip(store, p.name, details=False) for p in sorted(markers.iterdir()) if matches(HASH, p.name)]}


def materialize_local_node(objects, record, edition, destination):
    """Caller holds the maintenance lock and owns a private unpublished generation."""
    product = node_product(edition, record)
    target = private_dir(destination)/edition
    target.mkdir(mode=0o700)
    for artifact in product['artifacts']:
        with archive_members(objects/artifact['sha256'], artifact, cached=True) as members:
            for name, mode, size, reader in members:
                if Path(name).name == '.gitkeep':
                    continue
                require(name != '.product-digest', 'Reserved Node member')
                member = target/name
                member.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with member.open('xb') as output:
                    shutil.copyfileobj(reader, output)
                    require(output.tell() == size, 'Incomplete local Node member')
                    output.flush()
                    os.fchmod(output.fileno(), 0o500 if mode & 0o111 else 0o400)
                    os.fsync(output.fileno())
    marker = target/'.product-digest'
    with marker.open('xb') as output:
        output.write(record['receipt'].encode('ascii'))
        output.flush()
        os.fchmod(output.fileno(), 0o400)
        os.fsync(output.fileno())
    for parent, dirs, files in os.walk(target, topdown=False):
        os.chmod(parent, 0o500)
        sync_dir(parent)
    sync_dir(destination)


def local_evidence(store, path, zip_pin, receipt):
    require(path.is_absolute(), 'Supply absolute review input path')
    candidate = review_local_zip(store, zip_pin, details=False)
    require(receipt == candidate['receipt'], 'Receipt changed since review')
    raw = limited_file(path, MAX_INDEX)
    record = decode(raw)
    require(record.get('product_receipt_sha256') == receipt and
            record.get('binding_sha256') == candidate['binding_sha256'], 'Review input identifies a different Node')
    catalog = record.get('catalog')
    require(isinstance(catalog, dict) and set(catalog) == set(candidate['capabilities']), 'Incomplete review catalog')
    for name, row in catalog.items():
        require(isinstance(row, dict) and row.get('operation') == name and row.get('approval') == 'always'
                and isinstance(row.get('effects'), list) and all(isinstance(e,str) and len(e)<=256 for e in row['effects'])
                and all(isinstance(row.get(k),dict) for k in ('input_schema','output_schema')), 'Invalid reviewed operation')
    requirements = record.get('native_requirements')
    require(requirements is None or isinstance(requirements,list) and len(requirements)<=64 and
            all(isinstance(v,str) and len(v)<=512 for v in requirements), 'Invalid native requirements')
    cache = private_dir(store/'local-staging')
    evidence = private_dir(cache/'evidence',create=True)
    pin = digest(raw)
    retain(evidence,io.BytesIO(raw),len(raw),pin)
    # The content object is immutable. The selector only chooses the input for a
    # subsequent review. Trust confirmation must compare the displayed digest.
    with tempfile.NamedTemporaryFile(dir=evidence, delete=False) as temp:
        temp.write(pin.encode())
        temp.flush()
        os.fchmod(temp.fileno(),0o400)
        os.fsync(temp.fileno())
    os.replace(temp.name,evidence/(zip_pin+'.selected'))
    sync_dir(evidence)
    return dict(evidence_sha256=pin, receipt=receipt, zip_sha256=zip_pin)
