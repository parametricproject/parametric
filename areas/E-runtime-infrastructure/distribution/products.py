"""Assemble an independent product from committed sources and its declared local archives."""
import argparse
from functools import cached_property
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

ROOT=Path(__file__).resolve().parents[3]
HERE=Path(__file__).resolve().parent
ENGINE='65076fd0750360113e80e54bb48c73ba91741426'
COMPAT={'engine_api':1,'bc_contracts':'v1','contract_tree':'7ed5bc60b947032711bdf77a6c6f2fee2373b8c7','engine_checkpoint':ENGINE}
SUCCESSOR='06ba9f4f6f7e94d3c6fbff6001d6a0bbd809f242'
SUCCESSOR_COMPAT={**COMPAT,'engine_checkpoint':SUCCESSOR}
DEV11_COMPAT={**COMPAT,'engine_checkpoint':'838afb54f1f574563e0ee57c95ce65eb4dc536c5'}
ENGINE_TREES={
    '3d205bd6c6c6018eeb1537e8080a2df9bdb31ace':COMPAT,
    '43fd777d10049c56757ed2ef44caf32d6819a8f7':SUCCESSOR_COMPAT,
    '65ec8e251007bebe5b0b3d8d5d716c42aafe8b02':DEV11_COMPAT,
}
NATIVE_RELEASES={
    '1.8.3-beta.4':(SUCCESSOR_COMPAT,{'file':'engine/native-1.5.0-dev.10.tar.gz',
        'sha256':'4ae44c47d4657db3cd132eb363f9e0e0287b47904f3343b95de48be3adb633a0'},115875),
    '1.8.3-beta.5':(DEV11_COMPAT,{'file':'engine/native-1.5.0-dev.11.tar.gz',
        'sha256':'f15903e32899bdf9d12ba33c8e1ea4094c4b8fc839d1c135ec1a0b36a841281b'},119960),
}
# Owner-reviewed product.json files for the issued predecessor Nodes. New
# products declare the selected Engine directly; this list never matches by name alone.
ISSUED_NODE_RECEIPTS={
    'freecad':'e0ee5148db9635523c17cd5f7c1d2fca734a6b191d012ea6513ad357fb927483',
    'gimp':'3621d87837175d7ad52d35ff6831a67fee456a2caca2140e017b8cda9bb1b3f8',
}
NATIVE_BETAS=('1.8.3-beta.1','1.8.3-beta.2','1.8.3-beta.3',*NATIVE_RELEASES)
BASE='8ff92e50911982c01d706a7acacd42f838eb0150ecc19391765fe77a500613f5'
# distribution-manifest.json in the accepted dev.3 SHA256SUMS above.
DEV3_MANIFEST_SHA256='d05ca563c845622252d15a26c354dfb7bdc14d6fde7298eb6cb3939324753dd2'
C='areas/C-application-execution'
D='areas/D-agent-definition'
A='areas/A-ai-orchestration'
E='areas/E-runtime-infrastructure/distribution'


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


def document(value):
    return (json.dumps(value,sort_keys=True,indent=2)+'\n').encode()


def git(*args):
    return subprocess.check_output(['git','-C',ROOT,*args],text=True).strip()


class Product:
    def __init__(self,directory,archive_dir,compatibility):
        self.directory=directory
        self.archive_dir=archive_dir
        self.compatibility=compatibility
        self.files=git('ls-files').splitlines()
        self.artifacts=[]

    @cached_property
    def dev3_manifest(self):
        path=self.archive_dir/'distribution-manifest.json'
        if not path.is_file():
            raise SystemExit(f'Dev.3 archive selectors require the accepted manifest at {path}')
        data=path.read_bytes()
        if hashlib.sha256(data).hexdigest()!=DEV3_MANIFEST_SHA256:
            raise SystemExit(f'Dev.3 manifest checksum mismatch: {path}')
        return json.loads(data)

    def record(self,name,kind):
        p=self.directory/name
        self.artifacts.append(dict(file=name,kind=kind,bytes=p.stat().st_size,sha256=sha(p)))

    def reuse(self,reference):
        if self.archive_dir is None:
            raise SystemExit(f'Missing archive inputs for {reference}. Supply --archive-dir DIR.')
        if isinstance(reference,str):
            matches=[item for item in self.dev3_manifest['artifacts'] if item['file'].startswith(reference)]
            if len(matches)!=1:
                raise SystemExit(f'Expected exactly one accepted dev.3 archive for {reference!r}')
            item=matches[0]
            kind=item['kind']
        else:
            if not isinstance(reference,dict) or set(reference)!={'file','sha256'}:
                raise SystemExit('An archive pin requires file and sha256')
            item=reference
            if not isinstance(item['file'],str) or not re.fullmatch(
                r'(?:[A-Za-z0-9_-][A-Za-z0-9_.-]*/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.tar\.gz',item['file']
            ):
                raise SystemExit('Expected a relative .tar.gz archive path in the recipe')
            if not isinstance(item['sha256'],str) or not re.fullmatch(r'[0-9a-f]{64}',item['sha256']):
                raise SystemExit(f'Invalid recipe SHA-256 for {item["file"]}')
            kind='package'

        name=item['file']
        source=self.archive_dir/name
        if not source.is_file():
            raise SystemExit(f'Missing required archive: {source}')
        path=self.directory/name
        path.parent.mkdir(parents=True,exist_ok=True)
        with source.open('rb') as src, path.open('xb') as dest:
            shutil.copyfileobj(src,dest)
        if sha(path)!=item['sha256']:
            raise SystemExit(f'Archive checksum mismatch: {name}')
        self.record(name,kind)

    def archive(self,name,prefixes,extra=None,exclude=()):
        members={f:ROOT/f for f in self.files if any(f==p or f.startswith(p+'/') for p in prefixes)
                 and not any(f==p or f.startswith(p+'/') for p in exclude)}
        members.update(extra or {})
        path=self.directory/name
        path.parent.mkdir(parents=True,exist_ok=True)
        with path.open('xb') as raw,gzip.GzipFile(filename='',fileobj=raw,mode='wb',mtime=0) as gz,tarfile.open(fileobj=gz,mode='w') as archive:
            for filename,source in sorted(members.items()):
                data=source if isinstance(source,bytes) else source.read_bytes()
                info=tarfile.TarInfo(filename)
                info.size=len(data)
                info.mode=0o755 if isinstance(source,Path) and source.stat().st_mode & 0o111 else 0o644
                archive.addfile(info,io.BytesIO(data))
        self.record(name,'package')

    def launcher(self,checkpoint,version):
        native_beta = version in NATIVE_BETAS
        successor = NATIVE_RELEASES.get(version)
        self.reuse(successor[1] if successor else 'engine/native-')
        if not native_beta:
            self.reuse('engine/engine-')
        self.reuse('dependencies/node24-')
        descriptor = {'format':1,'compatibility':self.compatibility}
        if successor:
            descriptor['compatiblePredecessor'] = {
                'compatibility':COMPAT, 'receipts':ISSUED_NODE_RECEIPTS}
        if native_beta:
            descriptor['engineModes'] = ['native']
            # Issued FreeCAD dev.1 and dev.2 wheelhouses both pin the affected telemetry API.
            descriptor['incompatibleNodeReceipts'] = [
                '3bb2f86ba0db69ae67b46e105cb883db31f34cc54028f1934bf41b2a4f327bde',
                'ff89c6ac6443a5763914e5e214fefd7bd03f0d8f4dc493f350c7160a08a64da3',
            ]
        launcher_files=['tools/launcher','tools/launch-parametric.js','tools/engine/launcher-control.js',E+'/install-node.py',E+'/install.py',E+'/update-admin.py','LICENSE']
        if successor:
            launcher_files.append('tools/maintenance/inspect-retired-scope.mjs')
        if version=='1.8.3-beta.5':
            setup='tools/maintenance/recovery-setup.py'
            if sha(ROOT/setup)!='e5804d0d6d126340b0dfc9be90c758e3a4ced6f526bcf948535bc48f275884ef':
                raise SystemExit('Recovery setup helper differs from the reviewed administrative companion')
            launcher_files.append(setup)
        self.archive('launcher/launcher-'+version+'.tar.gz',launcher_files,
                     {'launcher-product.json':document(descriptor)})
        opencode_revision = '2.3.2-dev.23' if version in NATIVE_BETAS[1:] else '2.3.2-dev.22'
        goose_revision = '1.60.2-dev.19' if version in NATIVE_BETAS[1:] else '1.60.2-dev.18'
        self.archive(f'integrations/opencode-{opencode_revision}.tar.gz',[A+'/opencode',A+'/engine-selection.js','.opencode/plugins','tools/configure-opencode-parametric.js'])
        self.archive(f'integrations/goose-{goose_revision}.tar.gz',[A+'/goose'])
        guides=[('install.py',HERE/'install.py'),('README.md',ROOT/'docs/user/CORE_NODES.md')]
        if version=='1.8.3-beta.5':
            guides.append(('update-admin.py',HERE/'update-admin.py'))
        for name,source in guides:
            shutil.copyfile(source,self.directory/name)
            self.record(name,'guide')
        manifest={k:self.dev3_manifest[k] for k in ('platform','format','engine_checkpoint','os','architecture','package_api','bc_contracts')}
        manifest['engine_checkpoint']=self.compatibility['engine_checkpoint']
        if native_beta:
            manifest['engineModes'] = descriptor['engineModes']
            for filename in ('README.md','Cordis-MIT.txt','other-sources.json'):
                destination='source-notices/'+filename
                (self.directory/'source-notices').mkdir(exist_ok=True)
                shutil.copyfile(ROOT/'docs/releases/beta-inputs'/filename,self.directory/destination)
                self.record(destination,'guide')
            manifest['platform']='v'+version
        else:
            manifest.update({k:self.dev3_manifest[k] for k in ('image','image_id','image_digest')})
        manifest.update(checkpoint=checkpoint,version=version,artifacts=self.artifacts,container_packages=[])
        (self.directory/'distribution-manifest.json').write_bytes(document(manifest))

    def node(self,name,checkpoint,edition=None):
        recipe=json.loads((ROOT/C/name/'node-product.json').read_text())
        app=recipe['application']; agent=recipe['agent']
        module=json.loads((ROOT/app).read_text())
        primary=json.loads((ROOT/agent).read_text())
        self.archive(recipe['application_archive'],recipe['application_files'],{'LICENSE':ROOT/'LICENSE'})
        if 'reuse_agent' in recipe:
            self.reuse(recipe['reuse_agent'])
        else:
            self.archive(recipe['agent_archive'],recipe['agent_files'],{'LICENSE':ROOT/'LICENSE'})
        for dependency in recipe.get('dependencies',[]):
            self.reuse(dependency)
        def binding(file):
            return {'file':file,'sha256':sha(ROOT/file)}
        spec=dict(format=1,engine_api=1,contracts='v1',id=name,version=edition or recipe['version'],
                  application=dict(**binding(app),identity=module['id']+'@'+module['version']),
                  agent=dict(**binding(agent),identity=primary['id']+'@'+primary['version']),
                  panel=binding(recipe['panel']),capabilities=recipe['capabilities'],images=recipe['images'],context=recipe.get('context'))
        self.archive('node/binding-'+spec['version']+'.tar.gz',[],{'node.json':document(spec)})
        (self.directory/'product.json').write_bytes(document(dict(format=1,kind='core-node',source=checkpoint,
            id=name,version=spec['version'],compatibility=self.compatibility,artifacts=self.artifacts)))
        shutil.copyfile(ROOT/'docs/user/CORE_NODES.md',self.directory/'README.md')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('product')
    p.add_argument('dev3',type=Path,nargs='?',help='legacy input: complete accepted dev.3 media')
    p.add_argument('destination',type=Path)
    p.add_argument('--archive-dir',type=Path,help='directory containing the selected product’s declared archives')
    p.add_argument('--launcher-version',choices=('1.8.1-dev.5',*NATIVE_BETAS))
    p.add_argument('--node-edition',help='Issue a distinct Node binding while preserving component archive contents')
    args=p.parse_args()
    if args.archive_dir and args.dev3:
        p.error('select --archive-dir or the legacy dev.3 media argument, not both')
    if args.launcher_version and args.product!='launcher':
        p.error('--launcher-version applies to the Launcher product')
    if args.node_edition and (args.product=='launcher' or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z]+\.[0-9]+)?',args.node_edition)):
        p.error('--node-edition requires a Node product and a release or numbered prerelease version')
    if args.product=='launcher' and not (args.dev3 or args.archive_dir):
        p.error('Supply the pinned Engine and Node archives with --archive-dir, or use complete dev.3 media')
    compatibility=ENGINE_TREES.get(git('rev-parse','HEAD:areas/B-integration-core'))
    if git('status','--porcelain') or git('rev-parse','HEAD:contracts')!=COMPAT['contract_tree'] or compatibility is None:
        raise SystemExit('Build from a clean committed tree with frozen Engine and contracts')
    default_version=next((name for name, (baseline,_,_) in NATIVE_RELEASES.items()
                          if baseline==compatibility),'1.8.1-dev.5')
    launcher_version=args.launcher_version or default_version
    requested=NATIVE_RELEASES.get(launcher_version)
    if args.product=='launcher' and (requested[0] if requested else COMPAT)!=compatibility:
        raise SystemExit('Use the source checkout corresponding to the requested Launcher Engine')
    if args.dev3:
        index=args.dev3/'SHA256SUMS'
        if not index.is_file() or sha(index)!=BASE:
            raise SystemExit('Missing or unexpected dev.3 rollback media SHA256SUMS')
        subprocess.run(['sha256sum','--quiet','-c','SHA256SUMS'],cwd=args.dev3,check=True)
    checkpoint=git('rev-parse','HEAD')
    dest=args.destination.resolve()
    if dest.exists():
        raise SystemExit('Destination exists')
    dest.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=dest.parent,prefix='.assembly-') as tmp:
        staged=Path(tmp)/'product'
        staged.mkdir()
        product=Product(staged,args.archive_dir or args.dev3,compatibility)
        if args.product=='launcher':
            product.launcher(checkpoint,launcher_version)
        else:
            if not args.product.isalnum():
                raise SystemExit('Invalid product identity')
            product.node(args.product,checkpoint,args.node_edition)
        (staged/'SHA256SUMS').write_text(''.join(sha(f)+'  '+str(f.relative_to(staged))+'\n' for f in sorted(staged.rglob('*')) if f.is_file()))
        staged.rename(dest)
    print(dest,sha(dest/'SHA256SUMS'))
    if (dest/'product.json').exists():
        print('Node import digest',sha(dest/'product.json'))

if __name__=='__main__':
    main()
