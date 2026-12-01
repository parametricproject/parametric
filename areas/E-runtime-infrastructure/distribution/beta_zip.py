"""Wrap one checksum-verified product without altering its contents or modes."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import stat
from zipfile import ZipFile, ZipInfo, ZIP_DEFLATED


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


def wrap(product, output):
    product=product.resolve(strict=True)
    files={}
    for entry in product.rglob('*'):
        if entry.is_symlink() or not (entry.is_dir() or entry.is_file()):
            raise ValueError('Unexpected product entry')
        if entry.is_file(): files[entry.relative_to(product).as_posix()]=entry
    listed={}
    for line in files['SHA256SUMS'].read_text().splitlines():
        digest,name=line.split('  ',1)
        if not re.fullmatch('[a-f0-9]{64}',digest) or name in listed or not all(
            re.fullmatch(r'[a-zA-Z0-9_-][a-zA-Z0-9_.-]*',part) for part in name.split('/')):
            raise ValueError('Invalid inner checksum manifest')
        listed[name]=digest
    if set(files)!=(set(listed)|{'SHA256SUMS'}) or any(sha(files[name])!=pin for name,pin in listed.items()):
        raise ValueError('Incomplete or altered product')
    if not re.fullmatch(r'parametric-[a-z0-9.-]+',output.stem) or output.suffix!='.zip':
        raise ValueError('Expected a versioned product ZIP name')
    node='product.json' in files
    manifest=json.loads(files['product.json' if node else 'distribution-manifest.json'].read_bytes())
    expected=('parametric-node-'+manifest['id'] if node else 'parametric-launcher')+'-'+manifest['version']
    if output.stem!=expected:
        raise ValueError('ZIP filename differs from the packaged product identity')
    with ZipFile(output,'x',compression=ZIP_DEFLATED,compresslevel=6) as archive:
        for name,path in sorted(files.items()):
            info=ZipInfo(str(PurePosixPath(output.stem)/name),date_time=(1980,1,1,0,0,0))
            info.create_system=3
            info.external_attr=(stat.S_IFREG|(0o755 if path.stat().st_mode & 0o111 else 0o644))<<16
            info.compress_type=ZIP_DEFLATED
            archive.writestr(info,path.read_bytes())
    print(sha(output),output.name,output.stat().st_size)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('product',type=Path);parser.add_argument('zip',type=Path)
    args=parser.parse_args()
    wrap(args.product,args.zip)
