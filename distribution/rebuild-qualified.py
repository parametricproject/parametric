import gzip, hashlib, io, json, sys, tarfile
from pathlib import Path
recipe = json.loads(Path(sys.argv[1]).read_bytes())
root = Path(__file__).resolve().parents[1]
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode='w', format=tarfile.GNU_FORMAT) as archive:
    for member in sorted(recipe['members'], key=lambda item: item['name']):
        data = (root/member['source']).read_bytes()
        if hashlib.sha256(data).hexdigest() != member['sha256']:
            raise ValueError('Source member digest mismatch')
        info = tarfile.TarInfo(member['name'])
        info.size, info.mode = len(data), member['mode']
        archive.addfile(info, io.BytesIO(data))
result = gzip.compress(buf.getvalue(), mtime=0)
if hashlib.sha256(result).hexdigest() != recipe['archive_sha256']:
    raise ValueError('Archive digest mismatch')
with Path(sys.argv[2]).open('xb') as output:
    output.write(result)
