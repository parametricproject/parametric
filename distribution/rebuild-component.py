"""Rebuild the mapped component from the editable source tree using Python 3."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile

root = Path(__file__).resolve().parents[1]
recipe = json.loads(Path(sys.argv[1]).read_text())
destination = Path(sys.argv[2])
with destination.open("xb") as output:
    with gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.GNU_FORMAT) as archive:
            for member in sorted(recipe["members"], key=lambda item: item["name"]):
                data = (root / member["source"]).read_bytes()
                if hashlib.sha256(data).hexdigest() != member["sha256"]:
                    raise ValueError("Source digest mismatch for " + member["source"])
                info = tarfile.TarInfo(member["name"])
                info.mode = member["mode"]
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
with destination.open("rb") as rebuilt:
    if hashlib.file_digest(rebuilt, "sha256").hexdigest() != recipe["archive_sha256"]:
        raise ValueError("Archive digest mismatch")
