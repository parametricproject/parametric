#!/usr/bin/python3 -I
"""Stable native entry. Selection and its verified file inventory are installation data."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys


def check(ok, message):
    if not ok:
        raise ValueError(message)


def private(path):
    metadata = path.lstat()
    check(path.resolve() == path and metadata.st_uid == os.getuid()
          and not metadata.st_mode & 0o022, 'Unsafe component path: '+str(path))
    return metadata


def verified_root(store, generation):
    check(re.fullmatch('[0-9a-f]{64}', generation), 'Invalid generation')
    top = store/'generations'/generation
    private(store)
    private(top)
    record = store/'verified'/(generation+'.json')
    private(record)
    expected = json.loads(record.read_bytes())
    actual = set()
    for path in top.rglob('*'):
        info = private(path)
        if stat.S_ISDIR(info.st_mode):
            continue
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'Unexpected component file type')
        name = path.relative_to(top).as_posix()
        with path.open('rb') as stream:
            fingerprint = hashlib.file_digest(stream, 'sha256').hexdigest()
        check(expected.get(name) == [fingerprint, stat.S_IMODE(info.st_mode)],
              'Component verification failed; use verified offline repair: '+name)
        actual.add(name)
    check(actual == set(expected), 'Component files missing; use verified offline repair')
    return top


if __name__ == '__main__':
    try:
        store = Path(os.environ.get('XDG_DATA_HOME', Path.home()/'.local/share'))/'parametric-platform/components'
        selection = store/'active.json'
        private(selection)
        root = verified_root(store, json.loads(selection.read_bytes())['current'])
        os.chdir(root)
        # Do not pass Node preload/loader overrides to verified product code.
        for key in ('NODE_OPTIONS', 'NODE_PATH'):
            os.environ.pop(key, None)
        os.execvp('node', ['node', str(root/'tools/launch-parametric.js'), *sys.argv[1:]])
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit('Cannot start the selected Launcher: '+str(error))
