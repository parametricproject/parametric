"""Verified consumer bootstrap. Built into the release-specific parametric-start.pyz."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile


def main():
    parser = argparse.ArgumentParser(description='Install Parametric for this account.')
    parser.add_argument('--offline', type=Path, metavar='MEDIUM', help='use a local component medium')
    args = parser.parse_args()
    if os.getuid() == 0:
        sys.exit('Run this installer as your standard desktop user.')
    if sys.platform != 'linux' or os.uname().machine != 'x86_64':
        sys.exit('This medium requires x86-64 Linux.')
    if sys.version_info < (3, 11):
        sys.exit('Python 3.11 or later is required.')
    # The stable installed launcher uses the distribution Python in its shebang.
    check = subprocess.run(['/usr/bin/python3','-I','-S','-c',
                            'import sys; sys.exit(sys.version_info < (3,11))'])
    if check.returncode:
        sys.exit('The installed entry requires /usr/bin/python3 version 3.11 or later.')
    os.umask(0o077)
    with zipfile.ZipFile(sys.argv[0]) as archive, tempfile.TemporaryDirectory() as temp:
        release = json.loads(archive.read('release.json'))
        for name in ('component-admin.py','component-entry.py','component_store.py'):
            (Path(temp)/name).write_bytes(archive.read(name))
        authority = Path(temp)/'installation-authority.json'
        authority.write_bytes(archive.read('installation-authority.json'))
        source = str(args.offline.resolve()) if args.offline else 'github:'+release['tag']
        result = subprocess.run([sys.executable,'-I','-S','-B',str(Path(temp)/'component-admin.py'),
                                 'init',source,release['index'],'--authority',authority,
                                 '--authority-pin',release['authority_sha256']],stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
        if result.returncode:
            try:
                message = json.loads(result.stderr)['error']
            except (ValueError, KeyError, TypeError):
                message = 'Component initialization failed. Check your Python runtime and private installation paths.'
            sys.exit(message)
        installed = json.loads(result.stdout)
    if installed.get('state') == 'already-installed':
        print('Platform already installed. Open ~/.local/bin/parametric-launcher for security status and managed updates.')
        if not installed['securityEstablished']:
            print('Import the independently authenticated offline security status before adding a Node.')
        return
    print('Platform installed. Import the independently authenticated offline security status before adding a Node.')
    print('Installation ready. Open ~/.local/bin/parametric-launcher and choose Components to add an application Node.')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, zipfile.BadZipFile) as error:
        sys.exit('Cannot start installation: '+str(error))
