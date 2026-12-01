"""Enroll a fresh, dedicated GIMP profile with restricted TLS peers. Never modify a default profile."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

GIMP_SHA='cf1e7f089c58bd5e923f7e3d5a60982a9b5c454a7ea9a8f9d781d4553f12f284'
def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('appimage',type=Path)
    args=p.parse_args()
    exe=args.appimage.expanduser().resolve(strict=True)
    if digest(exe)!=GIMP_SHA or not os.access(exe,os.X_OK):
        raise SystemExit('Select the checksum-verified executable GIMP 3.2.2 x86-64 reference AppImage')
    os.umask(0o077)
    root=Path(os.environ.get('XDG_DATA_HOME',Path.home()/'.local/share'))/'parametric-platform/runtime/applications/gimp-typed-editing-0.1.1'
    root.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if root.exists() or root.is_symlink() or root.parent.resolve()!=root.parent:
        raise SystemExit('Existing or unsafe enrollment. Preserve its profile and keys.')
    with tempfile.TemporaryDirectory(dir=root.parent) as tmp:
        stage=Path(tmp)/'enrollment'
        peer=stage/'peers'
        peer.mkdir(mode=0o700,parents=True)
        for role,purpose in [('server','serverAuth'),('client','clientAuth')]:
            subprocess.run(['openssl','req','-new','-x509','-nodes','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256',
                '-days','365','-subj','/CN=parametric-'+role,'-addext','basicConstraints=critical,CA:FALSE',
                '-addext','extendedKeyUsage='+purpose,'-addext','subjectAltName=IP:127.0.0.1',
                '-keyout',peer/(role+'.key'),'-out',peer/(role+'.pem')],check=True,capture_output=True)
        plugin=stage/'profile/plug-ins/parametric-gimp/parametric-gimp.py'
        plugin.parent.mkdir(mode=0o700,parents=True)
        src=Path(__file__).with_name('parametric-gimp.py')
        shutil.copyfile(src,plugin)
        plugin.chmod(0o700)
        (stage/'identity.json').write_text(json.dumps(dict(application=str(exe),plugin_sha256=digest(src),version='3.2.2')))
        # The dedicated profile loads the reviewed extension and reference distribution plug-ins.
        (stage/'profile/gimprc').write_text('(plug-in-path "${gimp_dir}/plug-ins:${gimp_plug_in_dir}/plug-ins")\n')
        stage.rename(root)
    import shlex
    print('Operator launch command:')
    print('GIMP3_DIRECTORY='+shlex.quote(str(root/'profile'))+' '+shlex.quote(str(exe))+' --new-instance')
if __name__=='__main__':
    main()
