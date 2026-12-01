"""Operator enrollment and private native worker launcher. Linux, Python 3.11+."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
PIN = '4dfc6a52f89aa072d206e466a2a1de4c5ef5975d7ef49da24e4d4db0bb40ba3b'
HOME = Path.home()
DATA = Path(os.getenv('XDG_DATA_HOME', HOME/'.local/share'))/'parametric-platform/runtime/applications/kicad-10.0.8'
STATE = Path(os.getenv('XDG_STATE_HOME', HOME/'.local/state'))/'parametric-platform/kicad-layout'
FILES = ('Study.kicad_pcb', 'Study.kicad_pro', 'fp-lib-table')
APP = DATA/'squashfs-root'
os.umask(0o077)


def trusted(path):
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError('Invalid native resource path')
    for parent in (path, *path.parents):
        if parent.exists():
            st = parent.lstat()
            sticky = parent != path and st.st_uid == 0 and stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_ISVTX
            if st.st_uid not in (0, os.getuid()) or st.st_mode & 0o022 and not sticky:
                raise ValueError('Unsafe native resource ownership or permissions')


def private(path):
    trusted(path)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.stat().st_uid != os.getuid() or path.stat().st_mode & 0o077:
        raise ValueError('Expected private owner directory')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def env():
    return {'PATH':'/usr/bin:/bin', 'LANG':'C.UTF-8', 'HOME':str(STATE/'profile'),
            'KICAD10_FOOTPRINT_DIR':str(APP/'share/kicad/footprints'),
            'TMPDIR':str(STATE/'tmp'),'PYTHONDONTWRITEBYTECODE':'1'}


def copy_board(src, dest):
    for name in FILES:
        shutil.copyfile(src/name, dest/name)


def enroll(image):
    trusted(image)
    if not image.is_file() or digest(image) != PIN:
        raise ValueError('Expected checksum-pinned KiCad 10.0.8 lite AppImage')
    if not DATA.exists():
        trusted(DATA.parent)
        DATA.parent.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=DATA.parent) as temp:
            stage = Path(temp)
            local = stage/'KiCad.AppImage'
            shutil.copyfile(image,local)
            if digest(local) != PIN:
                raise ValueError('AppImage changed during enrollment')
            local.chmod(0o500)
            subprocess.run([local,'--appimage-extract'],cwd=stage,env=env(),stdout=subprocess.DEVNULL,check=True)
            local.unlink()
            stage.rename(DATA)
    private(DATA)
    profile=STATE/'profile/.config/kicad/10.0'
    private(profile)
    common=profile/'kicad_common.json'
    if not (STATE/'project').exists():
        common.write_text(json.dumps({'api':{'enable_server':False},'graphics':{'canvas_type':2},
            'do_not_show_again':{'update_check_prompt':True,'data_collection_prompt':True}}))
        (profile/'kicad.json').write_text(json.dumps({'system':{'first_run_shown':True,'check_for_kicad_updates':False},
                                                      'pcm':{'check_for_updates':False}}))
    designs=profile/'design-block-lib-table'
    if not designs.exists():
        designs.write_text('(design_block_lib_table (version 7))\n')
    for name in ('sym-lib-table','fp-lib-table'):
        if not (profile/name).exists():
            shutil.copyfile(APP/'share/kicad/template'/name,profile/name)
    qualify()
    if not (STATE/'head').exists():
        if (STATE/'project').exists():
            raise ValueError('Incomplete project state requires operator recovery')
        generation = str(uuid.uuid4())
        folder = STATE/generation
        folder.mkdir()
        copy_board(HERE/'assessment',folder)
        (STATE/'project').write_text(str(uuid.uuid4()))
        (STATE/'head').write_text(generation)


def qualify():
    anchor=APP.resolve(strict=True)
    if anchor.parent != DATA:
        raise ValueError('Unexpected runtime root')
    for relative,expected in json.loads((HERE/'runtime-pins.json').read_text()).items():
        binary=(APP/relative).resolve(strict=True)
        trusted(binary)
        if not binary.is_relative_to(anchor) or digest(binary)!=expected:
            raise ValueError('KiCad runtime digest mismatch')
    for tool, args in [('kicad-cli',['version']),('python3.11',['-c','import pcbnew; print(pcbnew.Version())'])]:
        runner = APP/'bin'/tool
        trusted(runner.resolve())
        result = subprocess.check_output([runner,*args],env=env(),cwd=STATE,text=True,timeout=10)
        if result.strip() != '10.0.8':
            raise ValueError('Unexpected KiCad native version')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action',choices=['enroll','check','worker','start','inspect','target'])
    parser.add_argument('image',nargs='?',type=Path)
    args = parser.parse_args()
    trusted(STATE)
    trusted(DATA)
    if args.action == 'inspect':
        print('enrolled' if (STATE/'head').is_file() and APP.is_dir() else 'selected')
        return
    if args.action != 'enroll' and not (STATE/'head').is_file():
        raise ValueError('Enroll the pinned AppImage first')
    for folder in (STATE,STATE/'profile',STATE/'tmp'):
        private(folder)
    with (STATE/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.action == 'enroll':
            enroll(args.image)
        elif args.action == 'target':
            rev = str(uuid.UUID((STATE/'head').read_text()))
            hashes = [bytes.fromhex(digest(STATE/rev/name)) for name in FILES]
            print(json.dumps(dict(project=(STATE/'project').read_text(),revision=rev,guard=hashlib.sha256(b''.join(hashes)).hexdigest())))
        elif args.action == 'start':
            qualify()
            rev = str(uuid.UUID((STATE/'head').read_text()))
            out = Path(tempfile.mkdtemp(prefix='editable-',dir=STATE))
            copy_board(STATE/rev,out)
            desktop = {k:v for k,v in os.environ.items() if k in ('DISPLAY','WAYLAND_DISPLAY','XAUTHORITY','XDG_RUNTIME_DIR','DBUS_SESSION_BUS_ADDRESS')}
            if not (desktop.get('DISPLAY') or desktop.get('WAYLAND_DISPLAY')):
                raise ValueError('PCB Editor requires a graphical login')
            child=subprocess.Popen([APP/'bin/pcbnew',out/'Study.kicad_pcb'],env={**env(),**desktop},cwd=out,
                             stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
            try:
                child.wait(timeout=.5)
            except subprocess.TimeoutExpired:
                print(out)
            else:
                raise ValueError('PCB Editor exited during startup')
        elif args.action == 'check':
            qualify()
            print((STATE/'project').read_text())
        else:
            # A killed parent must leave the project locked while its native child can publish.
            result = subprocess.run([APP/'bin/python3.11',HERE/'native.py',STATE,APP],cwd=STATE,
                                    env=env(),pass_fds=(lock.fileno(),))
            sys.exit(result.returncode)


if __name__ == '__main__':
    main()
