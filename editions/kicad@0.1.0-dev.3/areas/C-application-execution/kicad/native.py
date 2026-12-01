"""One native call on one enrolled saved board. Executed by KiCad's bundled Python."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid

import pcbnew as pcb

STATE, APP = map(Path, sys.argv[1:])
FILES = ('Study.kicad_pcb','Study.kicad_pro','fp-lib-table')


def require(predicate, reason):
    if not predicate:
        raise ValueError(reason)


def identity(folder):
    hashes = [hashlib.sha256((folder/name).read_bytes()).digest() for name in FILES]
    return {'project':(STATE/'project').read_text(),'revision':folder.name,
            'guard':hashlib.sha256(b''.join(hashes)).hexdigest()}


def uid(item):
    return item.m_Uuid.AsString()


def point(vec):
    return {'x':vec.x,'y':vec.y}


def reachable_pads(tracks, conn, pad_codes):
    """Measure the pad set of each native track component within catalog bounds."""
    by_id = {uid(track): track for track in tracks}
    require(len(by_id) == len(tracks) <= 64, 'Invalid track inventory')
    neighbors = {}
    contacts = {}
    for tid, track in by_id.items():
        code = track.GetNetCode()
        adjacent = {uid(other) for other in conn.GetConnectedTracks(track)}
        require(all(other in by_id and by_id[other].GetNetCode() == code for other in adjacent),
                'Invalid native track adjacency')
        neighbors[tid] = adjacent - {tid}
        pads = {uid(pad) for pad in conn.GetConnectedPads(track)}
        require(all(pid in pad_codes and pad_codes[pid] == code for pid in pads),
                'Invalid native pad contact')
        contacts[tid] = pads
    require(all(tid in neighbors[other] for tid in neighbors for other in neighbors[tid]),
            'Asymmetric native track adjacency')

    result = {}
    for seed in sorted(by_id):
        if seed in result:
            continue
        component = {seed}
        pending = [seed]
        pads = set()
        while pending:
            tid = pending.pop()
            pads.update(contacts[tid])
            unseen = neighbors[tid] - component
            component.update(unseen)
            pending.extend(sorted(unseen))
        require(len(pads) <= 16, 'Native pad contacts exceed catalog bound')
        ordered = sorted(pads)
        result.update((tid, ordered) for tid in component)
    return result


def state(board, target):
    board.BuildConnectivity()
    conn = board.GetConnectivity()
    footprints = []
    for fp in board.GetFootprints():
        pads = [dict(id=uid(p),number=p.GetNumber(),net=p.GetNetname(),code=p.GetNetCode(),
                     position=point(p.GetPosition())) for p in fp.Pads()]
        footprints.append(dict(id=uid(fp),reference=fp.GetReference(),position=point(fp.GetPosition()),
                               degrees=fp.GetOrientationDegrees(),side=fp.GetLayerName(),pads=sorted(pads,key=lambda p:p['id'])))
    native_tracks = list(board.GetTracks())
    pads = [p for fp in footprints for p in fp['pads']]
    codes = {p['id']:p['code'] for p in pads}
    require(len(codes) == len(pads), 'Duplicate native pad identity')
    connected = reachable_pads(native_tracks, conn, codes)
    tracks = [dict(id=uid(t),start=point(t.GetStart()),end=point(t.GetEnd()),width=t.GetWidth(),
                   layer=t.GetLayerName(),net=t.GetNetname(),code=t.GetNetCode(),
                   connected=connected[uid(t)]) for t in native_tracks]
    return dict(target=target,footprints=sorted(footprints,key=lambda f:f['id']),
                tracks=sorted(tracks,key=lambda t:t['id']))


def drc(folder):
    with tempfile.TemporaryDirectory(dir=STATE/'tmp') as temp:
        stage = Path(temp)
        for name in FILES:
            shutil.copyfile(folder/name,stage/name)
        report = stage/'report.json'
        subprocess.run([APP/'bin/kicad-cli','pcb','drc','--format','json','-o',report,stage/FILES[0]],
                       stdout=subprocess.DEVNULL,check=True,timeout=12)
        data = json.loads(report.read_bytes())
        require(data['kicad_version']=='10.0.8' and data['source']==FILES[0], 'DRC target mismatch')
        require(all(x.get('severity') in ('error','warning') for x in data['violations']), 'Unexpected DRC severity')
        return dict(violations=len(data['violations']),unconnected=len(data['unconnected_items']))


def apply(board, op, args):
    if op == 'kicad.footprint.place':
        fp, = [f for f in board.GetFootprints() if uid(f)==args['footprint']]
        require(not fp.IsLocked() and fp.GetLayer()==pcb.F_Cu, 'Locked or unsupported side')
        require(not any(board.GetConnectivity().GetConnectedTracks(p) for p in fp.Pads()), 'Footprint already wired')
        fp.SetPosition(pcb.VECTOR2I(args['position']['x'],args['position']['y']))
        fp.SetOrientationDegrees(args['degrees'])
        return []
    require(op=='kicad.trace.route','Unknown native operation')
    pads = {uid(p):p for fp in board.GetFootprints() for p in fp.Pads()}
    a,b = (pads[args[k]] for k in ('from','to'))
    require(uid(a)!=uid(b) and uid(a.GetParentFootprint())!=uid(b.GetParentFootprint()), 'Distinct parent footprints required')
    require(a.GetNetCode()>0 and a.GetNetCode()==b.GetNetCode()==args['code']
            and a.GetNetname()==b.GetNetname()==args['net'], 'Net mismatch')
    require(all(p.IsOnLayer(pcb.F_Cu) for p in (a,b)), 'Pad unavailable on F.Cu')
    require(uid(b) not in [uid(p) for p in board.GetConnectivity().GetConnectedPads(a)], 'Pads already connected')
    points = [point(a.GetPosition()),*args['via_points'],point(b.GetPosition())]
    require(len(set((p['x'],p['y']) for p in points))==len(points),'Duplicate routing point')
    ids = []
    for start,end in zip(points,points[1:]):
        dx,dy = abs(start['x']-end['x']),abs(start['y']-end['y'])
        require(dx==0 or dy==0 or dx==dy,'Expected horizontal, vertical or 45-degree segment')
        t = pcb.PCB_TRACK(board)
        t.SetStart(pcb.VECTOR2I(start['x'],start['y']))
        t.SetEnd(pcb.VECTOR2I(end['x'],end['y']))
        t.SetWidth(args['width'])
        t.SetLayer(pcb.F_Cu)
        t.SetNetCode(a.GetNetCode())
        board.Add(t)
        ids.append(uid(t))
    return ids


def main():
    op,args = json.load(sys.stdin)
    old = STATE/str(uuid.UUID((STATE/'head').read_text()))
    before = identity(old)
    require(args['target']==before,'STALE_NATIVE_TARGET')
    # All reads/candidate writes use private copies. The GUI receives a different writable copy.
    with tempfile.TemporaryDirectory(dir=STATE/'tmp') as temp:
        stage = Path(temp)
        for name in FILES:
            shutil.copyfile(old/name,stage/name)
        board = pcb.LoadBoard(str(stage/FILES[0]))
        initial = state(board,before)
        baseline = drc(stage)
        result = dict(state=initial,drc=baseline,added=[])
        if op == 'kicad.board.capture':
            png=stage/'top.png'
            subprocess.run([APP/'bin/kicad-cli','pcb','render','--width','384','--height','384','--side','top',
                            '--background','opaque','--quality','basic','-o',png,stage/FILES[0]],
                           stdout=subprocess.DEVNULL,check=True,timeout=12)
            require(png.stat().st_size<=90000 and identity(old)==before,'Capture size or target changed')
            data=png.read_bytes()
            result.update(target_id='/'.join(before[k] for k in ('project','revision','guard')),
                          width=int.from_bytes(data[16:20],'big'),height=int.from_bytes(data[20:24],'big'),mime_type='image/png',
                          sha256=hashlib.sha256(data).hexdigest(),parametric_png_v1=base64.b64encode(data).decode('ascii'))
        elif op != 'kicad.board.inspect':
            added = apply(board,op,args)
            require(pcb.SaveBoard(str(stage/FILES[0]),board,True),'Save failed')
            measured = state(pcb.LoadBoard(str(stage/FILES[0])),before)
            rules = drc(stage)
            require(rules['violations']==baseline['violations']==0 and
                    rules['unconnected']==baseline['unconnected']-bool(added), 'Candidate failed native DRC or connectivity check')
            require(all(sorted(t['connected'])==sorted([args['from'],args['to']]) for t in measured['tracks'] if t['id'] in added),
                    'Candidate failed pad connectivity')
            require(before==identity(old),'Project changed during measurement')
            # Publish only after independent readback of the proposed component and copper geometry.
            verify_edit(op,args,initial,measured,added)
            revision = STATE/str(uuid.uuid4())
            revision.mkdir()
            for name in FILES:
                shutil.copyfile(stage/name,revision/name)
            measured['target']=identity(revision)
            pointer = stage/'next'
            pointer.write_text(revision.name)
            os.replace(pointer,STATE/'head')
            result = dict(state=measured,drc=rules,added=added)
        print(json.dumps(result))


def verify_edit(op,a,old,new,added):
    existing = [t for t in new['tracks'] if t['id'] not in added]
    require(existing==old['tracks'],'Existing copper changed')
    if op=='kicad.footprint.place':
        for left,right in zip(old['footprints'],new['footprints'],strict=True):
            if left['id']!=a['footprint']:
                require(left==right,'Unrelated footprint changed')
            else:
                require(right['id']==left['id'] and right['reference']==left['reference'] and
                        right['position']==a['position'] and right['degrees']==a['degrees'] and right['side']=='F.Cu',
                        'Placement readback mismatch')
                require([{k:v for k,v in p.items() if k!='position'} for p in left['pads']]==
                        [{k:v for k,v in p.items() if k!='position'} for p in right['pads']], 'Pad binding changed')
    else:
        require(old['footprints']==new['footprints'],'Footprint mutation during routing')
        pads = {p['id']:p for f in new['footprints'] for p in f['pads']}
        points = [pads[a['from']]['position'],*a['via_points'],pads[a['to']]['position']]
        tracks = {t['id']:t for t in new['tracks']}
        for tid,start,end in zip(added,points[:-1],points[1:],strict=True):
            t = tracks[tid]
            require((t['start'],t['end'],t['net'],t['code'],t['width'],t['layer'])==
                    (start,end,a['net'],a['code'],a['width'],'F.Cu'),'Copper geometry readback mismatch')


if __name__=='__main__':
    main()
