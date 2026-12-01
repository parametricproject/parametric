#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Viesar Lab's GIMP MCP 0.6.0 canvas/layer and persistent procedure patterns,
# restricted and adapted for Parametric, 2026-11-25. See PROVENANCE.md.
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import struct
import sys
import uuid
import zlib

import gi
gi.require_version('Gimp','3.0')
gi.require_version('Gegl','0.4')
from gi.repository import Gegl, Gimp, GLib

def require(value):
    if not value:
        raise ValueError('Native precondition or measured postcondition failed')

def digest(data):
    return hashlib.sha256(data).hexdigest()

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()

def bounded_int(v,lo,hi):
    require(type(v) is int and lo<=v<=hi)
    return v

def color(value):
    require(isinstance(value,str) and re.fullmatch(r'#[A-F0-9]{6}',value))
    return bytes.fromhex(value[1:])+b'\xff'

def rectangle(x,y,w,h):
    return Gegl.Rectangle.new(x,y,w,h)

FMT="R'G'B'A u8"
def pixels(layer):
    w,h=layer.get_width(),layer.get_height()
    result=bytes(layer.get_buffer().get(rectangle(0,0,w,h),1.0,FMT,Gegl.AbyssPolicy.NONE))
    require(len(result)==w*h*4)
    return result

def put(layer,x,y,w,h,rgba):
    # A shadow buffer gives this drawable edit an undo step. Active native
    # selections are rejected before this call, so merge cannot mask the edit.
    buf=layer.get_shadow_buffer()
    buf.set(rectangle(x,y,w,h),FMT,rgba)
    buf.flush()
    del buf
    require(layer.merge_shadow(True))
    require(layer.update(x,y,w,h))

def png(w,h,data):
    def chunk(tag,body):
        return struct.pack('>I',len(body))+tag+body+struct.pack('>I',zlib.crc32(tag+body))
    scan=b''.join(b'\0'+data[y*w*4:(y+1)*w*4] for y in range(h))
    return (b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',w,h,8,6,0,0,0))
            +chunk(b'IDAT',zlib.compress(scan))+chunk(b'IEND',b''))

class Images:
    def __init__(self):
        self.session=str(uuid.uuid4())
        self.images={}
        self.layers={}

    def register(self,mapping,obj):
        token=str(uuid.uuid4())
        mapping[token]=obj
        return token

    def image_ref(self,obj):
        token=next(k for k,v in self.images.items() if v==obj)
        return dict(session=self.session,image_id=obj.get_id(),image_token=token)

    def layer_ref(self,obj):
        token=next(k for k,v in self.layers.items() if v==obj)
        return dict(image=self.image_ref(obj.get_image()),layer_id=obj.get_id(),layer_token=token)

    def resolve_image(self,ref):
        obj=self.images[ref['image_token']]
        require(obj.is_valid() and obj in Gimp.get_images() and ref==self.image_ref(obj))
        return obj

    def resolve_layer(self,ref):
        image=self.resolve_image(ref['image'])
        layer=self.layers[ref['layer_token']]
        require(layer.is_valid() and layer in image.get_layers() and ref==self.layer_ref(layer))
        return image,layer

    def state(self,image):
        w,h=image.get_width(),image.get_height()
        bounded_int(w,1,256);bounded_int(h,1,256)
        require(image.get_base_type()==Gimp.ImageBaseType.RGB and image.get_precision()==Gimp.Precision.U8_NON_LINEAR)
        require(image.get_color_profile() is None and Gimp.Selection.is_empty(image))
        stack=[]
        for pos,layer in enumerate(image.get_layers()):
            ok,x,y=layer.get_offsets()
            require(pos<8 and ok and (x,y)==(0,0) and (layer.get_width(),layer.get_height())==(w,h)
                    and layer.is_layer() and not layer.is_group() and layer.get_parent() is None
                    and layer.get_mask() is None and not layer.get_filters() and layer.get_visible()
                    and layer.get_opacity()==100 and layer.get_mode()==Gimp.LayerMode.NORMAL
                    and not layer.get_lock_content() and not layer.get_lock_alpha())
            name=layer.get_name()
            require(isinstance(name,str) and re.fullmatch(r'[A-Za-z0-9 _-]{1,48}',name))
            stack.append(dict(layer=self.layer_ref(layer),name=name,width=w,height=h,offset_x=x,offset_y=y,position=pos,
                              root=True,visible=True,editable=True,has_alpha=layer.has_alpha(),pixel_sha256=digest(pixels(layer))))
        require(0<len(stack)<=8)
        state=dict(image=self.image_ref(image),width=w,height=h,mode='RGB',precision='u8-nonlinear',space='sRGB',stack=stack)
        return dict(**state,guard=digest(canonical(state)))

    def create_layer(self,image,name,alpha):
        kind=Gimp.ImageType.RGBA_IMAGE if alpha else Gimp.ImageType.RGB_IMAGE
        layer=Gimp.Layer.new(image,name,image.get_width(),image.get_height(),kind,100,Gimp.LayerMode.NORMAL)
        require(layer.fill(Gimp.FillType.TRANSPARENT if alpha else Gimp.FillType.WHITE))
        require(image.insert_layer(layer,None,0))
        self.register(self.layers,layer)
        return layer

    def call(self,op,args):
        if op=='image.list':
            require(set(args)=={'session'} and args['session']==self.session)
            opened=Gimp.get_images()
            registered=[(token,obj) for token,obj in self.images.items() if obj.is_valid() and obj in opened]
            require(len(registered)<=8)
            states=[]
            for token,obj in registered:
                try:
                    state=self.state(obj)
                except (ValueError,StopIteration):
                    continue  # Unsupported native state or an unregistered layer.
                require(state['image']['image_token']==token)
                states.append(dict(image=state['image'],width=state['width'],height=state['height'],layer_count=len(state['stack'])))
            return dict(session=self.session,images=states)
        if op=='image.create':
            require(set(args)=={'session','width','height','background'} and args['session']==self.session)
            w=bounded_int(args['width'],1,256);h=bounded_int(args['height'],1,256)
            rgba=color(args['background'])
            image=Gimp.Image.new_with_precision(w,h,Gimp.ImageBaseType.RGB,Gimp.Precision.U8_NON_LINEAR)
            self.register(self.images,image)
            layer=self.create_layer(image,'Background',False)
            put(layer,0,0,w,h,rgba*(w*h))
            display=Gimp.Display.new(image)
            require(display is not None and display.is_valid())
            state=self.state(image)
            require(state['stack'][0]['pixel_sha256']==digest(rgba*(w*h)))
            return dict(state=state,display_open=True)
        if 'layer' in args:
            image,layer=self.resolve_layer(args['layer'])
        else:
            image=self.resolve_image(args['image'])
        before=self.state(image)
        w,h=before['width'],before['height']
        if op=='image.inspect':
            require(set(args)=={'image'})
            return dict(state=before)
        if op=='layer.inspect':
            require(set(args)=={'layer','probes'} and isinstance(args['probes'],list) and len(args['probes'])<=8)
            data=pixels(layer)
            samples=[]
            for pt in args['probes']:
                require(set(pt)=={'x','y'})
                x=bounded_int(pt['x'],0,w-1);y=bounded_int(pt['y'],0,h-1)
                i=4*(y*w+x)
                samples.append(dict(x=x,y=y,rgba=list(data[i:i+4])))
            require(len({(p['x'],p['y']) for p in samples})==len(samples))
            return dict(state=before,samples=samples)
        require(before['guard']==args['expected_guard'])
        if op=='layer.create':
            require(set(args)=={'image','expected_guard','name'} and len(before['stack'])<8)
            name=args['name']
            require(re.fullmatch(r'[A-Za-z0-9 _-]{1,48}',name) and all(v['name']!=name for v in before['stack']))
            layer=self.create_layer(image,name,True)
            state=self.state(image)
            require(state['stack'][0]['layer']==self.layer_ref(layer) and state['stack'][0]['pixel_sha256']==digest(bytes(w*h*4)))
            return dict(before=before,state=state)
        if op=='layer.fill_rectangle':
            require(set(args)=={'layer','expected_guard','rect','color'} and set(args['rect'])=={'x','y','width','height'})
            rect=args['rect']
            x=bounded_int(rect['x'],0,w-1);y=bounded_int(rect['y'],0,h-1)
            rw=bounded_int(rect['width'],1,w-x);rh=bounded_int(rect['height'],1,h-y)
            rgba=color(args['color'])
            original=pixels(layer)
            expected=bytearray(original)
            for row in range(y,y+rh):
                i=4*(row*w+x)
                expected[i:i+4*rw]=rgba*rw
            require(digest(original)==next(s['pixel_sha256'] for s in before['stack'] if s['layer']==args['layer']))
            require(self.resolve_layer(args['layer'])[1]==layer and self.state(image)==before)
            put(layer,x,y,rw,rh,rgba*(rw*rh))
            measured=pixels(layer)
            require(measured==expected)
            def exterior(raw):
                # Frame the exact measured region, extent and scan order, including an empty exterior.
                pixels=bytearray(raw)
                for row in reversed(range(y,y+rh)):
                    start=4*(row*w+x)
                    del pixels[start:start+rw*4]
                return digest(struct.pack('>6I',w,h,x,y,rw,rh)+pixels)
            outside_before=exterior(original)
            outside_after=exterior(measured)
            require(outside_before==outside_after)
            Gimp.displays_flush()
            return dict(before=before,state=self.state(image),rect=rect,color=args['color'],matched_pixels=rw*rh,
                        expected_pixel_sha256=digest(expected),exterior_unchanged=True,outside_before=outside_before,outside_after=outside_after)
        require(op=='image.capture' and set(args)=={'image','expected_guard'})
        projection=image.duplicate()
        try:
            merged=projection.merge_visible_layers(Gimp.MergeType.CLIP_TO_IMAGE)
            require(merged and merged.get_width()==w and merged.get_height()==h)
            data=pixels(merged)
            encoded=png(w,h,data)
        finally:
            require(projection.delete())
        require(self.state(image)==before and len(encoded)<=1048576)
        ref=args['image']
        return dict(state=before,target_id=f"{self.session}/{ref['image_id']}/{ref['image_token']}",width=w,height=h,
                    mime_type='image/png',projection_sha256=digest(data),sha256=digest(encoded),
                    parametric_png_v1=base64.b64encode(encoded).decode('ascii'))

OPS={'image.list','image.create','image.inspect','layer.create','layer.inspect','layer.fill_rectangle','image.capture'}
class Restricted(Gimp.PlugIn):
    def do_set_i18n(self,proc): return False
    def do_query_procedures(self): return ['plug-in-parametric-typed-editing']
    def do_create_procedure(self,name):
        p=Gimp.Procedure.new(self,name,Gimp.PDBProcType.PERSISTENT,self.run,None)
        p.set_documentation('Restricted, paired Parametric image editing','Governed editing, inspection and registered image discovery',name)
        p.set_attribution('Parametric; based on GIMP MCP by Viesar Lab','GPL-3.0-or-later','2026')
        return p

    def run(self,procedure,config,data):
        procedure.persistent_ready()
        profile=Path(Gimp.directory()).resolve()
        require(profile==Path(__file__).resolve().parents[2] and Gimp.version()=='3.2.2')
        identity=json.loads((profile.parent/'identity.json').read_text())
        sha=digest(Path(__file__).read_bytes())
        require(sha==identity['plugin_sha256'] and not Gimp.get_pdb().procedure_exists('plug-in-mcp-server'))
        peers=profile.parent/'peers'
        for path in (profile.parent,profile,peers,peers/'server.pem',peers/'server.key',peers/'client.pem'):
            st=path.lstat()
            require(path.resolve()==path and st.st_uid==os.getuid() and not st.st_mode&0o077)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(str(peers/'server.pem'),str(peers/'server.key'))
        ctx.load_verify_locations(str(peers/'client.pem'))
        ctx.verify_mode=ssl.CERT_REQUIRED
        expected=ssl.PEM_cert_to_DER_cert((peers/'client.pem').read_text())
        images=Images()
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',9877))
            listener.listen(4)
            while True:
                raw,_=listener.accept()
                with raw:
                    raw.settimeout(4)
                    try:
                        with ctx.wrap_socket(raw,server_side=True) as peer:
                            require(peer.getpeercert(binary_form=True)==expected)
                            stream=peer.makefile('rb')
                            line=stream.readline(8193)
                            require(len(line)<=8192 and line.endswith(b'\n'))
                            req=json.loads(line)
                            try:
                                require(set(req)=={'operation','arguments'} and isinstance(req['arguments'],dict))
                                op=req['operation']
                                if op=='qualify':
                                    require(req['arguments']=={})
                                    out=dict(version=Gimp.version(),profile=str(profile),plugin_sha256=sha,session=images.session)
                                else:
                                    require(op in OPS)
                                    out=images.call(op,req['arguments'])
                                peer.sendall(canonical({'result':out})+b'\n')
                            except Exception as error:
                                print('Parametric rejected native observation:',type(error).__name__,file=sys.stderr,flush=True)
                                peer.sendall(b'{"error":"NATIVE_RESULT_UNVERIFIED"}\n')
                    except (OSError,ValueError):
                        continue
        return procedure.new_return_values(Gimp.PDBStatusType.SUCCESS,GLib.Error())

Gimp.main(Restricted.__gtype__,sys.argv)
