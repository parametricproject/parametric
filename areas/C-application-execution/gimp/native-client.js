import {connect as tlsConnect,checkServerIdentity} from 'node:tls'
import {X509Certificate,createHash} from 'node:crypto'
import {createReadStream,readFileSync,lstatSync,realpathSync} from 'node:fs'
import {join,dirname} from 'node:path'
import {homedir} from 'node:os'
export const root=()=>join(process.env.XDG_DATA_HOME||join(homedir(),'.local/share'),'parametric-platform/runtime/applications/gimp-typed-editing-0.1.1')
const hash=bytes=>createHash('sha256').update(bytes).digest('hex')
function trusted(path,privateFile){
  const stat=lstatSync(path)
  if(realpathSync(path)!==path || stat.uid!==process.getuid() || (stat.mode & (privateFile?0o077:0o022)))throw Error('Unsafe GIMP enrollment permissions')
  for(let p=dirname(path);p!==dirname(p);p=dirname(p)){
    const s=lstatSync(p)
    if(![0,process.getuid()].includes(s.uid) || (s.mode&0o022 && !(s.uid===0 && s.mode&0o1000)))throw Error('Unsafe GIMP enrollment parent')
  }
  return path
}
export function staticIdentity(){
  const enrolled=JSON.parse(readFileSync(trusted(join(root(),'identity.json'),true)))
  const profile=trusted(join(root(),'profile'),false)
  const plugin=trusted(join(profile,'plug-ins/parametric-gimp/parametric-gimp.py'),false)
  const expected=hash(readFileSync(new URL('./native/parametric-gimp.py',import.meta.url)))
  if(enrolled.version!=='3.2.2'||enrolled.plugin_sha256!==expected||hash(readFileSync(plugin))!==expected)throw Error('Restricted GIMP plug-in integrity mismatch')
  return {...enrolled,profile}
}
export async function callPeer(operation,args){
  const peer=name=>readFileSync(trusted(join(root(),'peers',name),true))
  const ca=peer('server.pem'),pin=new X509Certificate(ca).fingerprint256
  return new Promise((resolve,reject)=>{
    const socket=tlsConnect({host:'127.0.0.1',port:9877,minVersion:'TLSv1.3',ca,cert:peer('client.pem'),key:peer('client.key'),
      checkServerIdentity:(host,cert)=>checkServerIdentity(host,cert) || (cert.fingerprint256!==pin?Error('GIMP peer pin mismatch'):undefined)})
    let bytes=0,blocks=[]
    const timer=setTimeout(()=>socket.destroy(Error('GIMP peer deadline')),8000)
    socket.once('close',()=>{clearTimeout(timer);reject(Error('GIMP peer disconnected'))})
    socket.once('error',()=>reject(Error('Paired GIMP peer unavailable')))
    socket.once('secureConnect',()=>socket.write(JSON.stringify({operation,arguments:args})+'\n'))
    socket.on('data',block=>{
      bytes+=block.length
      if(bytes>1500000){socket.destroy();return}
      blocks.push(block)
      if(!block.includes(10))return
      try{
        const reply=JSON.parse(Buffer.concat(blocks))
        if(!reply.result || reply.error)throw Error()
        resolve(reply.result)
      }catch{reject(Error('GIMP native result unverified'))}
      finally{socket.destroy()}
    })
  })
}
export async function qualify(){
  const expected=staticIdentity()
  const fileHash=createHash('sha256')
  for await(const block of createReadStream(expected.application))fileHash.update(block)
  if(fileHash.digest('hex')!=='cf1e7f089c58bd5e923f7e3d5a60982a9b5c454a7ea9a8f9d781d4553f12f284')throw Error('GIMP application integrity mismatch')
  const live=await callPeer('qualify',{})
  if(live.version!==expected.version || live.profile!==expected.profile || live.plugin_sha256!==expected.plugin_sha256 ||
    !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(live.session))throw Error('Active GIMP session identity mismatch')
  return live
}
