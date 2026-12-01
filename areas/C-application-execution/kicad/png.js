import {createHash} from 'node:crypto'
import {crc32,inflateSync} from 'node:zlib'

// Validate the bounded RGBA output of KiCad's top-view renderer.
export function validImage(r){
  const b=Buffer.from(r.parametric_png_v1,'base64')
  if(b.length>90000 || b.toString('base64')!==r.parametric_png_v1 || createHash('sha256').update(b).digest('hex')!==r.sha256 ||
     b.subarray(0,8).toString('hex')!=='89504e470d0a1a0a')return false
  const data=[]
  let endSeen=false
  for(let i=8;i<b.length;){
    const length=b.readUInt32BE(i),tag=b.toString('ascii',i+4,i+8),end=i+8+length
    if(end+4>b.length || crc32(b.subarray(i+4,end))!==b.readUInt32BE(end))return false
    const body=b.subarray(i+8,end)
    if(i===8 && tag!=='IHDR')return false
    if(tag==='IHDR'){
      if(i!==8 || length!==13 || body.readUInt32BE(0)!==r.width || body.readUInt32BE(4)!==r.height ||
         body.subarray(8).toString('hex')!=='0806000000')return false
    }else if(tag==='IDAT')data.push(body)
    else if(tag==='IEND'){if(length || end+4!==b.length)return false;endSeen=true}
    else if(tag!=='sBIT')return false
    i=end+4
  }
  const stride=r.width*4+1
  const raw=inflateSync(Buffer.concat(data),{maxOutputLength:stride*r.height})
  return endSeen && raw.length===stride*r.height && Array.from({length:r.height},(_,y)=>raw[y*stride]).every(filter=>filter<=4)
}
