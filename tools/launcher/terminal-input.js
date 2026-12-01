import {PassThrough} from 'node:stream'
import {StringDecoder} from 'node:string_decoder'

export function terminalInput(input,onWheel,onPaste,onMouse=()=>{}){
  const keyboard=new PassThrough()
  const decoder=new StringDecoder('utf8')
  const escape='\x1b'
  const start=escape+'[200~',end=escape+'[201~'
  let discardMouse=false,legacyBytes=0
  let pending='',paste=null,timer
  function consume(text){
    clearTimeout(timer)
    pending+=text
    while(pending){
      if(legacyBytes){
        const count=Math.min(legacyBytes,pending.length)
        legacyBytes-=count;pending=pending.slice(count);continue
      }
      if(discardMouse){
        const end=pending.search(/[Mm]/)
        if(end<0){pending='';return}
        pending=pending.slice(end+1);discardMouse=false;continue
      }
      if(paste!==null){
        const close=pending.indexOf(end)
        if(close>=0){
          onPaste((paste+pending.slice(0,close)).slice(0,4096))
          paste=null
          pending=pending.slice(close+end.length)
          continue
        }
        // Keep a possible split terminator across reads.
        let keep=end.length-1
        while(keep && !end.startsWith(pending.slice(-keep)))keep--
        if(keep>=pending.length)return
        const count=pending.length-keep
        paste=(paste+pending.slice(0,count)).slice(0,4096)
        pending=pending.slice(count)
        return
      }
      const next=pending.indexOf(escape)
      if(next!==0){
        const count=next===-1?pending.length:next
        keyboard.write(pending.slice(0,count))
        pending=pending.slice(count)
        continue
      }
      if(pending.startsWith(start)){
        paste=''
        pending=pending.slice(start.length)
        continue
      }
      if(pending.startsWith(escape+'[M')){
        pending=pending.slice(3);legacyBytes=3;continue
      }
      const mouse=/^\x1b\[<(\d{1,3});(\d{1,5});(\d{1,5})([Mm])/.exec(pending)
      if(mouse){
        if(mouse[4]==='M' && ['64','65'].includes(mouse[1]))onWheel(mouse[1]==='64'?1:-1)
        if(mouse[1]==='0')onMouse(Number(mouse[2]),Number(mouse[3]),mouse[4]==='M')
        pending=pending.slice(mouse[0].length)
        continue
      }
      if(pending.startsWith(escape+'[<') && !/^\x1b\[<[\d;]{0,16}$/.test(pending)){
        discardMouse=true;continue
      }
      if(start.startsWith(pending) || /^\x1b\[<[\d;]{0,16}$/.test(pending)){
        timer=setTimeout(()=>{
          if(pending.startsWith(escape+'[<'))discardMouse=true
          else keyboard.write(pending)
          pending=''
        },40)
        return
      }
      keyboard.write(pending[0])
      pending=pending.slice(1)
    }
  }
  const receive=chunk=>consume(decoder.write(chunk))
  input.on('data',receive)
  return {keyboard,close(){clearTimeout(timer);input.off('data',receive);keyboard.end()}}
}
