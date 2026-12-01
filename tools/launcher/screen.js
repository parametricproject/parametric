import {emitKeypressEvents} from 'node:readline'
import {terminalInput} from './terminal-input.js'
import {format} from 'node:util'

// Only Launcher-owned output is buffered. No review or provider configuration is written to a log file.
export function createScreen({header,nav=[],mainActions=[],status,pending,handle,decide,exit,interrupt}){
  const input=process.stdin,out=process.stdout
  const saved={log:console.log,error:console.error}
  const raw=input.isRaw
  let events=[],body=[],title='Recent events',prompt='Command',line='',offset=0,busy=false,modal=false,closed=false,copying=false,usable=true
  const clean=s=>s.replace(/[\x00-\x09\x0b-\x1f\x7f-\x9f\p{Cf}\u2028\u2029]/gu,c=>'\\u{'+c.codePointAt(0).toString(16)+'}')
  let actions=mainActions,focus=-1,hits=[],pressed,frame=0,actionStart=0
  const interactive=()=>!closed && !busy && !modal && !copying && usable && prompt==='Command' && !line
  function resetActions(next){
    actions=next;focus=-1;actionStart=0;pressed=undefined;frame++
  }
  function actionRows(width,firstRow,maxRows){
    hits=[]
    if(!actions.length || modal || prompt!=='Command')return []
    const rows=[]
    let index=actionStart
    for(let row=0;row<maxRows && index<actions.length;row++){
      let text=row===0?'[<] ':''
      if(row===0)hits.push({x:1,end:3,y:firstRow,step:-1})
      const space=width-(row===maxRows-1?4:0)
      for(;index<actions.length;index++){
        const label=actions[index].label.replace(/[^\x20-\x7e]/g,'?').slice(0,Math.max(1,space-7))
        const button=(index===focus?'>':'[')+label+(index===focus?'<':']')
        if(text.length+button.length>space)break
        hits.push({x:text.length+1,end:text.length+button.length,y:firstRow+row,index})
        text+=button+' '
      }
      if(row===maxRows-1 && index<actions.length){
        hits.push({x:text.length+1,end:text.length+3,y:firstRow+row,step:1})
        text+='[>]'
      }
      rows.push(text)
    }
    return rows
  }
  function move(step){
    if(!actions.length)return
    focus=(focus<0?(step>0?0:actions.length-1):(focus+step+actions.length)%actions.length)
    if(!hits.some(hit=>hit.index===focus))actionStart=focus
    draw()
  }
  async function submit(command){
    busy=true
    try{await handle(command)}finally{busy=false;draw()}
  }
  function mouse(x,y,down){
    const hit=interactive() && hits.find(item=>item.y===y && x>=item.x && x<=item.end)
    if(down){pressed=hit && {x,y,frame,index:hit.index,step:hit.step};return}
    const start=pressed;pressed=undefined
    if(!hit || !start || start.x!==x || start.y!==y || start.frame!==frame || start.index!==hit.index || start.step!==hit.step)return
    if(hit.step){
      const visible=hits.filter(item=>item.index!==undefined)
      focus=hit.step>0?visible.at(-1)?.index??-1:visible[0]?.index??0
      move(hit.step)
    }
    else{focus=hit.index;void submit(actions[focus].command)}
  }
  function draw(){
    if(closed||copying)return
    if(modal && pending()!==modal){resetActions(mainActions);modal=false;title='Recent events';line='';body=[];offset=0}
    const w=Math.max(8,out.columns||80),h=Math.max(5,out.rows||24)
    const compact=w<60 && !modal
    const heading=compact?[header().split(' | ')[0],'1 Connect  2 Setup  ? Menu',
      status().split(' | ')[0]+(pending()?' | review pending':'')]:[header(),...nav,...status().split('\n')]
    const longPrompt=prompt.length>w-18
    const fixed=[...heading,title,...(longPrompt?[prompt.length>w*2?prompt.slice(0,w*2-1)+'…':prompt]:[])].flatMap(row=>{
      const text=clean(row),wrapped=[]
      for(let i=0;i<text.length;i+=w)wrapped.push(text.slice(i,i+w))
      return wrapped
    })
    usable=w>=24 && h>=Math.max(9,fixed.length+4)
    if(!usable){
      out.write('\x1b[H\x1b[JResize terminal\r\nEsc cancel   Ctrl-C exit')
      return
    }
    const buttons=actionRows(w,0,Math.max(1,Math.min(actions===mainActions?6:3,h-fixed.length-5)))
    for(const hit of hits)hit.y+=h-buttons.length-1
    const area=Math.max(1,h-fixed.length-2-buttons.length)
    const rows=(title==='Recent events'?events:body).flatMap(t=>t.split('\n')).flatMap(t=>{
      const chars=Array.from(clean(t)); const lines=[]
      for(let i=0;i<chars.length;i+=w)lines.push(chars.slice(i,i+w).join(''))
      return lines.length?lines:['']
    })
    offset=Math.min(offset,Math.max(0,rows.length-area))
    const end=rows.length-offset
    const page=rows.slice(Math.max(0,end-area),end)
    const label=longPrompt?'Answer':compact?prompt.slice(0,Math.floor(w/2)):prompt
    const value=prompt.startsWith('Authentication')?'•'.repeat(line.length):line
    const room=Math.max(1,w-label.length-2)
    const visible=value.length>room?'…'+value.slice(value.length-room+1):value
    const output=[...fixed,...page,...Array(Math.max(0,area-page.length)).fill(''),
      ...buttons,compact?'Tab select   Esc back':'Tab/arrows select   Enter opens   PgUp/PgDn scroll   Esc back   ^C exit',label+'> '+visible]
    out.write('\x1b[H'+output.slice(0,h).map(t=>'\x1b[2K'+clean(t).slice(0,w)).join('\r\n')+'\x1b[J')
  }
  function log(...args){
    const message=clean(format(...args)).slice(0,16000)
    events.push(message);events=events.slice(-80)
    if(title==='Component preparation' && !modal)body=[message]
    draw()
  }
  function view(label,text,review=false,choices=[]){
    resetActions(review?[]:label==='Recent events'?mainActions:choices)
    title=label;body=[text];modal=review
    offset=['Diagnostics','Recent events'].includes(label)?0:1e9;line='';draw()
  }
  function wheel(direction){
    if(copying || modal)return
    offset=Math.max(0,offset+3*direction)
    draw()
  }
  function paste(value){
    if(copying || modal || busy || !usable || /[\p{Cc}\p{Cf}]/u.test(value))return
    line=(line+value).slice(0,4096)
    draw()
  }
  async function key(str,k={}){
    if(k.ctrl && k.name==='c'){exit();return}
    if(copying){
      if(['return','enter','escape'].includes(k.name)){copying=false;out.write('\x1b[?1049h\x1b[?7l\x1b[?1000h\x1b[?1006h\x1b[?2004h');draw()}
      return
    }
    if(busy && k.name==='escape'){interrupt?.();return}
    if(k.name==='pageup'||k.name==='pagedown'){
      offset=Math.max(0,offset+(k.name==='pageup'?1:-1)*Math.max(1,(out.rows||24)-10));draw();return
    }
    if(busy || !usable)return
    if(k.name==='escape'){modal=false;title='Recent events';line='';offset=0;resetActions(mainActions);await submit('back');return}
    if(modal){
      if(modal===pending() && !k.ctrl&&!k.meta&&['y','n'].includes(k.name)){
        resetActions(mainActions);modal=false;title='Recent events';offset=0;decide(k.name.toUpperCase())
      }
      draw();return
    }
    if(k.name==='return'||k.name==='enter'){
      const command=interactive() && focus>=0?actions[focus].command:line;line='';await submit(command)
    }else if(interactive() && ['tab','left','right','up','down'].includes(k.name)){move(k.shift || ['left','up'].includes(k.name)?-1:1)}
    else if(k.name==='backspace'){line=Array.from(line).slice(0,-1).join('');draw()}
    else if(!k.ctrl&&!k.meta && str && !/[\x00-\x1f\x7f]/.test(str) && line.length+str.length<=4096){line+=str;draw()}
  }
  console.log=log;console.error=log
  const decoder=terminalInput(input,wheel,paste,mouse)
  emitKeypressEvents(decoder.keyboard)
  decoder.keyboard.on('keypress',key)
  function resize(){pressed=undefined;frame++;draw()}
  input.setRawMode(true);input.resume();out.on('resize',resize)
  out.write('\x1b[?1049h\x1b[?7l\x1b[?1000h\x1b[?1006h\x1b[?2004h')
  draw()
  return {view,draw,copy(command,instruction='Run in a separate terminal:'){
    copying=true
    out.write('\x1b[?1000l\x1b[?1006l\x1b[?2004l\x1b[?7h\x1b[?1049l\r\n'+clean(instruction)+'\r\n'+clean(command)+'\r\nPress Enter to return to the Launcher.\r\n')
  },prompt(s){prompt=s;pressed=undefined;frame++;draw()},restore(){
    if(closed)return
    closed=true;decoder.keyboard.off('keypress',key);decoder.close();out.off('resize',resize)
    input.setRawMode(Boolean(raw));input.pause()
    Object.assign(console,saved);out.write('\x1b[?1000l\x1b[?1006l\x1b[?2004l\x1b[?7h\x1b[?1049l')
  }}
}
