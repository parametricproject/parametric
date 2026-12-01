// The Launcher owns the signing key. Each window receives display text on its own anonymous pipe.
import {generateKeyPairSync, sign} from 'node:crypto'
import {spawn} from 'node:child_process'
import {fileURLToPath} from 'node:url'
import {renderLinuxTerminalChallenge,reviewJson} from '../../areas/B-integration-core/approval/linux-terminal-operator-companion.js'

function label(value) {
  return reviewJson(String(value)).slice(1,-1)
}

function desktop(text, decision, unavailable) {
  const env = Object.fromEntries(['DISPLAY','WAYLAND_DISPLAY','XAUTHORITY','XDG_RUNTIME_DIR','LANG']
    .filter(k=>process.env[k]).map(k=>[k,process.env[k]]))
  const child = spawn('/usr/bin/python3',['-I','-B',fileURLToPath(new URL('./review-window.py',import.meta.url))],
    {env,stdio:['pipe','pipe','ignore']})
  let response=''
  let closed=false
  child.stdin.on('error',()=>{})
  child.stdin.write(JSON.stringify(text)+'\n') // Keep the pipe open as an ownership lease.
  child.stdout.setEncoding('utf8').on('data',chunk=>{
    if(closed)return
    response+=chunk
    if(response.length>8){closed=true;child.kill()}
  })
  child.on('error',()=>{if(!closed) unavailable()})
  child.once('close',code=>{
    if(closed)return
    if(code===0 && ['Y\n','N\n'].includes(response)) decision(response.trim())
    else unavailable()
  })
  return ()=>{closed=true;child.stdin.destroy();child.kill()}
}

export function createReviewer({settings,send,notify=console.log,openWindow=desktop,clock=Date.now}) {
  const {privateKey,publicKey}=generateKeyPairSync('ed25519')
  let active, terminalId, stopped=false
  function clear(){
    const old=active
    active=undefined
    terminalId=undefined
    if(old){clearTimeout(old.timer);old.close?.()}
  }
  function answer(item,key){
    const id=item?.id
    if(stopped || !active || item!==active || !['Y','N'].includes(key) || clock()>=active.deadline) return false
    const challenge=active.challenge
    clear()
    if(item.confirmPolicy){
      if(key==='Y')item.confirmPolicy(sign(null,Buffer.from(JSON.stringify(challenge)),privateKey).toString('base64'))
      else notify('Policy change cancelled.')
      return true
    }
    const decision={challenge_digest:id,decision:key==='Y'?'approved':'rejected',decided_at:new Date(clock()).toISOString()}
    const signature=sign(null,Buffer.from(JSON.stringify(decision)),privateKey).toString('base64')
    try{send({decision,signature},key==='Y'?challenge:undefined)}catch{notify('Operator channel unavailable; review closed');return false}
    notify('Operator '+decision.decision+' request '+label(challenge.request_id)+'; Engine checks the signature.')
    return true
  }
  return {
    publicKey:publicKey.export({type:'spki',format:'der'}).toString('base64'),
    display(input){
      if(stopped)return
      clear() // The Engine serializes this pipe. A new frame supersedes every older UI callback.
      const challenge=structuredClone(input)
      const opts=settings()
      const indefinite=opts.seconds==='indefinite'
      if (challenge.challenge_version !== (indefinite ? 4 : 3)) throw Error('Unexpected approval protocol')
      const text=renderLinuxTerminalChallenge(challenge,{allowIndefinite:indefinite}).split('\n').slice(0,-2).join('\n')
      const id=challenge.challenge_digest
      const deadline=indefinite ? Infinity : Math.min(Date.parse(challenge.expires_at),clock()+opts.seconds*1000)
      const item={id,deadline,challenge,text:text+(indefinite ? '\nIndefinite review while this session remains live.' : '\nOperator review closes at '+new Date(deadline).toISOString())}
      active=item
      if (!indefinite) item.timer=setTimeout(()=>{if(active===item){clear();notify('Review expired without authorization')}},Math.max(0,deadline-clock()))
      notify('Pending operator review '+label(challenge.request_id)+' | enter review to inspect in this terminal.')
      if(opts.presenter==='desktop' && (process.env.DISPLAY||process.env.WAYLAND_DISPLAY)){
        item.close=openWindow(item.text,key=>answer(item,key),()=>{if(active===item) notify('Window unavailable. Enter review for the trusted terminal presenter.')})
      }
    },
    displayPolicy(input,confirmPolicy){
      if(stopped || active)throw Error('Operator presenter busy or closed. Inspect policy again.')
      const challenge=structuredClone(input)
      const deadline=Date.parse(challenge.expires_at)
      if(challenge.purpose!=='session-ask-block/v1' || !Number.isFinite(deadline) || deadline<=clock())throw Error('Policy review unavailable or expired.')
      const text=['Session policy change | '+challenge.members.map(row=>label(row.id)+' '+label(row.mode)+' → '+label(challenge.mode)).join('\n'),
        'Applies to every target and argument of each listed capability in this session.',
        'Ask requires independent approval per request. Block fences future commitments. Earlier commitments may still take effect.',
        'Y confirms this policy change. N cancels.',reviewJson(challenge,2)].join('\n')
      const item={id:'policy '+label(challenge.nonce),challenge,deadline,text,confirmPolicy}
      active=item
      item.timer=setTimeout(()=>{if(active===item){clear();notify('Policy review expired. Inspect again.')}},Math.max(0,deadline-clock()))
      notify('Policy change awaits independent confirmation. Enter review.')
      if(settings().presenter==='desktop' && (process.env.DISPLAY||process.env.WAYLAND_DISPLAY))
        item.close=openWindow(text,key=>answer(item,key),()=>{if(active===item)notify('Enter review for trusted terminal confirmation.')})
    },
    cancelPolicy(){if(active?.confirmPolicy)clear()},
    terminal(){if(!active || clock()>=active.deadline)throw Error('No live operator review')
      active.close?.();active.close=undefined
      terminalId=active
      return active.text
    },
    key(key){return Boolean(terminalId && answer(terminalId,key))},
    cancel(digest){
      if(!active || active.id!==digest)return
      clear()
      notify('Engine cancelled this review')
    },
    status:()=>active?.confirmPolicy?active.id:active && label(active.challenge.request_id),
    close(){stopped=true;clear()},
  }
}
