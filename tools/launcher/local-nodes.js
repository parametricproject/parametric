import {reviewJson} from '../../areas/B-integration-core/approval/linux-terminal-operator-companion.js'
import {isAbsolute} from 'node:path'

const sha256=/^[0-9a-f]{64}$/
const editionId=/^[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+$/
const capabilityId=/^[a-zA-Z0-9.@_+-]{1,255}$/
const matches=(pattern,text)=>typeof text==='string' && text.length<=256 && pattern.test(text)

function stagedRow(value){
  return value?.state==='staged' && value.authority==='local' && matches(editionId,value.edition) &&
    [value.receipt,value.zip_sha256,value.binding_sha256].every(v=>matches(sha256,v)) &&
    Array.isArray(value.capabilities) && value.capabilities.length>0 && value.capabilities.length<=512 && new Set(value.capabilities).size===value.capabilities.length &&
    value.capabilities.every(id=>matches(capabilityId,id))
}

export function localNodeCommands(invoke,view,owns=()=>false){
  let pending

  function dismiss(){pending=undefined}

  async function inventory(){
    const result=await invoke(['local-inventory'])
    const value=result.context
    if(!Array.isArray(result.decisions) || !result.decisions.every(row=>matches(editionId,row?.edition) &&
      matches(sha256,row.receipt) && matches(sha256,row.zip_sha256) && ['trusted','active','revoked'].includes(row.state)) ||
      new Set(result.decisions.map(row=>row.zip_sha256)).size!==result.decisions.length)throw Error('Local decision history is unavailable.')
    if(!matches(sha256,value?.generation) || !matches(sha256,value?.official_sha256) ||
      (value?.local_base!=='-' && !matches(sha256,value.local_base)))throw Error('Cannot verify the current installation. Reopen local Nodes.')
    return {decisions:result.decisions,guards:[value.generation,value.official_sha256,value.local_base]}
  }

  function decisionFor(history,row){
    const decision=history?.decisions.find(item=>item.zip_sha256===row.zip_sha256)
    if(decision && (decision.edition!==row.edition || decision.receipt!==row.receipt))throw Error('Local history does not match the staged package.')
    return decision?.state
  }

  function status(history,state){
    if(!history)return 'Local decision unavailable · inspection only'
    if(state==='revoked')return 'Local trust revoked · ineligible'
    if(state==='active')return 'Active · Local development — Operator trusted'
    if(state==='trusted')return 'Awaiting activation · Local development — Operator trusted'
    return 'Untrusted — staged, not executable'
  }

  function absoluteFile(path){
    return typeof path==='string' && isAbsolute(path) && !/[\p{Cc}\p{Cf}\u2028\u2029]/u.test(path)
  }

  async function stage(path){
    dismiss()
    if(!absoluteFile(path))
      throw Error('Choose an absolute path to a local Core Node ZIP.')
    const row=await invoke(['local-stage',path])
    if(!stagedRow(row))throw Error('Unable to verify staging. Inspect local Nodes before continuing.')
    const history=await inventory().catch(()=>undefined)
    view('Staged Node',[
      status(history,decisionFor(history,row)),row.edition,'ZIP SHA-256 '+row.zip_sha256,
      'Receipt SHA-256 '+row.receipt,'Binding SHA-256 '+row.binding_sha256,
      'Declared capabilities: '+row.capabilities.length,
      'Review the contents and native requirements before deciding whether to trust this Node on this installation.',
    ].join('\n'),[{label:'Review Node',command:'c local review '+row.zip_sha256}])
  }
  async function list(){
    dismiss()
    const history=await inventory().catch(()=>undefined)
    const result=await invoke(['local-list']).catch(()=>undefined)
    const valid=Array.isArray(result?.staged) && result.staged.every(stagedRow)
    const rows=valid?result.staged:[]
    const retained=(history?.decisions??[]).filter(item=>!rows.some(row=>row.zip_sha256===item.zip_sha256))
    const lines=[
      ...(!history?['Local decision history unavailable. Trust and activation require a verified history.']:[]),
      ...(!valid?['Staging inventory unavailable. Inspect media and the component store.']:[]),
      ...(valid && !rows.length?['No staged ZIPs.']:[]),
      ...rows.map(row=>row.edition+' · '+status(history,decisionFor(history,row))+' · ZIP '+row.zip_sha256),
      ...retained.map(item=>item.edition+' · '+status(history,item.state)+' · receipt '+item.receipt),
      'Use n to see which active editions the Kernel currently permits.',
    ]
    view('Local development Nodes',lines.join('\n'),[
      {label:'Import Node ZIP',command:'c import'},
      ...rows.map(row=>({label:'Review '+row.edition,command:'c local review '+row.zip_sha256})),
      ...retained.filter(item=>item.state!=='revoked').map(item=>({
        label:'Review removal '+item.edition,command:'c local revoke '+item.zip_sha256,
      })),
    ])
  }

  async function review(pin){
    dismiss()
    const history=await inventory().catch(()=>undefined)
    if(!matches(sha256,pin))throw Error('Select a ZIP listed in c local.')
    const row=await invoke(['local-review',pin])
    if(!stagedRow(row) || row.zip_sha256!==pin)throw Error('Staged bytes changed. Inspect c local again.')
    const details=row.details
    if(!details || !Array.isArray(details.artifacts) || !details.artifacts.length ||
      !details.artifacts.every(a=>typeof a.file==='string' && typeof a.kind==='string' &&
        Number.isSafeInteger(a.bytes) && a.bytes>=0 && matches(sha256,a.sha256)) ||
      ![details.application,details.agent,details.panel].every(entry=>typeof entry?.file==='string' && matches(sha256,entry.sha256)) ||
      typeof details.application.identity!=='string' || typeof details.agent.identity!=='string')
      throw Error('Package review is incomplete. Inspect the source ZIP and stage the reviewed bytes again.')
    const member=entry=>[entry.identity,entry.file].filter(v=>v!==undefined).map(text=>reviewJson(text)).join(' · ')+' · '+entry.sha256
    const evidence=details.evidence_sha256??null
    const effects=details.effects
    if(evidence!==null && !matches(sha256,evidence))throw Error('Invalid review evidence identity.')
    if(effects!==null && (!evidence || !effects || Array.isArray(effects) ||
      Object.keys(effects).length!==row.capabilities.length || !row.capabilities.every(id=>Object.hasOwn(effects,id) &&
        Array.isArray(effects[id]) && effects[id].every(effect=>typeof effect==='string'))))
      throw Error('Review evidence does not cover the declared capabilities.')
    const native=details.native_requirements
    if(native!==null && (!evidence || !Array.isArray(native) || !native.every(value=>typeof value==='string')))
      throw Error('Invalid native requirement declaration.')
    const state=decisionFor(history,row)
    const lines=[
      status(history,state),row.edition,'ZIP SHA-256 '+pin,
      'Receipt SHA-256 '+row.receipt,'Binding SHA-256 '+row.binding_sha256,
      'Application module · '+member(details.application),'Primary · '+member(details.agent),
      'Executable setup panel · '+member(details.panel),'Packaged components and dependencies',
      ...details.artifacts.map(a=>reviewJson(a.file)+' · '+reviewJson(a.kind)+' · '+a.bytes+' bytes · '+a.sha256),
      ...(evidence?['Review evidence SHA-256 '+evidence]:['Import the producer’s receipt-bound review evidence before trusting this ZIP.']),
      'Declared capabilities ('+row.capabilities.length+')',
      ...row.capabilities.map(id=>effects?id+' · declared effects: '+effects[id].map(text=>reviewJson(text)).join(', '):id),
      ...(!effects?['Effects: not established by a static declaration.']:[]),
      ...(native?.length?['Declared native requirements',...native.map(text=>reviewJson(text))]:
        ['Native requirements: not established by a static declaration. Review the producer’s requirements and security notice.']),
      'Locally trusted code can run with your account’s permissions. Each governed operation still requires independent Engine approval.',
    ]
    const choices=[]
    if(!['trusted','active'].includes(state))choices.push({label:'Import review evidence',command:'c local evidence '+pin})
    if(history && evidence && effects && !['trusted','active'].includes(state)){
      pending={op:'trust',pin,row,guards:history.guards}
      choices.push({label:'Trust locally',command:'c local trust '+pin})
    }
    if(state==='trusted')choices.push({label:'Review activation',command:'c local activate '+pin})
    if(state==='active')choices.push({label:'Select Node',command:'n '+row.edition})
    if(['trusted','active'].includes(state))choices.push({label:'Review removal',command:'c local revoke '+pin})
    view('Review local Node',lines.join('\n'),[...choices,{label:'Local Nodes',command:'c local'}])
  }
  async function reviewChange(op,pin){
    dismiss()
    if(!['activate','revoke'].includes(op) || !matches(sha256,pin))throw Error('Choose a locally trusted Node to manage.')
    const history=await inventory()
    const row=history.decisions.find(item=>item.zip_sha256===pin)
    if(!row || (row.state!=='trusted' && !(op==='revoke' && row.state==='active')))
      throw Error('Local decision changed. Inspect c local.')
    pending={op,pin,row,guards:history.guards}
    const prompt=op==='activate'?'Activate this locally trusted edition for selection, setup and testing.':
      'Remove local trust for this edition. Existing recovery and operation records are retained.'
    view('Review local '+(op==='activate'?'activation':'removal'),[
      row.edition,'Receipt SHA-256 '+row.receipt,'ZIP SHA-256 '+pin,prompt,
    ].join('\n'),[{label:op==='activate'?'Confirm activation':'Remove local trust',command:'c local confirm '+pin}])
  }

  async function confirm(command,pin){
    const request=pending
    dismiss()
    if(!request || pin!==request.pin || (command==='trust')!==(request.op==='trust'))
      throw Error('This local decision requires a fresh review. Open c local.')
    if(owns())throw Error('Stop the owned Engine with 6. Review the local change again.')
    const {op,row,guards}=request
    const state={trust:'trusted',activate:'active',revoke:'revoked'}[op]
    const args=['local-'+op,op==='trust'?pin:row.edition,row.receipt,...guards]
    if(op==='trust')args.push(row.details.evidence_sha256)
    const result=await invoke(args)
    if(result?.state!==state || result.edition!==row.edition || result.receipt!==row.receipt)
      throw Error('Local change outcome is uncertain. Inspect c local before any further action.')
    const next=op==='trust'?{label:'Review activation',command:'c local activate '+pin}:
      op==='activate'?{label:'Select '+row.edition,command:'n '+row.edition}:{label:'Local Nodes',command:'c local'}
    const message=op==='trust'?'Local development — Operator trusted. Review activation to make this edition available.':
      op==='activate'?'Active · Local development — Operator trusted. Select the edition, then use 2 setup and 2 live.':
      'Local trust removed. Existing operation records and recovery evidence are retained.'
    view('Local Node decision',[row.edition,'Receipt SHA-256 '+row.receipt,message].join('\n'),[next])
  }
  async function evidence(pin){
    dismiss()
    if(!matches(sha256,pin))throw Error('Choose a staged ZIP in c local.')
    const row=await invoke(['local-review',pin])
    if(!stagedRow(row) || row.zip_sha256!==pin)throw Error('Staged package changed. Reopen local Nodes.')
    return {prompts:['Absolute path to receipt-bound local review JSON'],submit:async([path])=>{
      if(!absoluteFile(path))throw Error('Choose an absolute path to the local review JSON.')
      const result=await invoke(['local-evidence',path,pin,row.receipt])
      if(result.receipt!==row.receipt || result.zip_sha256!==pin || !matches(sha256,result.evidence_sha256))
        throw Error('Unable to verify retained evidence. Inspect c local.')
      return review(pin)
    }}
  }
  return {stage,list,review,evidence,reviewChange,confirm,dismiss}
}
