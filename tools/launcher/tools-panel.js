import {inspectNode,trustLabel} from './official-admission.js'
import {admissionTerm} from './security-status.js'
import {installedNode} from './installed-nodes.js'

export async function toolsPanel(selection,capability,engine,view,resolveNode=installedNode,inspect){
  if(!selection){view('Tools and permissions','Use n to select an admitted Node. Use c inventory and c security for read-only inspection.');return}
  const node=resolveNode(selection.id)
  if(node.binding!==selection.binding)throw Error('Node binding changed. Select the reviewed edition again.')
  const status=inspect?inspect(node.id):inspectNode(node)
  const header=[node.id,'Admission: '+status.disposition]
  if(status.validity)header.push(admissionTerm(status)??'Eligibility unavailable')
  if(status.authority)header.push((status.disposition==='admitted'?trustLabel(status.authority.mode):'Trust origin '+status.authority.mode)+' · root '+status.authority.root_sha256)
  if(!engine?.engine?.endsWith(' ready'))header.push('Execution unavailable in this Launcher session.')
  if(status.revision)header.push('Policy revision '+status.revision)
  if(node.domain!=='local-operator' && status.disposition==='withdrawn' && status.code==='ADMISSION_WITHDRAWN'){
    view('Tools and permissions',[...header,'ADMISSION_WITHDRAWN',
      'Review c inventory before preparing a composition change. For this edition use c withdraw '+node.id+' PIN SOURCE with the independently trusted component index.',
      'Review the prepared generation before confirming activation.'].join('\n'),
      [{label:'Inventory',command:'c inventory'},{label:'Security status',command:'c security'}])
    return
  }
  if(!status.catalog){
    view('Tools and permissions',[...header,status.code,'Use c security for installation status and authenticated refresh steps.'].join('\n'),
      [{label:'Security status',command:'c security'}])
    return
  }
  const ids=node.spec.capabilities.filter(id=>Object.hasOwn(status.catalog,id))
  if(!capability){
    const actions=ids.map(id=>({label:id,command:'t '+id}))
    if(engine?.sessionPolicy && ids.length)actions.unshift({label:'Inspect group policy',command:'t policy --all'})
    view('Tools and permissions',[...header,...ids].join('\n'),actions)
    return
  }
  if(!ids.includes(capability))throw Error('Capability unavailable for this Node edition. Use t to list registered tools.')
  const row=status.catalog[capability]
  const interests=node.primary?.definition?.capability_interests??[]
  const interested=interests.some(i=>i.module_id===node.application?.pkg?.id && i.capability_id===capability)
  view(capability,[...header,'Primary capability interest (advisory): '+(interested?'declared':'unconfirmed'),'Native tool: '+row.native_tool,'Effects: '+row.effects.join(', '),
    'Approval: '+row.approval,'Input schema: '+JSON.stringify(row.input_schema,null,2)].join('\n'),[...(engine?.sessionPolicy?[{label:'Session policy',command:'t policy '+capability}]:[]),{label:'All tools',command:'t'}])
}
