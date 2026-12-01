import {join} from 'node:path'
import {pathToFileURL} from 'node:url'
import {installedReceipt} from './index.js'

const editions={
  'kicad@0.1.0-dev.2':[
    '67d859ceab658d1ea2b903e9a1aad59810ca34429c4b7c44e58712593062bac4',
    'b8b26c8df8eb3b14ce707fe2a25c0a1832767b16ff82add2f18984a917922240',
  ],
  'kicad@0.1.0-dev.3':[
    '09fe2e88152cb7e6ed46ff8a278a7bd15cdb7c9478c2eb4080174e1c125012e6',
    '477c4f7f47c3616434449de18752c43b0c94198ad56cb6c18fc639130a4b0166',
  ],
}
const revision=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/

export function decorateKiCad(node,api,check){
  const edition=editions[node.id]
  if(!edition || node.binding!==edition[0] || installedReceipt(node.home)!==edition[1])return api
  return {async applicationAction(action,values){
    const report=await api.applicationAction(action,values)
    if(!report.canStart)return report
    let freshness='Saved revision unknown. Use 2 live to check it.'
    if(action==='setup.check' && report.state==='qualified'){
      try{
        const peer=join(node.application.root,'peer.js')
        check?.(peer)
        const {run}=await import(pathToFileURL(peer))
        check?.(peer)
        const target=JSON.parse(await run('target'))
        if(revision.test(target.revision??'') && /^[a-f0-9]{64}$/.test(target.guard??''))
          freshness='Current governed saved revision '+target.revision+'.'
      }catch(error){if(error.code?.startsWith('ADMISSION_'))throw error;freshness='Saved revision could not be verified.'}
    }
    const copy='Use 2 start to open a fresh editable copy. Existing copies keep their own edits and never track governed revisions.'
    return {...report,next:[report.next,freshness,copy].join('\n')}
  }}
}
