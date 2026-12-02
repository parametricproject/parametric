import {fileURLToPath} from 'node:url'
import {requireNode} from './official-admission.js'
import {installedNode} from './installed-nodes.js'
import {compatibilityPanel} from './bindings/index.js'

// Invoked by the owning Engine with its edition, reviewed binding and head-bound check.
export async function checkSelectedNative({edition,binding,check,signal,authority='official-pnap',expectedHead}){
  const node=installedNode(edition)
  const subject=requireNode(node)
  if(node.domain!==authority || (node.domain==='local-operator' && (subject.sha256!==expectedHead?.sha256 ||
    subject.revision!==expectedHead?.revision)))throw Error('ADMISSION_STALE')
  if(node.binding!==binding)throw Error('ADMISSION_STALE')
  function verify(action,path){
    signal.throwIfAborted()
    check(action,path)
  }
  const caller=fileURLToPath(node.panel)
  verify('panel',caller)
  const panel=await import(node.panel)
  verify('panel',caller)
  const api=panel.setupVersion===1?panel:await compatibilityPanel(node,panel,path=>verify('connect',path))
  if(!api)return {state:'blocked'}
  verify('panel',caller)
  const result=await api.applicationAction('setup.check',{})
  verify('panel',caller)
  return {state:result?.state==='qualified'?'qualified':'blocked'}
}
