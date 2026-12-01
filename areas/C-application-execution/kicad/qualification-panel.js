import {isAbsolute} from 'node:path'
import {run} from './peer.js'
export const setupVersion=1
const field={id:'target',label:'Absolute path to KiCad 10.0.8 x86-64 lite AppImage'}
const select={state:'selected',canEnroll:true,fields:[field],detail:'Enroll the pinned KiCad artifact and initialize a private passive PCB project.',
  next:'Select the extracted .AppImage from the official lite tar.'}
const enrolled={state:'enrolled',canStart:true,detail:'Saved-board backend enrolled.',next:'Check the native version, or open a separate editable PCB Editor copy.'}
export async function applicationAction(action,values={}){
  try{
    if(action==='setup.inspect')return await run('inspect')==='enrolled'?enrolled:select
    if(action==='setup.plan'||action==='setup.enroll'){
      if(typeof values.target!=='string'||!isAbsolute(values.target))return select
      if(action==='setup.plan')return {...select,state:'configured',detail:'Verify and extract '+values.target+' and initialize the private Study project.'}
      await run('enroll',[values.target])
      return enrolled
    }
    if(action==='setup.check'||action==='live'){
      const project=await run('check')
      return {...enrolled,state:'qualified',detail:'KiCad 10.0.8 CLI and bundled PCB bindings loaded. Enrolled project '+project,
        next:'Choose finite review and native execution. Inspect the saved board through the governed tool.'}
    }
    if(action==='setup.start')return {...enrolled,detail:'Requested PCB Editor for a separate editable project copy in '+await run('start')}
    throw Error('Unsupported KiCad setup action')
  }catch(e){return {state:'blocked',detail:e.message,next:'Inspect the private enrollment and the pinned AppImage using the Node guide.'}}
}
export async function inspect(live=false){const s=await applicationAction(live?'setup.check':'setup.inspect');console.log(s.detail,s.next)}
