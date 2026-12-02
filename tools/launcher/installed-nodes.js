// Only published local product directories participate in consumer discovery.
import {existsSync,readdirSync} from 'node:fs'
import {createHash} from 'node:crypto'
import {join} from 'node:path'
import {fileURLToPath,pathToFileURL} from 'node:url'
import {installedFile,readPackage} from '../engine/package-files.js'
import {loadAgentPackages} from '../../areas/D-agent-definition/definition-loader.js'
import {localReader} from './official-admission.js'
import {installedReceipt,reviewedReceipt} from './bindings/index.js'

export const installation=fileURLToPath(new URL('../../',import.meta.url)).replace(/\/$/,'')
const key=/^[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+$/
class BlockedEdition extends Error {}
export function installedNodes(root=installation,report=()=>{}){
  const base=join(root,'nodes')
  const nodes=new Map()
  for(const dir of existsSync(base)?readdirSync(base,{withFileTypes:true}):[]){
    if(dir.name.startsWith('.'))continue
    try{
      if(!dir.isDirectory())throw Error('Invalid installed Node directory')
      nodes.set(dir.name,readNode(base,dir.name))
    }
    catch(error){report(error instanceof BlockedEdition?error.message:
      'Node unavailable: '+(key.test(dir.name)?dir.name:'invalid directory')+'; reimport its reviewed product to repair')}

  }
  if(root===installation){
    try{
      const reader=localReader()
      for(const id of reader.localEditions()){
        if(!key.test(id))throw Error()
        if(existsSync(join(base,id)))continue
        try{nodes.set(id,localNode(id,reader))}
        catch{report('Local Node unavailable: '+id+'. Inspect c local.')}
      }
    }catch{ /* Local enrollment may be absent. The official catalog remains independently verifiable. */ }
  }
  return nodes
}
export function installedNode(id){
  try{
    if(!key.test(id))throw Error()
    const base=join(installation,'nodes')
    if(existsSync(join(base,id)))return readNode(base,id)
    return localNode(id,localReader())
  }
  catch(error){
    if(error instanceof BlockedEdition)throw error
    throw Error('Node integrity check failed. Reimport its reviewed product.')
  }
}
function localNode(id,reader){
  const item=reader.resolveLocal(id)
  if(item.edition!==id || item.authority?.mode!=='local-operator' ||
    !/^[0-9a-f]{64}$/.test(item.receipt_sha256) || !/^[0-9a-f]{64}$/.test(item.binding_sha256))throw Error()
  return readNode(join(item.root,'nodes'),id,item)
}
function readNode(base,id,local){
  if(!key.test(id))throw Error('Invalid installed Node directory')
  const home=join(base,id)
  if(local && installedReceipt(home)!==local.receipt_sha256)throw Error()
  if(!local){
    const hashes=JSON.parse(installedFile(home,'installation-files.json').text)
    for(const [file,digest] of Object.entries(hashes))installedFile(home,file,digest)
  }
  const binding=installedFile(home,'node.json',local?.binding_sha256).text
  const digest=createHash('sha256').update(binding).digest('hex')
  const spec=JSON.parse(binding)
  if(spec.format!==1 || spec.engine_api!==1 || spec.contracts!=='v1' || spec.id+'@'+spec.version!==id)throw Error('Incompatible installed Node')
  const product=JSON.parse(installedFile(local?installation:join(base,'..'),'launcher-product.json').text)
  const excluded=product.incompatibleNodeReceipts
  if(excluded!==undefined){
    if(!Array.isArray(excluded) || excluded.some(r=>typeof r!=='string' || !/^[0-9a-f]{64}$/.test(r)))throw Error('Invalid Launcher product inventory')
    if(excluded.includes(reviewedReceipt(id,digest)) || excluded.includes(local?.receipt_sha256??installedReceipt(home)))
      throw new BlockedEdition(id+' is blocked by this Launcher release. Import the corrected Node edition.')
  }
  function entry(kind){
    const {file,sha256,identity}=spec[kind]
    const checked=installedFile(home,file,sha256)
    const cut=checked.path.lastIndexOf('/')
    const root=checked.path.slice(0,cut), descriptor=checked.path.slice(cut+1)
    const {pkg}=readPackage(root,descriptor,kind)
    if(pkg.id+'@'+pkg.version!==identity || (kind==='agent' && pkg.role!=='primary'))throw Error('Incompatible Node assignment')
    return {root,descriptor,pkg}
  }
  const application=entry('application'), agent=entry('agent')
  const primary=loadAgentPackages([agent]).available.get(spec.agent.identity)
  const panel=installedFile(home,spec.panel.file,spec.panel.sha256)
  return {id,home,spec,binding:digest,...(local && {head:{revision:local.revision,sha256:local.sha256}}),domain:local?'local-operator':'official-pnap',receipt:local?.receipt_sha256,
    application,agent,primary,panel:pathToFileURL(panel.path).href}
}
export function sessionNode(ipc){
  if(!existsSync(join(ipc,'selected-node.json')))return
  const {id,domain,binding,receipt}=JSON.parse(installedFile(ipc,'selected-node.json').text)
  const node=installedNode(id)
  if((domain??'official-pnap')!==node.domain || receipt!==node.receipt || (binding!==undefined && binding!==node.binding))throw Error('Installed Node unavailable for this session')
  return node
}
