// Only published local product directories participate in consumer discovery.
import {existsSync,readdirSync} from 'node:fs'
import {createHash} from 'node:crypto'
import {join} from 'node:path'
import {fileURLToPath,pathToFileURL} from 'node:url'
import {installedFile,readPackage} from '../engine/package-files.js'
import {loadAgentPackages} from '../../areas/D-agent-definition/definition-loader.js'
import {installedReceipt,reviewedReceipt} from './bindings/index.js'

export const installation=fileURLToPath(new URL('../../',import.meta.url)).replace(/\/$/,'')
const key=/^[a-z][a-z0-9.-]*@[a-zA-Z0-9.-]+$/
class BlockedEdition extends Error {}
export function installedNodes(root=installation,report=()=>{}){
  const base=join(root,'nodes')
  const nodes=new Map()
  if(!existsSync(base))return nodes
  for(const dir of readdirSync(base,{withFileTypes:true})){
    if(dir.name.startsWith('.'))continue
    try{
      if(!dir.isDirectory())throw Error('Invalid installed Node directory')
      nodes.set(dir.name,readNode(base,dir.name))
    }
    catch(error){report(error instanceof BlockedEdition?error.message:
      'Node unavailable: '+(key.test(dir.name)?dir.name:'invalid directory')+'; reimport its reviewed product to repair')}

  }
  return nodes
}
export function installedNode(id){
  try{return readNode(join(installation,'nodes'),id)}
  catch(error){
    if(error instanceof BlockedEdition)throw error
    throw Error('Node integrity check failed. Reimport its reviewed product.')
  }
}
function readNode(base,id){
  if(!key.test(id))throw Error('Invalid installed Node directory')
  const home=join(base,id)
  const hashes=JSON.parse(installedFile(home,'installation-files.json').text)
  for(const [file,digest] of Object.entries(hashes))installedFile(home,file,digest)
  const binding=installedFile(home,'node.json').text
  const digest=createHash('sha256').update(binding).digest('hex')
  const spec=JSON.parse(binding)
  if(spec.format!==1 || spec.engine_api!==1 || spec.contracts!=='v1' || spec.id+'@'+spec.version!==id)throw Error('Incompatible installed Node')
  const product=JSON.parse(installedFile(join(base,'..'),'launcher-product.json').text)
  const excluded=product.incompatibleNodeReceipts
  if(excluded!==undefined){
    if(!Array.isArray(excluded) || excluded.some(r=>typeof r!=='string' || !/^[0-9a-f]{64}$/.test(r)))throw Error('Invalid Launcher product inventory')
    if(excluded.includes(reviewedReceipt(id,digest)) || excluded.includes(installedReceipt(home)))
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
  return {id,home,spec,binding:digest,
    application,agent,primary,panel:pathToFileURL(panel.path).href}
}
export function sessionNode(ipc){
  if(!existsSync(join(ipc,'selected-node.json')))return
  const id=JSON.parse(installedFile(ipc,'selected-node.json').text).id
  const node=installedNodes().get(id)
  if(!node)throw Error('Installed Node unavailable for this session')
  return node
}
