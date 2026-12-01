import {fileURLToPath} from 'node:url'
import {lstatSync,readFileSync} from 'node:fs'
import {join} from 'node:path'

// Application-specific E adapters for the exact reviewed legacy products.
const editions={
  'gimp@0.1.0-dev.1':{
    binding:'8c34b40ab12b9e9a5aee3000fbdb20c08a3e84374296c34a61c2cdcf96f7c032',
    receipt:'eed07274c9415474874c919d23d5da54593632a0b6d55a7e7bfd69f097555d85',
    adapter:'./gimp.js'},
  'gimp@0.1.0-dev.2':{
    binding:'e7cb41c91bc25538324edee82ee01bbd2c51a67cc17333e36a0d9cb2064150b2',
    receipt:'3621d87837175d7ad52d35ff6831a67fee456a2caca2140e017b8cda9bb1b3f8',
    adapter:'./gimp.js'},
}
export function reviewedReceipt(id,binding){
  const edition=editions[id]
  if(edition?.binding===binding)return edition.receipt
}
export function installedReceipt(home){
  const path=join(home,'.product-digest'),st=lstatSync(path)
  if(!st.isFile() || st.uid!==process.getuid() || st.mode&0o022 || st.size!==64)throw Error('Invalid installed product receipt')
  const digest=readFileSync(path,'utf8')
  if(!/^[0-9a-f]{64}$/.test(digest))throw Error('Invalid installed product receipt')
  return digest
}
export async function compatibilityPanel(node,panel,check){
  const edition=editions[node.id]
  if(!edition || edition.binding!==node.binding || installedReceipt(node.home)!==edition.receipt)return
  const adapter=new URL(edition.adapter,import.meta.url)
  check?.(fileURLToPath(adapter))
  const implementation=await import(adapter)
  check?.(fileURLToPath(adapter))
  return implementation.bind(node,panel,check)
}
