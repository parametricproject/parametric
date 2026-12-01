import { homedir } from 'node:os'
import { join, sep } from 'node:path'
import { pathToFileURL } from 'node:url'
import { readPackage } from '../../tools/engine/package-files.js'

const contracts = ['module-registration','capability-discovery','application-context','operation-request','validation','authorization','execution-lifecycle','execution-result','verification']

export async function loadModulePackage(root, descriptor, beforeImport) {
  const generations=join(process.env.XDG_DATA_HOME||join(homedir(),'.local/share'),'parametric-platform/components/generations')+sep
  if(root.startsWith(generations) && typeof beforeImport!=='function')throw Error('ADMISSION_CALLER')
  const { pkg, resources } = readPackage(root, descriptor, 'application')
  if (pkg.requires !== 'node24' || process.versions.node.split('.')[0] !== '24') throw Error('Unsupported module runtime')
  const entry = resources.get('entry')
  if (!entry) throw Error('Missing module entry')
  beforeImport?.(entry.path)
  const { manifest, catalog, createModule, schemas, prepareExecution } = await import(pathToFileURL(entry.path).href)
  if (manifest.module_id !== pkg.id || manifest.version !== pkg.version || catalog.module_id !== pkg.id
    || typeof createModule !== 'function' || contracts.some(id => !manifest.contract_support?.[id]?.includes('v1'))) throw Error('Incompatible application module')
  return { manifest, catalog, createModule, schemas, prepareExecution, requirements: pkg.native_backend }
}
