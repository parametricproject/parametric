import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { installedFile, readPackage } from './package-files.js'
import { fileURLToPath } from 'node:url'
export const referenceModule = { root: fileURLToPath(new URL('../../areas/C-application-execution/freecad', import.meta.url)), descriptor: 'module.package.json' }
export const referenceAgent = { root: fileURLToPath(new URL('../../areas/D-agent-definition', import.meta.url)), descriptor: 'designer.package.json' }



export function discoverInstallation() {
  const config = join(process.env.XDG_CONFIG_HOME || join(homedir(),'.config'), 'parametric-platform')
  const custom = existsSync(join(config,'engine.json')) ? JSON.parse(installedFile(config,'engine.json').text) :
    { format: 1, applications: [], agents: [] }
  if (custom.format !== 1 || !Array.isArray(custom.applications) || !Array.isArray(custom.agents)) throw Error('Invalid installed catalog')
  function inventory(kind, records) {
    const entries = new Map()
    for (const record of records) {
      const { pkg } = readPackage(record.root, record.descriptor, kind)
      const id = pkg.id + '@' + pkg.version
      if (!/^[a-zA-Z0-9_.-]+@[a-zA-Z0-9_.-]+$/.test(id) || entries.has(id)) throw Error('Ambiguous installed identity')
      entries.set(id,{ ...record, pkg })
    }
    return entries
  }
  const engineTools = fileURLToPath(new URL('.', import.meta.url)).replace(/\/$/,'')
  const fixtures = existsSync(join(engineTools,'fixture-catalog.json'))
    ? JSON.parse(installedFile(engineTools,'fixture-catalog.json').text)
    : { applications: [], agents: [] }
  const present = record => existsSync(join(record.root,record.descriptor)) ? [record] : []
  return { applications: inventory('application',[...present(referenceModule),...custom.applications,...fixtures.applications]),
    agents: inventory('agent',[...present(referenceAgent),...custom.agents,...fixtures.agents]) }
}

export function selectPackages(installation, [app = '-', primary = '-', secondary = '-', ...extra]) {
  if (extra.length || (primary === '-' && secondary !== '-')) throw Error('Invalid selection')
  function select(entries,key,role) {
    if (key === '-') return undefined
    const entry = entries.get(key)
    if (!entry || (role && entry.pkg.role !== role)) throw Error('Unavailable package or incompatible role: ' + key)
    return entry
  }
  const application = select(installation.applications,app)
  const first = select(installation.agents,primary,'primary')
  const second = select(installation.agents,secondary,'secondary')
  const ref = entry => ({ agent_id: entry.pkg.id, definition_version: entry.pkg.version })
  return { application, definitions: [first,second].filter(Boolean), assignment: first && {
    core_node_id: 'portable-engine', primary_agent: ref(first), ...(second && {secondary_agent:ref(second)}),
  } }
}
