// Read the running Engine's private selection resource through the maintained connector.
import {Client} from '@modelcontextprotocol/client'
import {StdioClientTransport} from '@modelcontextprotocol/client/stdio'
import {homedir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'

export function engineConnectorEnvironment(ipc,locations=process.env) {
  return {XDG_RUNTIME_DIR:ipc,
    XDG_DATA_HOME:locations.XDG_DATA_HOME || join(homedir(),'.local/share'),
    XDG_STATE_HOME:locations.XDG_STATE_HOME || join(homedir(),'.local/state')}
}

export function engineTransport(ipc,locations) {
  const env=engineConnectorEnvironment(ipc,locations)
  return new StdioClientTransport({command:'node',
    args:[fileURLToPath(new URL('../../tools/engine/connect.js',import.meta.url))],env})
}

export async function readEngineSelection(client) {
  const resource=await client.readResource({uri:'parametric://engine/selection'})
  const selection=JSON.parse(resource.contents[0].text)
  const finite=selection.approvalInterface==='launcher-terminal-v1' && selection.reviewMode===undefined
  const indefinite=selection.approvalInterface==='signed-live-review-v4' && selection.reviewMode==='indefinite'
  if (selection.executionEnabled===false && selection.approvalInterface===undefined && selection.reviewMode===undefined) return selection
  if (selection.executionEnabled===true && (finite || indefinite)) return selection
  throw Error('Unsupported Engine review protocol')
}

export async function inspectEngineSelection(ipc) {
  const client=new Client({name:'parametric-selection',version:'1'})
  try {
    await client.connect(engineTransport(ipc))
    return await readEngineSelection(client)
  } finally { await client.close() }
}
