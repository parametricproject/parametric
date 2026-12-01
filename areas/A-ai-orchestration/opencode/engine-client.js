import {sessionNode} from '../../../tools/launcher/installed-nodes.js'
import { Client } from '@modelcontextprotocol/client'
import { engineTransport, readEngineSelection } from '../engine-selection.js'
import { OPENCODE_PARAMETRIC_PRIMARY_ID, openCodeParametricToolName } from './parametric-cordis-plugin.js'

// The finite Engine clock runs for up to 60s and begins after callTool starts.
// Leave bounded room for its terminal result to cross the connector.
const finiteRequestTimeoutMs = 75_000

// Operator review stays in the Launcher. Never switch to
// in-process execution when the independently selected Engine is unavailable.
export async function connectDiscoveryEngine(ipc,locations) {
  const client = new Client({ name: 'parametric-opencode', version: '1' })
  try {
    await client.connect(engineTransport(ipc,locations))
    const selection = await readEngineSelection(client)
    const node=sessionNode(ipc)
    if(node && (selection.moduleId!==node.application.pkg.id || selection.primary?.agent_id!==node.agent.pkg.id ||
      selection.primary?.definition_version!==node.agent.pkg.version))throw Error('Selected Node and Engine disagree')
    if (!node && (selection.primary?.agent_id !== 'designer' || selection.primary.definition_version !== 'r1')) throw Error('Unsupported Engine assignment')
    const {tools:catalog} = await client.listTools()
    const tools = catalog.map(tool=>{
      const id = tool._meta?.['parametric/capability-id']
      if (typeof id !== 'string' || tool.name !== openCodeParametricToolName(id)) throw Error('Invalid Engine catalog identity')
      return { capabilityId:id, mcpToolName:tool.name, openCodeToolName:tool.name, description:tool.description, schema:tool.inputSchema }
    })
    return { approvalInterface:selection.approvalInterface, agentId:node?`parametric_primary_${node.agent.pkg.id}_${node.agent.pkg.version}`:OPENCODE_PARAMETRIC_PRIMARY_ID, moduleId:selection.moduleId, tools,
      northbound:{callTool:(name,args,{signal}={})=>client.callTool({name,arguments:args},
        selection.reviewMode === 'indefinite'
          // The SDK registers the callback against this request's progress token.
          ? {signal, timeout:30000, resetTimeoutOnProgress:true, onprogress(){}}
          : {signal, timeout:finiteRequestTimeoutMs})},close:()=>client.close() }
  } catch (error) { await client.close();throw error }
}
