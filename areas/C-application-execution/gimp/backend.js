// The Engine supplies precisely the prepared call through the existing Southbound MCP SDK.
import {McpServer,fromJsonSchema} from '@modelcontextprotocol/server'
import {StdioServerTransport} from '@modelcontextprotocol/server/stdio'
import {operations,schemas,toolName} from './catalog.js'
import {callPeer,qualify} from './native-client.js'
const peer=await qualify()
const server=new McpServer({name:'gimp-restricted-peer',version:'0.1.1'})
for(const op of Object.keys(operations)){
  server.registerTool(toolName(op),{description:operations[op][0],inputSchema:fromJsonSchema(schemas[op].input_schema)},async args=>{
    const session=args.session??args.image?.session??args.layer?.image?.session
    if(session!==peer.session)throw Error('GIMP session changed')
    const result=await callPeer(op.slice(5),args)
    return {structuredContent:result,content:[{type:'text',text:'Native observation returned'}]}
  })
}
await server.connect(new StdioServerTransport())
