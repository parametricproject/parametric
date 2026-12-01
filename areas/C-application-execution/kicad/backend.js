import {McpServer,fromJsonSchema} from '@modelcontextprotocol/server'
import {StdioServerTransport} from '@modelcontextprotocol/server/stdio'
import {backendSchema,operations,toolName,version} from './catalog.js'
import {run} from './peer.js'
const server=new McpServer({name:'kicad-saved-board',version})
for(const [id,[description]] of Object.entries(operations)){
  server.registerTool(toolName(id),{description,inputSchema:fromJsonSchema(backendSchema(id))},async args=>{
    if(args.target.project!==process.env.KICAD_ENROLLED_PROJECT)throw Error('KiCad enrollment changed')
    return {structuredContent:JSON.parse(await run('worker',[],[id,args])),content:[{type:'text',text:'Native saved board readback'}]}
  })
}
await server.connect(new StdioServerTransport())
