import { createServer } from 'node:net'
import { randomBytes, timingSafeEqual } from 'node:crypto'
import { attachedTransport } from './host-backend.js'
import { operatorChannel } from './operator-channel.js'
import { once } from 'node:events'
import { lstatSync, mkdirSync, mkdtempSync, realpathSync, rmdirSync, rmSync, writeFileSync, unlinkSync } from 'node:fs'
import { basename, dirname, join, sep } from 'node:path'
import { StdioServerTransport } from '@modelcontextprotocol/server/stdio'
import { startEngine } from './session.js'
import {openAdmission} from './component-admission.js'
import {installedFile} from './package-files.js'
import { discoverInstallation, selectPackages } from './catalog.js'

import {acquireComponentOwner,bindEndpoint,engineRoot,installationAuthority} from './component-gate.js'
import { instanceDirectory } from './state.js'


const runtime = process.env.XDG_RUNTIME_DIR
if (!runtime || realpathSync(runtime) !== runtime) throw Error('Set an absolute private XDG_RUNTIME_DIR')
const stat = lstatSync(runtime)
if (!stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o077)) throw Error('Unsafe runtime directory')
process.umask(0o077)
const directory = join(runtime, 'parametric-engine')
mkdirSync(directory, { mode: 0o700 }) // Exclusive; never unlink another owner's socket.
const workspace = mkdtempSync(join(directory,'module-'))
const socket = join(directory,'northbound.sock')
const connections = new Set()
const loading = new Set()
const server = createServer({ pauseOnConnect: true })
const key = process.env.PARAMETRIC_OPERATOR_VERIFY_KEY
let token
let hostTransport
let approval
let engine
let instance
try {
  if(key || process.argv.slice(2).some(id=>id!=='-'))installationAuthority(instanceDirectory({create:false}))
  instance = acquireComponentOwner(instanceDirectory(),{role:'engine'})
  const args=process.argv.slice(2)
  let selection,payloadRoot=engineRoot
  if(args[0]==='--local-edition'){
    if(args.length!==2 && !(args.length===4 && args[2]==='--expected-head' && /^[a-f0-9]{64}$/.test(args[3])))throw Error('ADMISSION_INVALID')
    const edition=args[1],reader=openAdmission({stateDirectory:instanceDirectory({create:false}),owner:instance,requiredDomain:'local-operator'})
    const resolved=reader.resolveLocal(edition)
    if(args[3] && args[3]!==resolved.sha256)throw Error('ADMISSION_STALE')
    payloadRoot=resolved.root
    const node=join(payloadRoot,'nodes',edition)
    const binding=JSON.parse(installedFile(node,'node.json').text)
    const entry=item=>({root:dirname(join(node,item.file)),descriptor:basename(item.file)})
    const application=entry(binding.application)
    reader.check({edition,action:'discovery',caller:join(application.root,application.descriptor)},resolved)
    const identity=binding.agent.identity.split('@')
    selection={localEdition:edition,localHead:resolved,application,definitions:[entry(binding.agent)],
      assignment:{primary_agent:{agent_id:identity[0],definition_version:identity[1]}}}
  }else selection=selectPackages(discoverInstallation(),args)
  if(instance.generation){
    for(const pkg of [selection.application,...selection.definitions].filter(Boolean)){
      if(realpathSync(pkg.root)!==pkg.root || !pkg.root.startsWith(payloadRoot+sep))
        throw Error('Selected package is outside the owned component generation')
    }
  }
  if (selection.assignment) selection.assignment.core_node_id = instance.id
  if (key) {
    const emit = frame => process.stdout.write(JSON.stringify(frame)+'\n')
    if (process.env.PARAMETRIC_HOST_BACKEND === 'attached') hostTransport = attachedTransport(emit)
    approval = operatorChannel(process.stdin,emit,hostTransport,frame=>engine.policyCommand(frame))
    token = randomBytes(32)
    writeFileSync(join(directory,'invoke.key'),token,{flag:'wx',mode:0o600})
  }
  engine = await startEngine({ workspace, ...selection, componentOwner:instance,
    execution:approval && {indefiniteReview:process.env.PARAMETRIC_REVIEW_MODE === 'indefinite',directory:instanceDirectory(),approval,operatorVerificationKey:key,hostTransport} })
  if(instance.generation)process.on('SIGHUP',()=>{
    try{console.log(JSON.stringify({securityPolicy:engine.refreshPolicy()}))}
    catch(error){console.log(JSON.stringify({securityPolicyError:error.code??'ADMISSION_UNAVAILABLE'}))}
  })
  function attach(stream) {
    const transport = new StdioServerTransport(stream, stream)
    const setup = engine.connect(transport)
    loading.add(setup)
    stream.once('close', () => {
      connections.delete(stream)
      setup.then(peer => peer.close()).catch(() => {})
    })
    setup.then(() => stream.resume(), () => stream.destroy()).finally(() => loading.delete(setup))
    stream.on('error', () => stream.destroy())
  }
  server.on('connection', stream => {
    connections.add(stream)
    stream.once('close',()=>connections.delete(stream))
    stream.on('error',()=>stream.destroy())
    if (!token) return attach(stream)
    stream.setTimeout(3000,()=>stream.destroy())
    const authenticate = () => {
      const bytes = stream.read(token.length)
      if (!bytes) return
      stream.removeListener('readable',authenticate)
      if (!timingSafeEqual(bytes,token)) return stream.destroy()
      stream.setTimeout(0)
      attach(stream)
    }
    stream.on('readable',authenticate)
  })
  server.listen(socket)
  await once(server,'listening')
  if(instance.generation)bindEndpoint(instanceDirectory(),instance,socket)
  const shutdown = new Promise(resolve => {
    process.once('SIGTERM',resolve)
    process.once('SIGINT',resolve)
  })
  console.log(JSON.stringify({ ...engine.status, instance:instance.id, socket }))
  await shutdown
} finally {
  for (const stream of connections) stream.destroy()
  if (server.listening) await new Promise(resolve => server.close(resolve))
  await Promise.allSettled(loading)
  approval?.close()
  await engine?.close()
  instance?.close()
  if (token) unlinkSync(join(directory,'invoke.key'))
  rmSync(workspace,{recursive:true})
  rmdirSync(directory)
}
