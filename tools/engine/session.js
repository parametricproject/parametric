import { createAreaBModuleRuntime } from '../../areas/B-integration-core/runtime/area-b-runtime.js'
import { loadModulePackage } from '../../areas/C-application-execution/module-loader.js'
import { loadAgentPackages } from '../../areas/D-agent-definition/definition-loader.js'
import { createCordisNorthboundMcp } from '../../areas/B-integration-core/mcp/northbound/cordis-northbound-mcp.js'
import { evaluateCapabilityEligibility } from '../../areas/D-agent-definition/eligibility/capability-eligibility.js'
import {join,relative} from 'node:path'
import {openAdmission} from './component-admission.js'
import {engineRoot,assertPolicyOwner} from './component-gate.js'
import {executionFloor} from '../../areas/B-integration-core/execution/provenance-floor.js'
import {openSessionPolicy,sessionPolicyInputs} from './session-policy.js'
import {instanceDirectory} from './state.js'
import {installedFile} from './package-files.js'
import { configureExecution } from './execution.js'
import { McpServer } from '@modelcontextprotocol/server'
export { referenceModule, referenceAgent } from './catalog.js'

// A managed execution owner has one policy namespace even with many peers.
const executionOwners=new WeakSet()

export async function startEngine(options, composeRuntime = createAreaBModuleRuntime) {
  let hooks
  try {
    const session=await startSession(options,composeRuntime,registered=>{hooks=registered})
    if(!hooks)return session
    const close=session.close
    session.close=async()=>{try{await close()}finally{hooks.deregister()}}
    return session
  } catch(error) {
    hooks?.deregister()
    throw error
  }
}

async function startSession({ application, definitions = [], assignment, workspace, execution, componentOwner, localEdition, localHead }, composeRuntime, ownHooks) {
  const stateDirectory=instanceDirectory({create:false})
  const reader=openAdmission({stateDirectory,owner:componentOwner,...(localEdition!==undefined && {requiredDomain:'local-operator'})})
  let request,stamp,binding,policy,localProvenance
  function check(action){
    if(request)return reader.check({...request,action},stamp)
  }
  if(application || definitions.length || execution){
    if(!componentOwner?.generation)throw Error('ADMISSION_OWNER_REQUIRED')
    assertPolicyOwner(componentOwner,stateDirectory,['engine'])
    if(execution){
      if(executionOwners.has(componentOwner) || execution.directory!==stateDirectory)throw Error('ADMISSION_OWNER_REQUIRED')
      executionOwners.add(componentOwner)
    }
    const caller=application && join(application.root,application.descriptor)
    const local=localEdition===undefined?null:reader.resolveLocal(localEdition)
    const payloadRoot=local?.root??engineRoot
    const [nodes,edition]=caller?relative(payloadRoot,caller).split('/'):[]
    if(local && edition!==local.edition)throw Error('ADMISSION_SUBJECT')
    if(nodes!=='nodes' || definitions.length!==1 || assignment?.core_node_id!==componentOwner.id || assignment?.secondary_agent)throw Error('ADMISSION_SUBJECT')
    request={edition,caller,action:'discovery'}
    stamp=reader.check(request,localHead??local)
    if(local)localProvenance={securityAuthority:'local-operator',securityReceipt:local.receipt_sha256,securityEdition:edition,securityHead:{revision:stamp.revision,sha256:stamp.sha256}}
    binding=JSON.parse(installedFile(join(payloadRoot,'nodes',edition),'node.json').text)
    const agent=definitions[0]
    if(join(payloadRoot,'nodes',edition,binding.application.file)!==caller ||
       join(payloadRoot,'nodes',edition,binding.agent.file)!==join(agent.root,agent.descriptor) ||
       binding.agent.identity!==assignment.primary_agent.agent_id+'@'+assignment.primary_agent.definition_version)throw Error('ADMISSION_SUBJECT')
    check('import')
  }
  if(localProvenance)ownHooks(reader.attachDependencies({...request,action:'import'},stamp))
  const agents = loadAgentPackages(definitions, assignment)
  const selected = application && await loadModulePackage(application.root, application.descriptor,
    request ? caller=>reader.check({...request,action:'import',caller},stamp) : undefined)
  check('import')
  const module = selected && selected.createModule({ outputRoot: workspace })
  if(request){
    reader.verifyRuntime(request,stamp,selected,module)
    selected.catalog={...selected.catalog,capabilities:selected.catalog.capabilities.filter(c=>binding.capabilities.includes(c.capability_id))}
  }
  if(request && execution?.hostTransport)throw Error('ADMISSION_UNSUPPORTED_HOST_ATTACHMENT')
  check('connect')
  const areaCExecution = execution && await configureExecution({...execution,selected,module,assignment,workspace})
  if(request && areaCExecution){
    reader.verifyRuntime(request,stamp,selected,module)
    const floor=executionFloor(stateDirectory)
    if(floor){
      const spki=execution.operatorVerificationKey
      const inputs=sessionPolicyInputs({subject:reader.reviewSubject(request,stamp),binding,epoch:floor.intent.epoch,
        installation:componentOwner.id,generation:componentOwner.generation,head:stamp,edition:request.edition,spki,
        ids:Object.keys(areaCExecution.capabilityPolicies)})
      policy=openSessionPolicy({directory:stateDirectory,spki,...inputs,checkCurrent:id=>id
        ?reader.checkRelease({...request,action:'dispatch'},stamp,id):check('review')})
      areaCExecution.sessionPolicy=policy
    }
    areaCExecution.checkAdmission=check
    areaCExecution.checkAdmissionRelease=id=>reader.checkRelease({...request,action:'dispatch'},stamp,id)
  }
  check('discovery')
  const core = composeRuntime({ areaCExecution, areaDIdentityContext: { assignment, definitionRegistry: agents.registry } }, selected, module)
  try {
    await core.registerAreaBModuleServices()
    if (selected) {
      await core.registerModule(selected.manifest)
      await core.reportModuleHealth(selected.manifest.module_id, { status: 'available' })
      await core.publishCapabilityList({ ...selected.catalog, discovered_at: new Date().toISOString() })
    }
    const discovery = core.listDiscoverableCapabilities()
    return {
      status: { ...localProvenance, ...(policy && {sessionPolicy:'session-ask-block/v1'}), composition: core.status(), module: selected?.manifest.module_id ?? null,
        version: selected?.manifest.version ?? null, definitions: [...agents.available.keys()], assignment,
        eligibility: [...agents.available.values()].map(agent => evaluateCapabilityEligibility(agent.definition, discovery)),
        requirements: selected?.requirements, backend: 'not connected', execution: execution ? 'request-bound operator approval' : 'no production approval channel' },
      policyCommand(frame){
        if(!policy)throw Object.assign(Error('POLICY_UNAVAILABLE'),{code:'POLICY_UNAVAILABLE'})
        return policy.command(frame)
      },
      refreshPolicy(){
        const installation=localEdition===undefined?reader:openAdmission({stateDirectory,owner:componentOwner,requiredDomain:'official-pnap'})
        return installation.refresh()
      },
      async connect(transport) {
        check('connect')
        const readiness=request && execution ? await reader.qualifyConnection({...request,action:'connect'},stamp) : {}
        check('connect')
        if(request){
          // SDK-owned discovery responses also pass the current admission fence.
          const send=transport.send.bind(transport)
          transport.send=(message,...rest)=>{
            if(message.result && (message.result.tools || message.result.resources ||
                message.result.capabilities || message.result.contents?.some(c=>c.uri==='parametric://engine/selection')))check('discovery')
            return send(message,...rest)
          }
        }
        if (!selected) {
          const server = new McpServer({ name: 'parametric-engine-idle', version: '1' })
          await server.connect(transport)
          return server
        }
        return createCordisNorthboundMcp({ areaBRuntime: core, moduleId: selected.manifest.module_id,
          capabilityIds: areaCExecution ? Object.keys(areaCExecution.capabilityPolicies) : selected.catalog.capabilities.map(cap => cap.capability_id),
          capabilityMappings: module.capabilityMappings, schemaDocuments: selected.schemas, serverTransport: transport,
          sessionInfo: { ...localProvenance, ...readiness, moduleId: selected.manifest.module_id, primary: assignment?.primary_agent ?? null, executionEnabled: Boolean(execution), ...(execution && {approvalInterface:areaCExecution?.indefiniteReview ? "signed-live-review-v4" : "launcher-terminal-v1"}),
            ...(areaCExecution?.indefiniteReview && {reviewMode:"indefinite"}) } })
      },
      async close() { policy?.close();try { await core.shutdown() } finally { await module?.dispose?.() } },
    }
  } catch (error) { try { await core.shutdown() } finally { await module?.dispose?.() }; throw error }
}
