import { executionDirectories } from './state.js'
import { join } from 'node:path'

export async function configureExecution({selected, module, assignment, workspace, directory, approval, operatorVerificationKey, hostTransport, indefiniteReview = false}) {
  if (!operatorVerificationKey) throw Error('Execution requires a startup-pinned operator key')
  if (!assignment?.primary_agent || assignment.secondary_agent || !selected?.prepareExecution) {
    throw Error('Execution requires a supported module and sole Primary assignment')
  }
  const {capabilityIds, independentContext, transport, southboundMcp} = await selected.prepareExecution({workspace,hostTransport})
  const policies = Object.create(null)
  for (const id of capabilityIds) {
    const entry = selected.catalog.capabilities.find(cap => cap.capability_id === id)
    const schema = selected.schemas[id]
    if (!entry || !module.capabilityMappings[id] || !schema) throw Error('Unknown execution capability')
    policies[id] = {version:entry.version, maxCalls:1, maxExecutionMs:60000,
      inputSchemaReference:schema.input_reference, resultSchemaReference:schema.output_reference,
      inputSchema:schema.input_schema, resultSchema:schema.output_schema,
      verificationSchema:{type:'object', required:['verified','evidence'], properties:{verified:{type:'boolean'},evidence:{type:'object'}}}}
  }
  const {stateDirectory,invocationStateDirectory} = executionDirectories(directory,assignment.core_node_id)
  return {indefiniteReview, independentContext:independentContext === true, capabilityPolicies:policies, module, coreNodeId:assignment.core_node_id, moduleId:selected.manifest.module_id,
    stateDirectory, invocationStateDirectory, requireExistingInvocationDirectory: true,
    outputDestination:join(directory,'unused'), operatorApprovalChannel:approval, operatorVerificationKey,
    approvalTimeoutMs:60000, transport, southboundMcp,
    authorizeRequest: async request => request.core_node_id === assignment.core_node_id
      && request.identity_binding?.agent_id === assignment.primary_agent.agent_id
      && Object.hasOwn(policies,request.capability_id) && request.capability_version === policies[request.capability_id].version
      && request.prepared_plan.length === 1 && Object.hasOwn(module.capabilityMappings[request.capability_id].tools,request.prepared_plan[0].toolName),
    // The invocation store reserves the unique request ID before this callback.
    reserveRequest: async request => Boolean(request.request_id && Object.hasOwn(policies,request.capability_id)),
  }
}
