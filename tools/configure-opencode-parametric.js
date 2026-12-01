#!/usr/bin/env node
import { readFileSync, writeFileSync, existsSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { loadAgentPackages } from '../areas/D-agent-definition/definition-loader.js'
import { createAgentDefinitionRegistry } from '../areas/D-agent-definition/registry/agent-definition-registry.js'
import { registerRepositoryPrimaryDefinition } from '../areas/D-agent-definition/registry/repository-primary-definition.js'
import { createOpenCodePrimaryAgentConfig } from '../areas/A-ai-orchestration/opencode/primary-agent-config.js'

import {sessionNode} from './launcher/installed-nodes.js'
import {readInference} from '../areas/A-ai-orchestration/opencode/provider-declaration.js'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const ASSIGNMENT_FILE = resolve(ROOT, 'areas/D-agent-definition/configuration/assignments/freecad-core-node-01.json')
const OUTPUT_FILE = resolve(ROOT, 'opencode.json')
const EXPECTED_CORE_NODE_ID = 'freecad-core-node-01'

function fail(code) { throw Object.assign(new Error(code), { code }) }

function generatedProjectConfig() {
  const assignment = JSON.parse(readFileSync(ASSIGNMENT_FILE, 'utf8'))
  if (assignment.core_node_id !== EXPECTED_CORE_NODE_ID
    || assignment.primary_agent?.agent_id !== 'designer'
    || assignment.primary_agent?.definition_version !== 'r1'
    || assignment.secondary_agent !== undefined) fail('OPENCODE_PRIMARY_ASSIGNMENT_MISMATCH')
  const registry = createAgentDefinitionRegistry()
  registerRepositoryPrimaryDefinition(registry)
  const agentConfig = createOpenCodePrimaryAgentConfig({
    assignment,
    definitionRegistry: registry,
    expectedCoreNodeId: EXPECTED_CORE_NODE_ID,
    governedToolNames: [],
  })
  const { default_agent, model, permissions, agents } = agentConfig
  return Object.freeze({
    $schema: 'https://opencode.ai/config.json',
    default_agent,
    model,
    provider: {
      llamacpp: {
        models: {
          'qwen3.5-9b': {
            limit: { context: 16384, output: 2048 },
          },
        },
      },
    },
    permissions,
    agents,
  })
}

export function createParametricOpenCodeProjectConfig() {
  return generatedProjectConfig()
}

export function createGovernedModelingOpenCodeConfig(root = new URL('../', import.meta.url), { sketcher = false, independent = false } = {}) {
  const node=independent && process.env.PARAMETRIC_ENGINE_IPC && sessionNode(process.env.PARAMETRIC_ENGINE_IPC)
  if(node){
    const assignment={core_node_id:'portable-engine',primary_agent:{agent_id:node.agent.pkg.id,definition_version:node.agent.pkg.version}}
    const {registry}=loadAgentPackages([node.agent],assignment)
    const names=node.spec.capabilities.map(id=>'parametric_'+id.replace(/[^A-Za-z0-9_]/g,'_'))
    if(node.spec.context==='sketcher')names.push('parametric_show_capabilities')
    const config=structuredClone(createOpenCodePrimaryAgentConfig({assignment,definitionRegistry:registry,
      expectedCoreNodeId:assignment.core_node_id,governedToolNames:names}))
    const agent=config.agents[config.default_agent]
    agent.system=[agent.system,node.primary.instructions,node.spec.context==='sketcher'?undefined:node.primary.knowledge].filter(Boolean).join('\n\n')
    Object.assign(config,readInference(process.env.PARAMETRIC_INFERENCE_FILE))
    agent.model=config.model
    return {$schema:'https://opencode.ai/config.json',...config}
  }
  const read = (path) => readFileSync(new URL(path, root), 'utf8')
  const config = JSON.parse(read('opencode.v1.2-general-modeling.json'))
  const agentId = 'parametric_primary_designer_r1'
  const agent = config.agents?.[agentId]
  if (config.default_agent !== agentId || !agent || Object.hasOwn(agent, 'system')) fail('V12_GENERAL_MODELING_CONFIG_INVALID')
  const assignment = JSON.parse(read('areas/D-agent-definition/configuration/assignments/freecad-core-node-01.json'))
  const { registry, available } = loadAgentPackages([{ root: fileURLToPath(new URL('areas/D-agent-definition', root)),
    descriptor: 'designer.package.json' }], assignment)
  const resolved = createOpenCodePrimaryAgentConfig({ assignment, definitionRegistry: registry, expectedCoreNodeId: EXPECTED_CORE_NODE_ID })
  if (resolved.default_agent !== agentId || agent.model !== resolved.model || config.model !== resolved.model) fail('OPENCODE_PRIMARY_ASSIGNMENT_MISMATCH')
  const supplemental = available.get('designer@r1').instructions.trimEnd()
  if (!supplemental.trim()) fail('OPENCODE_PRIMARY_INSTRUCTIONS_INVALID')
  agent.system = `${resolved.agents[agentId].system}\n\n${supplemental}`
  if (sketcher) {
    agent.permissions = agent.permissions.filter(rule => rule.effect !== 'allow' ||
      /^parametric_freecad_(document_|sketch_|partdesign_(body|sketch)_create$|object_(inspect|validate)$)/.test(rule.action))
  } else {
    agent.permissions.push({ action: 'parametric_show_capabilities', resource: '*', effect: 'allow' })
  }
  if (independent) {
    agent.permissions.push({ action: 'parametric_freecad_sketch_capture_view', resource: '*', effect: 'allow' })
    delete config.model
    delete config.provider
    delete agent.model
  }
  if (independent && process.env.PARAMETRIC_INFERENCE_FILE) {
    Object.assign(config, readInference(process.env.PARAMETRIC_INFERENCE_FILE))
    agent.model=config.model
  }
  return config
}

export function writeParametricOpenCodeProjectConfig() {
  const generated = createParametricOpenCodeProjectConfig()
  const content = `${JSON.stringify(generated, null, 2)}\n`
  if (existsSync(OUTPUT_FILE)) {
    const current = readFileSync(OUTPUT_FILE, 'utf8')
    if (current === content) return Object.freeze({ path: OUTPUT_FILE, status: 'already-current' })
    fail('OPENCODE_CONFIG_EXISTS_AND_DIFFERS')
  }
  writeFileSync(OUTPUT_FILE, content, { flag: 'wx', mode: 0o600 })
  return Object.freeze({ path: OUTPUT_FILE, status: 'created' })
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const flag = process.argv[2]
    if (flag && flag !== '--independent-engine') fail('CLIENT_OWNED_EXECUTION_RETIRED_USE_LAUNCHER')
    const output = flag ? createGovernedModelingOpenCodeConfig(undefined, { independent: true }) : writeParametricOpenCodeProjectConfig()
    process.stdout.write(`${JSON.stringify(output)}\n`)
  }
  catch (error) {
    process.stderr.write(`${typeof error?.code === 'string' ? error.code : 'OPENCODE_CONFIG_GENERATION_FAILED'}\n`)
    process.exitCode = 1
  }
}
