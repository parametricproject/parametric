import {sessionNode} from '../../tools/launcher/installed-nodes.js'
import { readFileSync } from 'node:fs'
import { createParametricCordisOpenCodePlugin } from '../../areas/A-ai-orchestration/opencode/parametric-cordis-plugin.js'

const profile = process.env.PARAMETRIC_OPENCODE_PROFILE ?? 'area-a-only'
let plugin

if (profile === 'area-a-only') {
  // v1.1 remains the default: no Parametric tools and no M07 runtime import.
  plugin = createParametricCordisOpenCodePlugin({ releaseProfile: 'area-a-only' })
} else if (profile === 'portable-engine') {
  if (!process.env.PARAMETRIC_INFERENCE_FILE || process.env.OPENCODE_CONFIG || process.env.OPENCODE_CONFIG_DIR) {
    throw Error('Use the isolated independent Engine command printed by Launcher option 1')
  }
  const { createGovernedModelingOpenCodeConfig } = await import('../../tools/configure-opencode-parametric.js')
  const config = JSON.parse(process.env.OPENCODE_CONFIG_CONTENT ?? 'null')
  const expected = createGovernedModelingOpenCodeConfig(undefined, { independent: true })
  if (JSON.stringify(config) !== JSON.stringify(expected)) {
    throw Object.assign(new Error('V12_GENERAL_MODELING_CONFIG_INVALID'), { code: 'V12_GENERAL_MODELING_CONFIG_INVALID' })
  }
  const node=sessionNode(process.env.PARAMETRIC_ENGINE_IPC)
  plugin = createParametricCordisOpenCodePlugin({
    primaryId:expected.default_agent,
    imageTools:node?.spec.images.map(id=>'parametric_'+id.replaceAll('.','_')),
    releaseProfile: 'cordis-governed',
    catalogOnly: true,
    dynamicExposure: !node || node.spec.context==='sketcher',
    imageInput: Object.values(Object.values(expected.provider)[0].models)[0].modalities.input.includes('image'),
    sketchKnowledge: node?node.primary.knowledge:readFileSync(new URL('../../areas/D-agent-definition/skills/freecad-sketcher.md', import.meta.url), 'utf8'),
    buildRuntime: async () => {
      const { connectDiscoveryEngine } = await import('../../areas/A-ai-orchestration/opencode/engine-client.js')
      const {PARAMETRIC_ENGINE_DATA_HOME:XDG_DATA_HOME,PARAMETRIC_ENGINE_STATE_HOME:XDG_STATE_HOME}=process.env
      if(!XDG_DATA_HOME || !XDG_STATE_HOME)throw Error('Reopen the independent Engine session from the Launcher.')
      return connectDiscoveryEngine(process.env.PARAMETRIC_ENGINE_IPC,{XDG_DATA_HOME,XDG_STATE_HOME})
    },
  })
} else {
  throw Error('Client-owned execution is retired. Select the independent Engine and use Launcher option 1.')
}

export default plugin
