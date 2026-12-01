import Ajv2020 from 'ajv/dist/2020.js'
import { AsyncLocalStorage } from 'node:async_hooks'
import { catalogTool, createCapabilityExposure } from './capability-exposure.js'
import { randomUUID } from 'node:crypto'
import {
  enforceOpenCodeParametricApproval,
  OPENCODE_PARAMETRIC_APPROVAL_ACTION,
} from './cordis-native-approval-adapter.js'

export const OPENCODE_PARAMETRIC_PRIMARY_ID = 'parametric_primary_designer_r1'
export const OPENCODE_PARAMETRIC_NAMESPACE = 'parametric'

function fail(code) { throw Object.assign(new Error(code), { code }) }

function effectiveToolName(capabilityId) {
  return `${OPENCODE_PARAMETRIC_NAMESPACE}_${capabilityId.replace(/[^A-Za-z0-9_]/g, '_')}`
}

function textResult(value) {
  const text = typeof value === 'string' ? value : JSON.stringify(value)
  return { content: [{ type: 'text', text }] }
}

function containsText(messages, expected) {
  return Array.isArray(messages) && messages.some((message) => message?.role === 'user'
    && (typeof message.content === 'string'
      ? message.content.includes(expected)
      : Array.isArray(message.content) && message.content.some((part) =>
        typeof part?.text === 'string' && part.text.includes(expected))))
}

function toolId(tool) {
  return tool?.function?.name ?? tool?.name
}

/**
 * Testable OpenCode v2 plugin factory. The production builder is injected by
 * the checked-in plugin entry point; tests can supply only fake Cordis/MCP
 * services. No approval value is accepted from tool input.
 */
export function createParametricCordisOpenCodePlugin({
  buildRuntime,
  releaseProfile = 'cordis-governed',
  directedToolSelection,
  catalogOnly = false,
  sketchTools,
  dynamicExposure = false,
  sketchKnowledge,
  primaryId = OPENCODE_PARAMETRIC_PRIMARY_ID,
  imageTools = ['parametric_freecad_sketch_capture_view'],
  imageInput = true,
} = {}) {
  if (releaseProfile === 'area-a-only') {
    return Object.freeze({
      id: 'parametric.cordis-approval',
      async setup() {
        return () => {}
      },
    })
  }
  if (releaseProfile !== 'cordis-governed' || typeof buildRuntime !== 'function') {
    throw new TypeError('A supported release profile and trusted Cordis runtime builder are required.')
  }
  const invocationContext = new AsyncLocalStorage()
  let closed = false

  return Object.freeze({
    id: 'parametric.cordis-approval',
    async setup(ctx) {
      if (typeof ctx?.permission?.hook !== 'function' || typeof ctx?.permission?.assert !== 'function'
        || typeof ctx?.tool?.transform !== 'function' || typeof ctx?.tool?.list !== 'function') fail('OPENCODE_API_UNSUPPORTED')
      let policy
      try {
        policy = await buildRuntime({
          opencode: ctx,
          getInvocationContext: () => invocationContext.getStore() ?? null,
          expectedAgentId: primaryId,
        })
      } catch (error) {
        const code = typeof error?.code === 'string' ? error.code : 'CORDIS_NORTHBOUND_UNAVAILABLE'
        console.error(`Parametric Cordis tools unavailable: ${code}`)
        // Do not let OpenCode continue with a silently incomplete tool
        // catalog. In that state a model can mistake a Parametric tool name
        // for an unrelated built-in (for example, the skill loader).
        throw Object.assign(new Error(code), { code, cause: error })
      }
      if (!policy || policy.agentId !== primaryId
        || typeof policy.moduleId !== 'string' || !policy.moduleId
        || !Array.isArray(policy.tools) || policy.tools.length === 0
        || typeof policy.northbound?.callTool !== 'function') fail('CORDIS_NORTHBOUND_UNAVAILABLE')

      await ctx.permission.hook('evaluate', enforceOpenCodeParametricApproval)
      const recoverySessions = new Map()
      const tools = sketchTools ? policy.tools.filter(item => sketchTools.includes(item.openCodeToolName)) : policy.tools
      const exposure = dynamicExposure ? createCapabilityExposure(tools) : null
      const observeModeling = Boolean(sketchTools || exposure)
      // Bounded, process-local observations for the active sketch session. Never used by dispatch.
      let sketchSession
      function sessionNotes(sessionID) {
        if (sketchSession?.sessionID !== sessionID) sketchSession = { sessionID }
        return sketchSession
      }
      let cadInFlight = false
      let cadOutcomeUnknown = false
      const inputSchemas = new Ajv2020({ strict: true })
      const registration = await ctx.tool.transform((editor) => {
        editor.namespace({
          name: OPENCODE_PARAMETRIC_NAMESPACE,
          description: ['launcher-terminal-v1','signed-live-review-v4'].includes(policy.approvalInterface)
            ? 'Typed Parametric capabilities governed by Area B with request-bound human review in Parametric Launcher.'
            : 'Typed Parametric capabilities governed by Area B Cordis and OpenCode native approval.',
        })
        if (exposure) {
          editor.add({
            name: 'show_capabilities', options: { namespace: OPENCODE_PARAMETRIC_NAMESPACE, codemode: false },
            description: 'Show typed tools for a registered capability group on the next turn. Use when the needed tool is absent. Changes presentation only.',
            input: exposure.schema,
            execute: async (input, context) => {
              if (closed || context?.agent !== policy.agentId || typeof context.sessionID !== 'string' || !context.sessionID) {
                fail('OPENCODE_PRIMARY_IDENTITY_REQUIRED')
              }
              if (cadOutcomeUnknown) return textResult({ outcome: 'failed', code: 'CAD_OUTCOME_REVIEW_REQUIRED' })
              if (cadInFlight) return textResult({ outcome: 'failed', code: 'CAD_OPERATION_IN_PROGRESS' })
              if (!input || Object.keys(input).length !== 1 || !Object.hasOwn(input, 'group')) fail('INVALID_ARGUMENTS')
              exposure.select(context.sessionID, input.group)
              return textResult({ visible_group: input.group })
            },
          })
        }
        for (const item of tools) {
          const id = effectiveToolName(item.capabilityId)
          if (item.openCodeToolName !== id || typeof item.mcpToolName !== 'string'
            || !item.schema || typeof item.schema !== 'object') fail('CORDIS_NORTHBOUND_CONFIGURATION_INVALID')
          const validInput = inputSchemas.compile(item.schema)
          editor.add({
            name: item.capabilityId.replace(/[^A-Za-z0-9_]/g, '_'),
            description: catalogOnly ? item.description
              : `${item.description} This is a registered, executable Parametric capability, not an OpenCode Skill. Invoke this exact parametric_* tool directly; never pass its name to the skill tool. Area B capability identity: ${policy.moduleId}/${item.capabilityId}. A native operator decision is required for each invocation.`,
            input: item.schema,
            options: { namespace: OPENCODE_PARAMETRIC_NAMESPACE, codemode: false },
            execute: async (input, context) => {
              if (closed || context?.agent !== primaryId
                || typeof context.sessionID !== 'string' || !context.sessionID
                || typeof context.messageID !== 'string' || !context.messageID
                || typeof context.id !== 'string' || !context.id) fail('OPENCODE_PRIMARY_IDENTITY_REQUIRED')
              const discover = policy.recoveryDiscovery && item.capabilityId === 'freecad.document.list_recoverable'
              const reopen = policy.recoveryDiscovery && item.capabilityId === 'freecad.document.reopen'
              const reconcile = policy.recoveryDiscovery && item.capabilityId === 'freecad.document.reconcile_recovery'
              let recovery = policy.recoveryDiscovery ? recoverySessions.get(context.sessionID) : undefined
              if (recovery?.state === 'pending' || recovery?.state === 'failed') {
                return textResult({ outcome: 'failed', code: 'RECOVERY_STOP_REQUIRED' })
              }
              if (!discover && cadOutcomeUnknown) {
                return textResult({ outcome: 'failed', code: 'CAD_OUTCOME_REVIEW_REQUIRED' })
              }
              if (!discover && cadInFlight) {
                return textResult({ outcome: 'failed', code: 'CAD_OPERATION_IN_PROGRESS' })
              }
              if (discover && !recovery && recoverySessions.size >= 128) {
                return textResult({ outcome: 'failed', code: 'RECOVERY_DISCOVERY_UNAVAILABLE' })
              }
              // MCP can return an unstructured error for an input-schema rejection.
              // Only classify as undispatched while the call is still entirely local.
              if (!validInput(input)) {
                const { instancePath, message } = validInput.errors[0]
                return textResult({ outcome: 'failed', code: 'INVALID_ARGUMENTS', stage: 'before_dispatch',
                  field: instancePath, reason: message })
              }
              if (reopen) {
                if (recovery?.state !== 'discovered' || !recovery.names.has(input?.source_doc_name)) {
                  return textResult({ outcome: 'failed', code: 'RECOVERY_TARGET_NOT_DISCOVERED' })
                }
                recovery.state = 'pending'
              }
              if (reconcile) {
                if (recovery?.state === 'completed') {
                  return textResult({ outcome: 'failed', code: 'RECOVERY_STOP_REQUIRED' })
                }
                if (recovery?.state !== 'discovered' || recovery.reconciliationNames.size === 0) {
                  return textResult({ outcome: 'failed', code: 'RECONCILIATION_TARGET_NOT_DISCOVERED' })
                }
                if (recovery.reconciliationNames.size !== 1) {
                  return textResult({ outcome: 'failed', code: 'RECONCILIATION_TARGET_AMBIGUOUS' })
                }
                if (!recovery.reconciliationNames.has(input?.doc_name)) {
                  return textResult({ outcome: 'failed', code: 'RECONCILIATION_TARGET_MISMATCH' })
                }
                recovery.state = 'pending'
              }
              const invocation = Object.freeze({
                permission: ctx.permission,
                context: Object.freeze({
                  sessionID: context.sessionID,
                  agent: context.agent,
                  messageID: context.messageID,
                  id: context.id,
                }),
              })
              let response
              if (!discover) cadInFlight = true
              try {
                response = await invocationContext.run(invocation, () => policy.northbound.callTool(
                  item.mcpToolName,
                  input,
                  { signal: context.signal ?? context.abort },
                ))
              } catch (error) {
                if (reopen || reconcile) recovery.state = 'failed'
                if (!discover) {
                  cadOutcomeUnknown = true
                  if (observeModeling) sessionNotes(context.sessionID).last = { capability: item.capabilityId, outcome: 'unknown' }
                }
                throw error
              } finally {
                if (!discover) cadInFlight = false
              }
              const structured = response?.structuredContent
              if (!discover && (structured?.outcome === 'unknown' || !structured || typeof structured !== 'object')) {
                cadOutcomeUnknown = true
              }
              const verified = !response?.isError && structured?.outcome === 'verified'
              const sketchRecompute = item.capabilityId === 'freecad.document.recompute' && exposure?.group(context.sessionID) === 'freecad.sketch'
              if (verified && !discover && exposure && !sketchRecompute) {
                const sketchEntry = item.capabilityId === 'freecad.partdesign.sketch.create'
                  && tools.find(tool => tool.capabilityId.startsWith('freecad.sketch.'))
                exposure.focus(context.sessionID, sketchEntry || item)
              }
              if (observeModeling && !discover) {
                const notes = sessionNotes(context.sessionID)
                notes.afterCompaction = false
                notes.last = { capability: item.capabilityId, operation: structured?.operation_id,
                  outcome: structured?.outcome ?? 'unknown', code: structured?.code,
                  document: input.doc_name ?? input.name, sketch: input.sketch_name,
                  constraint: input.constraint_name, type: input.constraint_type, geometry1: input.geometry1,
                  point1: input.point1, geometry2: input.geometry2, point2: input.point2, value: input.value }
                if (input.sketch_name && item.capabilityId.startsWith('freecad.sketch.') && !item.capabilityId.includes('.inspect') && item.capabilityId !== 'freecad.sketch.capture_view') {
                  notes.awaitingInspection = { document: input.doc_name, sketch: input.sketch_name }
                }
                const evidence = structured?.verification?.evidence
                if (verified && input.sketch_name && Number.isInteger(evidence?.dof)) {
                  notes.solver = { operation: structured.operation_id, document: input.doc_name, sketch: input.sketch_name,
                    dof: evidence.dof, fully_constrained: evidence.fully_constrained,
                    has_conflicts: evidence.has_conflicts, has_redundancies: evidence.has_redundancies }
                }
                if (verified && item.capabilityId === 'freecad.sketch.inspect') {
                  const info = structured.result?.result
                  notes.measured = { operation: structured.operation_id, document: input.doc_name, sketch: input.sketch_name,
                    evidence: structured.verification?.evidence, line_segments: info?.line_segments }
                  if (notes.awaitingInspection?.document === input.doc_name && notes.awaitingInspection.sketch === input.sketch_name) {
                    delete notes.awaitingInspection
                  }
                }
              }
              if (reopen || reconcile) recovery.state = verified ? 'completed' : 'failed'
              if (discover && recovery?.state !== 'completed') {
                const documents = verified && Array.isArray(structured.documents) ? structured.documents : []
                const names = new Set(documents.filter((document) => document?.status === 'verified_snapshot')
                  .map((document) => document.name).filter((name) => typeof name === 'string'))
                const reconciliationNames = new Set(documents.filter((document) => document?.status === 'verified_reconciliation_target')
                  .map((document) => document.name).filter((name) => typeof name === 'string'))
                const current = recoverySessions.get(context.sessionID)
                if (!current || current.state === 'discovered') {
                  recoverySessions.set(context.sessionID, { names, reconciliationNames, state: 'discovered' })
                }
              }
              if (response?.isError || !structured || typeof structured !== 'object') {
                return textResult(structured ?? { outcome: 'failed', code: 'NORTHBOUND_RESPONSE_INVALID' })
              }
              const output = textResult(structured)
              if (verified && structured.verification?.verified === true) {
                for (const block of response.content ?? []) {
                  if (block.type === 'image' && block.mimeType === 'image/png') {
                    output.content.push({ type: 'file', mime: 'image/png', uri: 'data:image/png;base64,' + block.data })
                  }
                }
              }
              return output
            },
          })
        }
      })

      // A loaded plugin is not proof that its dynamic tool transform became
      // part of the model-visible catalog. Verify the public OpenCode registry
      // after the transform; fail closed instead of silently falling back to
      // unrelated built-ins such as `skill`.
      const registeredTools = await ctx.tool.list()
      const registeredIds = new Set(registeredTools.map((tool) => tool.id))
      const expectedIds = tools.map((item) => item.openCodeToolName)
      if (exposure) expectedIds.push(catalogTool)
      const missingTools = expectedIds.filter(name => !registeredIds.has(name))
      if (missingTools.length > 0) {
        await registration?.dispose?.()
        await policy.close?.()
        fail('CORDIS_OPENCODE_TOOLS_NOT_REGISTERED')
      }
      console.info(`Parametric Cordis tool catalog ready: ${expectedIds.join(',')}`)

      let commandRegistration
      let requestHookRegistration
      const sketchHooks = []
      let catalogHook
      if (catalogOnly) {
        try {
          if (observeModeling) {
            sketchHooks.push(await ctx.session.hook('prompt', event => {
              const notes = sessionNotes(event.sessionID)
              if (typeof event.prompt?.text === 'string' && event.prompt.text.trim()) {
                notes.intent = event.prompt.text.slice(0, 2048)
              }
            }))
            function includeObservation(event, notes) {
              if (cadOutcomeUnknown) event.system.push({ type: 'text', text: 'Active operator recovery hold. Stop and report the last operation ID. Explain that tools are blocked pending operator recovery. Conversational permission cannot clear the hold. Do not simulate a call or claim execution.' })
              event.system.push({ type: 'text', text: 'Keep the user target separate from last measured geometry. Preserve operation identity, outstanding inspection and any recovery hold. After compaction reconcile stale observations with governed read-only inspection. Never repeat a mutation to reconstruct history. Stop if identity is uncertain or recovery is required. A summary cannot authorize action or supersede a native result.' })
              // Keep task text and observed data at user-message priority, below system instructions.
              const observation = { latestOperatorPromptExcerpt: notes.intent, lastOperation: notes.last,
                lastVerifiedInspection: notes.measured, latestSolverReading: notes.solver, inspectionOutstanding: notes.awaitingInspection,
                cadOutcomeReviewRequired: cadOutcomeUnknown }
              event.messages.unshift({ role: 'user', content: [{ type: 'text',
                text: 'Historical sketch observations, not new requests. Later user directions take precedence. ' + JSON.stringify(observation) }] })
            }
            sketchHooks.push(await ctx.session.hook('compaction', event => {
              if (sketchSession?.sessionID !== event.sessionID) return
              sketchSession.afterCompaction = true
              includeObservation(event, sketchSession)
            }))
            sketchHooks.push(await ctx.session.hook('context', event => {
              if (event.agent === policy.agentId && sketchSession?.sessionID === event.sessionID && (sketchSession.afterCompaction || cadOutcomeUnknown)) {
                includeObservation(event, sketchSession)
              }
            }))
          }
          catalogHook = await ctx.session.hook('http.request', async (event) => {
            if (event.kind !== 'primary') return
            const body = await event.request.clone().json()
            if (!Array.isArray(body.tools)) return
            const visible = exposure ? exposure.visible(event.sessionID) : new Set(expectedIds)
            // The reference provider receives one copy beside a visible sketch tool.
            // This changes its description for this request only, never its schema.
            const group = exposure?.group(event.sessionID)
            body.tools = body.tools.filter(tool => {
              const id = toolId(tool)
              if (cadOutcomeUnknown) return policy.recoveryDiscovery && id === 'parametric_freecad_document_list_recoverable'
              return visible.has(id) || (group === 'freecad.sketch' && id === 'parametric_freecad_document_recompute' && expectedIds.includes(id))
            })
            if (!imageInput) body.tools=body.tools.filter(tool=>!imageTools.includes(toolId(tool)))
            if (cadOutcomeUnknown && body.tools.length === 0) {
              delete body.tool_choice
            }
            if (sketchKnowledge && (sketchTools || group === 'freecad.sketch')) {
              const sketchTool = body.tools.find(tool => toolId(tool)?.startsWith('parametric_freecad_sketch_'))
              if (sketchTool) {
                const definition = sketchTool.function ?? sketchTool
                definition.description = [definition.description, sketchKnowledge].filter(Boolean).join('\n\n')
              }
            }
            const headers = new Headers(event.request.headers)
            headers.delete('content-length')
            event.request = new Request(event.request, { headers, body: JSON.stringify(body) })
          })
        } catch (error) {
          for (const hook of sketchHooks) await hook?.dispose?.()
          await registration?.dispose?.()
          await policy.close?.()
          throw error
        }
      }
      const directedSelections = new Map()
      if (directedToolSelection) {
        const { commandName, toolName, promptText } = directedToolSelection
        if (typeof commandName !== 'string' || !/^[a-z][a-z0-9-]{1,63}$/.test(commandName)
          || typeof toolName !== 'string' || !expectedIds.includes(toolName)
          || typeof promptText !== 'string' || !promptText.trim()
          || typeof ctx.command?.transform !== 'function'
          || typeof ctx.session?.hook !== 'function' || typeof ctx.session?.prompt !== 'function') {
          await registration?.dispose?.()
          await policy.close?.()
          fail('CORDIS_DIRECTED_TOOL_SELECTION_UNAVAILABLE')
        }
        try {
          requestHookRegistration = await ctx.session.hook('http.request', async (event) => {
            if (event.kind !== 'primary') return
            const pending = directedSelections.get(event.sessionID)
            if (!pending) return
            if (pending.expiresAt <= Date.now()) {
              directedSelections.delete(event.sessionID)
              throw Object.assign(new Error('CORDIS_DIRECTED_TOOL_REQUEST_EXPIRED'), { code: 'CORDIS_DIRECTED_TOOL_REQUEST_EXPIRED' })
            }
            const body = await event.request.clone().json()
            if (!containsText(body.messages, pending.marker)) {
              directedSelections.delete(event.sessionID)
              throw Object.assign(new Error('CORDIS_DIRECTED_TOOL_REQUEST_MISMATCH'), { code: 'CORDIS_DIRECTED_TOOL_REQUEST_MISMATCH' })
            }
            const targetTools = (Array.isArray(body.tools) ? body.tools : [])
              .filter((tool) => toolId(tool) === pending.toolName)
            if (targetTools.length !== 1) {
              directedSelections.delete(event.sessionID)
              throw Object.assign(new Error('CORDIS_DIRECTED_TOOL_NOT_IN_MODEL_REQUEST'), { code: 'CORDIS_DIRECTED_TOOL_NOT_IN_MODEL_REQUEST' })
            }
            // Selection only: keep the exact registered tool and constrain this
            // one model request to it. The normal tool handler, Cordis approval,
            // attempt budget, and execution gates still run after the response.
            body.tools = targetTools
            body.tool_choice = { type: 'function', function: { name: pending.toolName } }
            directedSelections.delete(event.sessionID)
            const headers = new Headers(event.request.headers)
            headers.delete('content-length')
            event.request = new Request(event.request, { headers, body: JSON.stringify(body) })
          })
          commandRegistration = await ctx.command.transform((editor) => {
            editor.add({
              name: commandName,
              description: `Ask ${primaryId} to invoke one fixed, registered Parametric read-only capability through Cordis.`,
              execute: async ({ sessionID, delivery = 'steer' }) => {
                if (closed || typeof sessionID !== 'string' || !sessionID) fail('OPENCODE_PRIMARY_IDENTITY_REQUIRED')
                const now = Date.now()
                for (const [id, pending] of directedSelections) {
                  if (pending.expiresAt <= now) directedSelections.delete(id)
                }
                if (directedSelections.has(sessionID) || directedSelections.size >= 128) {
                  fail('CORDIS_DIRECTED_TOOL_REQUEST_PENDING')
                }
                const marker = `[PARAMETRIC-DIRECTED-TOOL:${randomUUID()}]`
                directedSelections.set(sessionID, { marker, toolName, expiresAt: now + 60_000 })
                try {
                  await ctx.session.prompt({
                    sessionID,
                    text: `${marker}\n${promptText}`,
                    delivery,
                  })
                } catch (error) {
                  directedSelections.delete(sessionID)
                  throw error
                }
              },
            })
          })
        } catch (error) {
          directedSelections.clear()
          await commandRegistration?.dispose?.()
          await requestHookRegistration?.dispose?.()
          await registration?.dispose?.()
          await policy.close?.()
          throw error
        }
      }

      return async () => {
        closed = true
        recoverySessions.clear()
        directedSelections.clear()
        await commandRegistration?.dispose?.()
        await requestHookRegistration?.dispose?.()
        for (const hook of sketchHooks) await hook?.dispose?.()
        await catalogHook?.dispose?.()
        await registration?.dispose?.()
        await policy.close?.()
      }
    },
  })
}

export { effectiveToolName as openCodeParametricToolName, OPENCODE_PARAMETRIC_APPROVAL_ACTION }
