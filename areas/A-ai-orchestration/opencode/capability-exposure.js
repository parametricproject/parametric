// A view over the client's discovered tools. Capability IDs are dotted namespaces;
// a shallow or unfamiliar ID remains accessible through its own group.
export const catalogTool = 'parametric_show_capabilities'

export function createCapabilityExposure(tools) {
  if (!tools.length || tools.some(item => item.openCodeToolName === catalogTool)) {
    throw new Error('Invalid presentation catalog')
  }
  const groups = new Map()
  function groupOf(item) {
    const parts = item.capabilityId.split('.')
    return parts.slice(0, Math.max(1, Math.min(2, parts.length - 1))).join('.')
  }
  for (const item of tools) {
    const group = groupOf(item)
    if (!groups.has(group)) groups.set(group, [])
    groups.get(group).push(item)
  }
  // Common entry points let a successful typed operation shift focus directly.
  // Single-operation groups are available on demand, even for a large schema.
  const entryPoints = new Set([catalogTool])
  for (const members of groups.values()) {
    if (members.length < 2) continue
    entryPoints.add(members[0].openCodeToolName)
    const smallest = members.reduce((a, b) => JSON.stringify(a.schema).length <= JSON.stringify(b.schema).length ? a : b)
    entryPoints.add(smallest.openCodeToolName)
  }
  const names = [...groups.keys()]
  const selected = new Map()
  function select(sessionID, group) {
    if (!groups.has(group)) throw new Error('Unknown capability group')
    // Only presentation state can be evicted. The initial view is always usable.
    selected.delete(sessionID)
    if (selected.size >= 128) selected.delete(selected.keys().next().value)
    selected.set(sessionID, group)
  }
  function group(sessionID) { return selected.get(sessionID) ?? names[0] }
  return {
    schema: { type: 'object', properties: { group: { type: 'string', enum: names } }, required: ['group'], additionalProperties: false },
    select,
    focus(sessionID, item) { select(sessionID, groupOf(item)) },
    group,
    visible(sessionID) {
      return new Set([...entryPoints, ...groups.get(group(sessionID)).map(item => item.openCodeToolName)])
    },
  }
}
