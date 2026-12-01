import { createHash } from 'node:crypto'

export const CAD_SESSION_MAX_ATTEMPTS = 6
export const CAD_SESSION_LIFETIME_MS = 15 * 60 * 1000
export const CAD_SESSION_CAPABILITIES = Object.freeze([
  'freecad.document.create_with_base_sketch',
  'freecad.sketch.create_mounting_holes',
  'freecad.partdesign.create_pad',
  'freecad.partdesign.create_through_holes',
  'freecad.document.verify',
  'freecad.document.save_and_reopen_verify',
])

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`
}

export function createMountingPlateWorkflow({ outputDestination } = {}) {
  if (typeof outputDestination !== 'string' || outputDestination.length < 1 || outputDestination.length > 4096
    || !outputDestination.startsWith('/')) throw new TypeError('A trusted absolute output destination is required.')
  return Object.freeze([
    Object.freeze({ capability_id: CAD_SESSION_CAPABILITIES[0], arguments: Object.freeze({ document_id: 'mounting-plate-poc', length_mm: 100, width_mm: 60, thickness_mm: 5 }) }),
    Object.freeze({ capability_id: CAD_SESSION_CAPABILITIES[1], arguments: Object.freeze({ diameter_mm: 5, centers_mm: Object.freeze([[10, 10], [90, 10], [10, 50], [90, 50]]) }) }),
    Object.freeze({ capability_id: CAD_SESSION_CAPABILITIES[2], arguments: Object.freeze({ thickness_mm: 5 }) }),
    Object.freeze({ capability_id: CAD_SESSION_CAPABILITIES[3], arguments: Object.freeze({ hole_count: 4, termination: 'through_all' }) }),
    Object.freeze({ capability_id: CAD_SESSION_CAPABILITIES[4], arguments: Object.freeze({ require_fully_constrained_sketches: true, require_valid_single_solid: true, require_recompute: true }) }),
    Object.freeze({ capability_id: CAD_SESSION_CAPABILITIES[5], arguments: Object.freeze({ output_destination: outputDestination }) }),
  ])
}

export function digestCadWorkflow(workflow) {
  return createHash('sha256').update(canonicalJson(workflow)).digest('hex')
}

export function canonicalCadJson(value) {
  return canonicalJson(value)
}
