// Export the installed reference assignment for the optional Goose CAD session.
import { referenceAgent } from '../../../tools/engine/catalog.js'
import { loadAgentPackages } from '../../D-agent-definition/definition-loader.js'

const { available } = loadAgentPackages([referenceAgent])
const designer = available.get('designer@r1')
if (designer?.role !== 'primary' || !designer.instructions || !designer.knowledge) {
  throw Error('Missing installed Primary Designer resources')
}
console.log([designer.instructions, designer.knowledge].join('\n\n'))
