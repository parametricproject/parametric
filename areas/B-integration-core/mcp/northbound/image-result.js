import { createHash } from 'node:crypto'

const maxBytes = 1024 * 1024
const pngSignature = Buffer.from('89504e470d0a1a0a', 'hex')

// Optional Northbound presentation convention for a schema-validated module result.
export function presentExecution(execution) {
  const result = execution.result
  let structuredContent = execution
  let image
  let deliveryError = false
  if (execution.outcome === 'verified' && result && Object.hasOwn(result, 'parametric_png_v1')) {
    const { parametric_png_v1: data, ...metadata } = result
    structuredContent = { ...execution, result: metadata }
    const evidence = execution.verification?.evidence
    if (execution.verification?.verified === true && typeof metadata.target_id === 'string'
      && metadata.target_id.length > 0 && metadata.target_id.length <= 256
      && evidence?.target_id === metadata.target_id && evidence.sha256 === metadata.sha256
      && typeof data === 'string' && data.length <= 4 * Math.ceil(maxBytes / 3)) {
      const bytes = Buffer.from(data, 'base64')
      if (bytes.length <= maxBytes && bytes.subarray(0, 8).equals(pngSignature)
        && bytes.toString('base64') === data && createHash('sha256').update(bytes).digest('hex') === metadata.sha256) {
        image = { type: 'image', mimeType: 'image/png', data }
      }
    }
    if (!image) {
      structuredContent.delivery_error = 'PNG_OBSERVATION_INVALID'
      deliveryError = true
    }
  }
  const content = [{ type: 'text', text: JSON.stringify(structuredContent) }]
  if (image) content.push(image)
  return { structuredContent, content, isError: deliveryError || execution.outcome !== 'verified' }
}
