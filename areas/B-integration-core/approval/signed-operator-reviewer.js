// Local process-boundary adapter for the existing Cordis approval service.
// Only trusted composition supplies the startup key and private review channel.
import { createPublicKey, verify } from 'node:crypto'

export function signedOperatorReviewer(startupKey, channel) {
  const der = Buffer.from(startupKey, 'base64')
  const key = createPublicKey({ key: der, format: 'der', type: 'spki' })
  if (key.asymmetricKeyType !== 'ed25519' || key.export({format:'der',type:'spki'}).toString('base64') !== startupKey
      || !channel?.requiresIdentityBinding || typeof channel.requestDecision !== 'function') {
    throw new Error('Invalid signed operator review configuration')
  }
  return Object.freeze({
    async requestDecision(challenge, options) {
      const frame = await channel.requestDecision(challenge, options)
      if (!frame || Object.keys(frame).length !== 2 || typeof frame.signature !== 'string'
          || frame.decision?.challenge_digest !== challenge.challenge_digest
          || !verify(null, Buffer.from(JSON.stringify(frame.decision)), key, Buffer.from(frame.signature, 'base64'))) {
        throw Object.assign(new Error('Invalid signed operator decision'), {code:'APPROVAL_INVALID_REQUEST'})
      }
      return frame.decision
    },
  })
}
