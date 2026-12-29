// W3C Data Integrity `eddsa-jcs-2022` proofs on JSON credentials, as consent-a-tron makes them:
// hashData = SHA-256(JCS(proofConfig)) || SHA-256(JCS(unsecured document)).
import { type AgentContext, Hasher, TypedArrayEncoder } from '@credo-ts/core'

import { jcs, sameJson } from './jcs.js'
import type { JsonObject } from './messages.js'
import { verifyWithKey } from './proof.js'

const hash = (value: unknown) => Hasher.hash(TypedArrayEncoder.fromUtf8String(jcs(value)), 'sha-256')

/** A credential's proof set, in order. */
export const proofsOf = (doc: JsonObject): JsonObject[] =>
  doc.proof === undefined ? [] : Array.isArray(doc.proof) ? (doc.proof as JsonObject[]) : [doc.proof as JsonObject]

/** The bytes a proof signs. */
export function hashData(doc: JsonObject, proof: JsonObject) {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  const { proofValue, ...config } = proof
  if (doc['@context'] !== undefined) config['@context'] = doc['@context']
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  const { proof: _, ...unsecured } = doc
  return new Uint8Array([...hash(config), ...hash(unsecured)])
}

export interface ProofResult {
  /** The DID that made the proof (its verification method without the fragment). */
  signer: string
  valid: boolean
}

/** Checks every proof in the credential's proof set, in order. `keyOf` gives the raw Ed25519 key (base64url) of a
 *  verification method, or undefined if it isn't one that may sign. */
export async function verifyProofsWith(
  agentContext: AgentContext,
  doc: JsonObject,
  keyOf: (verificationMethod: string) => string | undefined
): Promise<ProofResult[]> {
  return Promise.all(
    proofsOf(doc).map(async (p) => {
      const verificationMethod = String(p.verificationMethod ?? '')
      const signer = verificationMethod.split('#')[0]
      const value = String(p.proofValue ?? '')
      const known = p.type === 'DataIntegrityProof' && p.cryptosuite === 'eddsa-jcs-2022' && p.proofPurpose === 'assertionMethod'
      // What the proof says its contexts are is not signed when they are not the document's (see hashData)
      const sameContext = p['@context'] === undefined || sameJson(p['@context'], doc['@context'])
      if (!known || !sameContext || !value.startsWith('z')) return { signer, valid: false }
      try {
        const x = keyOf(verificationMethod)
        const signature = TypedArrayEncoder.fromBase58(value.slice(1))
        return { signer, valid: x !== undefined && (await verifyWithKey(agentContext, x, hashData(doc, p), signature)) }
      } catch {
        return { signer, valid: false }
      }
    })
  )
}
