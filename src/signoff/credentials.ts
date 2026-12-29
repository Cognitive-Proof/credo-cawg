// Ed25519 did:key signing and W3C Data Integrity `eddsa-jcs-2022` proofs on JSON credentials, as consent-a-tron
// makes them: hashData = SHA-256(JCS(proofConfig)) || SHA-256(JCS(unsecured document)), signed with the did:key's
// key. Signing and verifying go through the agent's key manager, so this runs in React Native and in Node.
import { type AgentContext, Hasher, Kms, TypedArrayEncoder } from '@credo-ts/core'

import { hashData, type ProofResult, proofsOf, verifyProofsWith } from '../common/dataIntegrity.js'
import { jcs } from '../common/jcs.js'
import { didKeyMethod, ed25519Jwk, type ProofSigner, verifyWithKey } from '../common/proof.js'
import type { Json } from './protocol.js'

const utf8 = (text: string) => TypedArrayEncoder.fromUtf8String(text)
export const sha256 = (...parts: Uint8Array[]) => {
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) {
    all.set(p, at)
    at += p.length
  }
  return Hasher.hash(all, 'sha-256')
}

/** Signs with a certified key: its did:key, and how to sign. */
export interface DidKeySigner extends ProofSigner {
  didKey: string
}

/** A signer for a key in the wallet's key store, named by its did:key. */
export function walletKeySigner(agentContext: AgentContext, keyId: string, didKey: string): DidKeySigner {
  const kms = agentContext.dependencyManager.resolve(Kms.KeyManagementApi)
  const publicJwk = ed25519Jwk(didKey)
  return {
    didKey,
    kid: didKeyMethod(didKey),
    sign: async (data) => (await kms.sign({ keyId, algorithm: 'EdDSA', data, expectedPublicJwk: publicJwk })).signature,
  }
}

/** Whether `didOrKid` is an Ed25519 did:key. */
export function isEd25519DidKey(didOrKid: string) {
  try {
    ed25519Jwk(didOrKid)
    return true
  } catch {
    return false
  }
}

export async function verifyEd25519(
  agentContext: AgentContext,
  didOrKid: string,
  data: Uint8Array,
  signature: Uint8Array
): Promise<boolean> {
  return isEd25519DidKey(didOrKid) && verifyWithKey(agentContext, ed25519Jwk(didOrKid).x, data, signature)
}

/** Adds an `eddsa-jcs-2022` proof by `signer` to the credential's proof set; the rest is unchanged. */
export async function addProof(
  doc: Json,
  signer: DidKeySigner,
  created = new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
  /** More of the proof's options, which the signature covers too. */
  options: Json = {}
): Promise<Json> {
  const proof: Json = {
    // The cryptosuite has the proof repeat the document's contexts, and verifiers go by the proof's own
    ...(doc['@context'] === undefined ? {} : { '@context': doc['@context'] }),
    ...options,
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    created,
    verificationMethod: signer.kid,
    proofPurpose: 'assertionMethod',
  }
  proof.proofValue = `z${TypedArrayEncoder.toBase58(await signer.sign(hashData(doc, proof)))}`
  return { ...doc, proof: [...proofsOf(doc), proof] }
}

/** Checks every proof in the credential's proof set, in order. Each must be by an Ed25519 did:key. */
export const verifyProofs = (agentContext: AgentContext, doc: Json): Promise<ProofResult[]> =>
  verifyProofsWith(agentContext, doc, (method) =>
    didKeyMethod(method.split('#')[0]) === method ? ed25519Jwk(method).x : undefined
  )

const SALT_BYTES = 32

/** base64(SHA-256(salt || JCS(agreement))): consent-a-tron's privateTermsDigest. The salt is 32 bytes in canonical
 *  padded base64; throws if it isn't. */
export function privateTermsDigest(saltBase64: string, agreement: unknown) {
  const salt = typeof saltBase64 === 'string' ? TypedArrayEncoder.fromBase64(saltBase64) : new Uint8Array()
  if (salt.length !== SALT_BYTES || TypedArrayEncoder.toBase64(salt) !== saltBase64) {
    throw new Error('the agreement’s salt is not 32 bytes of base64')
  }
  return TypedArrayEncoder.toBase64(sha256(salt, utf8(jcs(agreement))))
}
