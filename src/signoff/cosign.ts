// `cosign`: consent credentials for one file that is finished later. The wallet signs them either as the one who asks for
// the consent (no proof yet) or as the one who gives it (the issuer has signed).
import { type AgentContext, TypedArrayEncoder } from '@credo-ts/core'

import { proofsOf } from '../common/dataIntegrity.js'
import { parseDidWeb } from '../common/didWeb.js'
import { CLOCK_SKEW_SECONDS, isObject } from '../common/messages.js'
import { isEd25519DidKey, verifyProofs } from './credentials.js'
import { CONSENT_TYPE, type Json, MAX_COSIGN_CREDENTIALS, type SignoffRequest, SignoffProblem } from './protocol.js'
import { SignoffRefusal } from './refusal.js'
import { sameCbor } from './sigStructure.js'

const subjectOf = (vc: Json) => (isObject(vc.credentialSubject) ? vc.credentialSubject : {})

/** Whether a `cosign` request asks the wallet to sign as the one who asks for the consent, not as one who gives it. */
export const cosignsAsIssuer = (request: Pick<SignoffRequest, 'credentials'>) =>
  Boolean(request.credentials?.length) && proofsOf((request.credentials as Json[])[0]).length === 0

const HASH_BYTES: Record<string, number> = { sha256: 32, sha384: 48, sha512: 64 }

/** A C2PA hard binding as the consent schema has it. Undefined if it isn't one. */
function readBinding(value: unknown): { bindingType: string; alg: string; hash: Uint8Array } | undefined {
  if (!isObject(value) || Object.keys(value).length !== 3) return undefined
  const { bindingType, alg, hash } = value
  if (typeof bindingType !== 'string' || !/^c2pa\.hash\.(data|bmff\.v3|boxes|collection\.data)$/.test(bindingType)) return undefined
  if (typeof alg !== 'string' || !Object.hasOwn(HASH_BYTES, alg)) return undefined
  if (typeof hash !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(hash)) return undefined
  const bytes = TypedArrayEncoder.fromBase64(hash)
  return bytes.length === HASH_BYTES[alg] ? { bindingType, alg, hash: bytes } : undefined
}

/** The host of an `https` URL with a path; undefined for anything else. */
const httpsHost = (url: string) => /^https:\/\/([^/?#\s]+)\/\S+$/.exec(url)?.[1].toLowerCase()

/**
 * Checks the credentials of a `cosign` request: consents asked for by a did:key, not from the future, all for the asset
 * in the request and at the same stage, and this wallet the one to sign them. Private terms and status are checked by the
 * caller. That the binding is that of the asset shown is the requester's word (`preview`).
 */
export async function checkCosign(
  agentContext: AgentContext,
  request: SignoffRequest,
  self: { didKey: string; emails: string[] },
  now = Date.now()
) {
  const tampered = (reason: string) => new SignoffRefusal(SignoffProblem.consentTampered, reason)
  const { credentials = [] } = request
  if (!credentials.length) throw tampered('there is no credential to sign')
  if (credentials.length > MAX_COSIGN_CREDENTIALS) {
    throw new SignoffRefusal(SignoffProblem.tooLarge, `more than ${MAX_COSIGN_CREDENTIALS} credentials`)
  }
  const binding = readBinding(request.asset?.binding)
  if (!binding) throw tampered('the request does not say how the asset is bound')
  const asIssuer = cosignsAsIssuer(request)
  for (const credential of credentials) {
    const { type, issuer, validFrom } = credential
    if (!Array.isArray(type) || !type.includes('VerifiableCredential') || !type.includes(CONSENT_TYPE)) {
      throw tampered('a credential is not a consent')
    }
    if (typeof issuer !== 'string' || issuer.includes('#') || !isEd25519DidKey(issuer)) {
      throw tampered('a consent is not issued by a did:key')
    }
    if (!(Date.parse(String(validFrom)) <= now + CLOCK_SKEW_SECONDS * 1000)) throw tampered('a consent starts in the future')
    const own = readBinding(subjectOf(credential).assetBinding)
    if (own?.bindingType !== binding.bindingType || own.alg !== binding.alg || !sameCbor(own.hash, binding.hash)) {
      throw tampered('a consent is for another asset than the request')
    }
    if ((proofsOf(credential).length === 0) !== asIssuer) throw tampered('the consents are not all at the same stage')
    if (asIssuer) {
      if (issuer !== self.didKey) {
        throw new SignoffRefusal(SignoffProblem.untrustedCert, `the consent is asked for by ${issuer}, which is not this wallet’s key`)
      }
      continue
    }
    const proofs = await verifyProofs(agentContext, credential)
    if (proofs.length !== 1 || !proofs[0].valid || proofs[0].signer !== issuer) {
      throw tampered('the consent is not signed by the one who asks for it, and by nobody else')
    }
    const subject = String(subjectOf(credential).id ?? '')
    const mine =
      subject === self.didKey ||
      self.emails.some((email) => `mailto:${email}`.toLowerCase() === subject.toLowerCase()) ||
      httpsHost(subject) === parseDidWeb(request.requesterDid).host
    if (!mine) throw new SignoffRefusal(SignoffProblem.emailMismatch, `the consent names ${subject}, not this wallet`)
  }
}
