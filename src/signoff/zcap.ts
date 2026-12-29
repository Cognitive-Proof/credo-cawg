// The ZCAP form of `delegate` (CAWG ZCAP Delegation Profile 1.0, draft revision 3): the person lets an agent sign for
// them with an authorization capability, which a delegation service checks for every file. This wallet answers with a
// certificate, and the person chooses whether files say who they are (`public`) or only name a key made for this one
// grant (`pseudonymous`). The service that asks learns who they are either way.
import { type AgentContext, DidKey, Kms, TypedArrayEncoder, utils } from '@credo-ts/core'

import { hashData } from '../common/dataIntegrity.js'
import { isObject, CLOCK_SKEW_SECONDS, DAY_SECONDS } from '../common/messages.js'
import type { StatusEntry } from '../common/trust.js'
import { type DidKeySigner, isEd25519DidKey, walletKeySigner } from './credentials.js'
import { type Json, SignoffProblem, STATUS_CONTEXT } from './protocol.js'
import { SignoffRefusal } from './refusal.js'

/** Whether the files an agent signs say who let it. */
export type Attribution = 'public' | 'pseudonymous'

/** What a ZCAP request asks the person to allow. */
export interface ZcapRequest {
  format: 'zcap'
  /** The only key that can use the capability. */
  agent: string
  delegate_type: 'cawg.ai_agent' | 'cawg.human' | 'cawg.organization'
  /** What the service calls the agent. Nobody has checked it. */
  delegate_name: string
  /** The roles it may sign in, e.g. `cawg.editor`. */
  allowed_action: string[]
  valid_until: string
  status: StatusEntry
}

/** The contexts of a capability and of its proof: exactly these, in this order. */
export const ZCAP_CONTEXTS = [
  'https://w3id.org/zcap/v1',
  'https://w3id.org/security/data-integrity/v2',
  'https://cawg.io/identity/1.5/delegation/context/',
  STATUS_CONTEXT,
]
/** The longest a capability may last, in days. */
export const ZCAP_MAX_DAYS: Record<string, number> = { 'cawg.ai_agent': 7, 'cawg.human': 90, 'cawg.organization': 90 }
/** CAWG's named actor roles. */
export const ZCAP_ROLES = ['creator', 'contributor', 'editor', 'producer', 'publisher', 'sponsor', 'translator'].map((r) => `cawg.${r}`)

const FIELDS = ['format', 'agent', 'delegate_type', 'delegate_name', 'allowed_action', 'valid_until', 'status']
const MAX_NAME = 80

/** Characters that are invisible, change the direction of the text around them, break the line, show as blank, or mean
 *  nothing outside one font. Written out: React Native's Hermes may not know `\p{…}`. */
const HIDDEN =
  /[\u0000-\u001F\u007F-\u009F\u00AD\u034F\u0600-\u0605\u061C\u06DD\u070F\u0890\u0891\u08E2\u115F\u1160\u17B4\u17B5\u180B-\u180F\u200B-\u200F\u2028-\u202E\u2060-\u206F\u2800\u3164\uD800-\uDFFF\uE000-\uF8FF\uFE00-\uFE0F\uFEFF\uFFA0\uFFF0-\uFFFB\u{110BD}\u{110CD}\u{13430}-\u{1345F}\u{1BCA0}-\u{1BCA3}\u{1D173}-\u{1D17A}\u{E0000}-\u{10FFFF}]/u
const isPlainName = (name: unknown): name is string =>
  typeof name === 'string' &&
  name.trim() === name &&
  name.length > 0 &&
  [...name].length <= MAX_NAME &&
  !HIDDEN.test(name)

/** The checks on what is asked, before the person sees it. The status entry is checked by the caller. */
export function checkZcapRequest(zcap: ZcapRequest | undefined, now = Date.now()) {
  const invalid = (reason: string) => new SignoffRefusal(SignoffProblem.delegationInvalid, reason)
  if (!isObject(zcap) || zcap.format !== 'zcap') throw invalid('the request is for a kind of delegation this wallet does not know')
  const extra = Object.keys(zcap).find((name) => !FIELDS.includes(name))
  if (extra) throw invalid(`the delegation has an unexpected field \`${extra}\``)
  if (typeof zcap.agent !== 'string' || zcap.agent.includes('#') || !isEd25519DidKey(zcap.agent)) {
    throw invalid('the agent must be an Ed25519 did:key')
  }
  if (typeof zcap.delegate_type !== 'string' || !Object.hasOwn(ZCAP_MAX_DAYS, zcap.delegate_type)) {
    throw invalid('the request does not say what kind of agent it is')
  }
  if (!isPlainName(zcap.delegate_name)) throw invalid('the agent’s name is missing, too long or cannot be shown as it is')
  const roles = zcap.allowed_action
  if (!Array.isArray(roles) || !roles.length || roles.some((r, n) => !ZCAP_ROLES.includes(r) || roles.indexOf(r) !== n)) {
    throw invalid('the roles are missing, repeated or unknown')
  }
  const until = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(String(zcap.valid_until)) ? Date.parse(zcap.valid_until) : NaN
  if (Number.isNaN(until)) throw invalid('the end date cannot be read')
  if (until <= now) throw invalid('the delegation has already ended')
  const days = ZCAP_MAX_DAYS[zcap.delegate_type]
  if (until > now + (days * DAY_SECONDS + CLOCK_SKEW_SECONDS) * 1000) throw invalid(`the delegation is for more than ${days} days`)
}

/** The capability for a request, signed by the principal key: the request says all of it but the id, the key and when. */
export async function issueZcap(
  zcap: ZcapRequest,
  principal: DidKeySigner,
  options: { id?: string; created?: string } = {}
): Promise<Json> {
  const parentCapability = `urn:zcap:root:${encodeURIComponent(principal.didKey)}`
  const { statusListCredential, statusListIssuer, statusListIndex } = zcap.status
  const capability: Json = {
    '@context': ZCAP_CONTEXTS,
    id: options.id ?? `urn:uuid:${utils.uuid()}`,
    parentCapability,
    invocationTarget: principal.didKey,
    controller: zcap.agent,
    allowedAction: zcap.allowed_action,
    expires: zcap.valid_until,
    caveat: [
      { type: 'CawgDelegatePolicy', delegateType: zcap.delegate_type, delegateName: zcap.delegate_name },
      { type: 'CawgDelegationStatus', statusPurpose: 'revocation', statusListCredential, statusListIssuer, statusListIndex },
    ],
  }
  const proof: Json = {
    '@context': ZCAP_CONTEXTS,
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    created: options.created ?? new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
    verificationMethod: principal.kid,
    proofPurpose: 'capabilityDelegation',
    capabilityChain: [parentCapability],
  }
  proof.proofValue = `z${TypedArrayEncoder.toBase58(await principal.sign(hashData(capability, proof)))}`
  return { ...capability, proof }
}

/** A key for one pseudonymous grant. Nothing else may ever use it. */
export async function createPrincipalKey(agentContext: AgentContext): Promise<{ keyId: string; signer: DidKeySigner }> {
  const kms = agentContext.dependencyManager.resolve(Kms.KeyManagementApi)
  const { keyId, publicJwk } = await kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })
  const { did } = new DidKey(Kms.PublicJwk.fromPublicJwk(publicJwk))
  return { keyId, signer: walletKeySigner(agentContext, keyId, did) }
}
