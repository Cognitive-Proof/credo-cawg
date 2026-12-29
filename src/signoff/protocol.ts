// CAWG Sign-off 1.0, draft revision 3 (DIDComm v2): message types, goal codes, problem codes and the shapes of a `request`.
import { TypedArrayEncoder } from '@credo-ts/core'

import type { StatusEntry } from '../common/trust.js'
import type { ZcapRequest } from './zcap.js'

export const SIGNOFF_PIURI = 'https://cawg.io/protocols/cawg-signoff/1.0'
export const SIGNOFF_TYPES = {
  request: `${SIGNOFF_PIURI}/request`,
  consent: `${SIGNOFF_PIURI}/consent`,
  signRequest: `${SIGNOFF_PIURI}/sign-request`,
  signature: `${SIGNOFF_PIURI}/signature`,
  ack: `${SIGNOFF_PIURI}/ack`,
  decline: `${SIGNOFF_PIURI}/decline`,
  grant: `${SIGNOFF_PIURI}/grant`,
  notice: `${SIGNOFF_PIURI}/notice`,
  revoke: `${SIGNOFF_PIURI}/revoke`,
  withdraw: `${SIGNOFF_PIURI}/withdraw`,
  acceptance: `${SIGNOFF_PIURI}/acceptance`,
} as const
/** The type of the statement a Sign-off `proof` attachment signs. */
export const SIGNOFF_PROOF_TYPE = `${SIGNOFF_PIURI}/proof`

/** The attachment with which a requester proves, on its `request`, that it is its `requester_did`. */
export const REQUESTER_PROOF_ID = 'requester-proof'

/** Goal codes of did-com-o-tron's invitations: sign off on an asset (direct or delegated), or grant a delegation. */
export const SIGNOFF_GOAL_CODES = ['cawg.signoff', 'cawg.delegate'] as const

export const SignoffProblem = {
  expired: 'e.p.msg.cawg-signoff.expired',
  invalidChallenge: 'e.p.msg.cawg-signoff.invalid-challenge',
  untrustedCert: 'e.p.msg.cawg-signoff.untrusted-cert',
  keyBinding: 'e.p.msg.cawg-signoff.key-binding',
  emailMismatch: 'e.p.msg.cawg-signoff.email-mismatch',
  consentTampered: 'e.p.msg.cawg-signoff.consent-tampered',
  delegationInvalid: 'e.p.msg.cawg-signoff.delegation-invalid',
  delegationRevoked: 'e.p.msg.cawg-signoff.delegation-revoked',
  /** Nothing current says whether a certificate or credential is still good. */
  statusUnavailable: 'e.p.msg.cawg-signoff.status-unavailable',
  /** `withdraw`: the consent has no status entry, or its issuer could not publish the revocation. */
  revocationUnavailable: 'e.p.msg.cawg-signoff.revocation-unavailable',
  revocationFailed: 'e.p.msg.cawg-signoff.revocation-failed',
  outOfScope: 'e.p.msg.cawg-signoff.out-of-scope',
  payloadMismatch: 'e.p.msg.cawg-signoff.payload-mismatch',
  /** The identity assertion returned in `ack` is not what the wallet signed. */
  assertionMismatch: 'e.p.msg.cawg-signoff.assertion-mismatch',
  unsupportedMode: 'e.p.msg.cawg-signoff.unsupported-mode',
  tooLarge: 'e.p.msg.cawg-signoff.too-large',
  timeout: 'e.p.msg.cawg-signoff.timeout',
  /** The request's `requester-proof` does not hold. */
  requesterUnverified: 'e.p.msg.cawg-signoff.requester-unverified',
  /** The requester could not make the signed asset. */
  signingFailed: 'e.p.me.cawg-signoff.signing-failed',
} as const

export type SignoffMode = 'direct' | 'delegate' | 'delegated' | 'accept' | 'identify' | 'cosign'

/**
 * Requests that an app has to be able to show before the wallet takes them (`CawgSignoffModule`'s `accept` option), since
 * they ask for something other than a sign-off or a delegation credential:
 * `identify` (who the person is), `cosign` (consent credentials) and `zcap` (a `delegate` request for a capability).
 */
export type SignoffExtra = 'identify' | 'cosign' | 'zcap'

export const MAX_DELEGATION_DAYS = 31
export const MAX_THUMBNAIL_BYTES = 256 * 1024
export const DELEGATION_TYPE = 'CawgDelegationCredential'
export const DELEGATION_CONTEXT = 'https://cawg.io/delegation/v1'
/** Defines `statusListIssuer`. */
export const STATUS_CONTEXT = 'https://cawg.io/delegation/status/v3'
export const DELEGATION_CONTEXTS = ['https://www.w3.org/ns/credentials/v2', DELEGATION_CONTEXT, STATUS_CONTEXT]
export const DELEGATION_LABEL = 'cawg.delegation'
export const CONSENT_TYPE = 'CawgConsentCredential'
/** The most credentials the wallet takes in one `cosign` request. */
export const MAX_COSIGN_CREDENTIALS = 50
export const CONSENT_LABEL = 'cawg.consent'
export const REGISTRY_LABEL = 'cawg.registry'
export const DELEGATION_EVIDENCE = 'DelegationEvidence'

export type Json = Record<string, unknown>

export interface AssetInfo {
  format: string
  /** base64url(SHA-256) of the original upload. */
  sha256: string
  thumbnail: string
  active_manifest?: string
  /** `cosign`: the hard binding the finished file is expected to have, as in the credentials. */
  binding?: { bindingType: string; alg: string; hash: string }
}

/** What a delegation allows: one domain and production, a set of uses. */
export interface Scope {
  domain: string
  production: string
  uses: string[]
}

/** `delegate`: what to grant. `accept`, `delegated`: what the agent must hold, and whose. */
export interface DelegationRequest {
  agent: string
  principal?: string
  scope: Scope
  valid_from: string
  valid_until: string
  status: StatusEntry
}

export interface AnnouncedAssertion {
  label: string
  summary: string
  /** What the assertion says. The wallet shows it, and checks the assertion's bytes against it before it signs.
   *  Required for `cawg.registry`. */
  content?: unknown
}

/** A `request` body, with the attachments the wallet uses. */
export interface SignoffRequest {
  id: string
  /** `pthid`: the invitation the request belongs to. */
  parentThreadId?: string
  /** `expires_time`, in ms since the epoch: nothing in the exchange may outlast it. */
  expiresAt: number
  mode: string
  purpose: string
  requesterDid: string
  challenge: string
  asset?: AssetInfo
  assertions: AnnouncedAssertion[]
  role: string[]
  x509?: { accepted_roots?: string[]; alg?: string[] }
  /** `#consent` when a consent credential is attached. */
  consentRef?: string
  delegationRequest?: DelegationRequest
  /** `delegate`, for a capability instead of a credential. `delegationRequest` is then absent. */
  zcap?: ZcapRequest
  /** `identify`, `cosign`, `zcap`: identity cards that may answer. This wallet answers with a certificate. */
  cards?: { issuer: string; type: string }[]
  /** `cosign`: the consent credentials to sign, and the private agreement of each that has one. Show them all. */
  credentials?: Json[]
  agreements?: ({ salt: string; agreement: unknown } | undefined)[]
  /** `base64` is standard base64, for a `data:` URL. */
  thumbnail?: { mediaType: string; base64: string }
  consent?: Json
  agreement?: { salt: string; agreement: unknown }
  /** The key that must answer. */
  signerKey?: string
  /** `delegated`: the delegation credential the agent signs under. `accept`: the one it is asked to countersign. */
  delegation?: Json
  /** `accept`: the principal's certificate chain, DER, leaf first. */
  principalChain?: Uint8Array[]
}

/** The URLs of a `cawg.registry` assertion's registries: what a wallet shows for it. Throws if it isn't one. */
export function registryUrls(content: unknown): string[] {
  const registries = (content as { registries?: unknown } | null | undefined)?.registries
  if (!Array.isArray(registries) || registries.length === 0) throw new Error('`cawg.registry` lists no registries')
  return registries.map((registry) => {
    const url = (registry as { url?: unknown } | null)?.url
    if (typeof url !== 'string' || !/^https?:\/\/\S+$/.test(url)) throw new Error('`cawg.registry` has a registry without a URL')
    return url
  })
}

/** The goal code of the out-of-band invitation in `url` (its `_oob` or `oob` parameter), read without Credo. */
export function invitationGoalCode(url: string): string | undefined {
  try {
    const params = new URL(url.trim()).searchParams
    const encoded = params.get('_oob') ?? params.get('oob')
    if (!encoded) return undefined
    // base64url or base64, padded or not
    const standard = encoded.replace(/-/g, '+').replace(/_/g, '/')
    const padded = standard + '='.repeat((4 - (standard.length % 4)) % 4)
    const invitation = JSON.parse(TypedArrayEncoder.toUtf8String(TypedArrayEncoder.fromBase64(padded))) as {
      goal_code?: string
      body?: { goal_code?: string }
    }
    return invitation.body?.goal_code ?? invitation.goal_code
  } catch {
    return undefined
  }
}

/** Whether `url` is an invitation to a CAWG Sign-off exchange (sign off, or grant a delegation). */
export const isSignoffInvitationUrl = (url: string) =>
  (SIGNOFF_GOAL_CODES as readonly string[]).includes(invitationGoalCode(url) ?? '')
