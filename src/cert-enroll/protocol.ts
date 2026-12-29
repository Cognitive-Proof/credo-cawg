// CAWG Certificate Enrollment 1.0, draft revision 3: message types, problem codes and the key fingerprint.
import { Hasher, TypedArrayEncoder } from '@credo-ts/core'

import { ed25519Jwk } from '../common/proof.js'

export const CERT_ENROLL_PIURI = 'https://cawg.io/protocols/cawg-cert-enroll/1.0'
export const CERT_ENROLL_TYPES = {
  request: `${CERT_ENROLL_PIURI}/request`,
  challenge: `${CERT_ENROLL_PIURI}/challenge`,
  response: `${CERT_ENROLL_PIURI}/response`,
  status: `${CERT_ENROLL_PIURI}/status`,
  issue: `${CERT_ENROLL_PIURI}/issue`,
  ack: `${CERT_ENROLL_PIURI}/ack`,
  revoke: `${CERT_ENROLL_PIURI}/revoke`,
  decline: `${CERT_ENROLL_PIURI}/decline`,
} as const
export const CERT_ENROLL_GOAL_CODE = 'cawg.cert-enroll'
export const PROBLEM_REPORT_TYPE = 'https://didcomm.org/report-problem/2.0/problem-report'
export const PROOF_STATEMENT_TYPE = `${CERT_ENROLL_PIURI}/proof`
export const PROOF_ID = 'proof'
/** Renewal: the same statement as the `proof`, signed by the key of the certificate being renewed. */
export const PRIOR_PROOF_ID = 'prior-proof'
/** The attachment with which a CA proves, on its `challenge`, that it is its `ca_did`. */
export const CA_PROOF_ID = 'ca-proof'

export const CertEnrollProblem = {
  /** A wrong email code: the wallet may send another `response`. */
  wrongCode: 'e.m.msg.cawg-cert-enroll.proofing-failed',
  /** The wallet refuses the issued chain; the CA then revokes it. */
  chainMismatch: 'e.p.msg.cawg-cert-enroll.chain-mismatch',
  /** The challenge's `ca-proof` does not hold. */
  caUnverified: 'e.p.msg.cawg-cert-enroll.ca-unverified',
  expired: 'e.p.msg.cawg-cert-enroll.expired',
  notConfirmed: 'e.p.msg.cawg-cert-enroll.not-confirmed',
  unexpectedMessage: 'e.p.msg.cawg-cert-enroll.unexpected-message',
  /** The CA won't renew that certificate: enroll again without `renews`. */
  renewalRefused: 'e.p.msg.cawg-cert-enroll.renewal-refused',
  /** A revocation isn't signed by who may revoke, or is for another certificate. */
  keyBinding: 'e.p.msg.cawg-cert-enroll.key-binding',
  statusUnavailable: 'e.p.msg.cawg-cert-enroll.status-unavailable',
} as const

/** Why a certificate is revoked: the RFC 5280 `CRLReason` names. */
export type RevocationReason =
  | 'unspecified'
  | 'keyCompromise'
  | 'affiliationChanged'
  | 'superseded'
  | 'cessationOfOperation'
  | 'privilegeWithdrawn'

/** The proofing methods. */
export type CertEnrollMethod = 'enrollment' | 'email-code' | 'did-web' | 'renewal'

/** The documentSigning extended key usage, which the issued certificate must have. */
export const EKU_DOCUMENT_SIGNING = '1.3.6.1.5.5.7.3.36'
export const EKU_EMAIL_PROTECTION = '1.3.6.1.5.5.7.3.4'

/** The DER of an Ed25519 SubjectPublicKeyInfo, up to the 32 bytes of the key. */
const ED25519_SPKI_PREFIX = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]

/** The first 16 bytes of the SHA-256 of an Ed25519 key's DER SubjectPublicKeyInfo, as uppercase hex in groups of four:
 *  what the CA's email and website show for the key, and the wallet for its own. */
export function keyFingerprint(didKey: string): string {
  const key = TypedArrayEncoder.fromBase64Url(ed25519Jwk(didKey).x)
  const digest = Hasher.hash(new Uint8Array([...ED25519_SPKI_PREFIX, ...key]), 'sha-256').slice(0, 16)
  const hex = Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase()
  return (hex.match(/.{4}/g) as string[]).join(' ')
}

/** Whether `url` is an out-of-band invitation with goal code `cawg.cert-enroll`, read from its `_oob` or `oob`
 *  parameter without Credo, so it is recognized even with DIDComm v2 off. */
export function isCertEnrollInvitationUrl(url: string): boolean {
  try {
    const params = new URL(url.trim()).searchParams
    const encoded = params.get('_oob') ?? params.get('oob')
    if (!encoded) return false
    // base64url or base64, padded or not
    const standard = encoded.replace(/-/g, '+').replace(/_/g, '/')
    const padded = standard + '='.repeat((4 - (standard.length % 4)) % 4)
    const invitation = JSON.parse(TypedArrayEncoder.toUtf8String(TypedArrayEncoder.fromBase64(padded))) as {
      goal_code?: string
      body?: { goal_code?: string }
    }
    return (invitation.body?.goal_code ?? invitation.goal_code) === CERT_ENROLL_GOAL_CODE
  } catch {
    return false
  }
}
