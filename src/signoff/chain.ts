// What one side checks about the certificate chain of the other: a requester that of the wallet that answers, an agent
// that of its principal.
import {
  type AgentContext,
  DidKey,
  TypedArrayEncoder,
  X509Api,
  X509Certificate,
  X509KeyUsage,
  type X509RevocationCheckResult,
  X509ValidationError,
} from '@credo-ts/core'

import { certificateFingerprint } from '../cert-enroll/certificates.js'
import { EKU_DOCUMENT_SIGNING } from '../cert-enroll/protocol.js'
import { ed25519Jwk } from '../common/proof.js'
import type { Trust } from '../common/trust.js'
import { SignoffProblem } from './protocol.js'
import { SignoffRefusal } from './refusal.js'

/** Who signs: the holder of a CAWG certificate that leads to an accepted root. */
export interface SignoffSigner {
  didKey: string
  /** The Ed25519 public key, raw. */
  publicKey: Uint8Array
  /** The certificate chain as the wallet sent it: DER, leaf first. */
  chain: Uint8Array[]
  /** The certificate's email addresses. */
  emails: string[]
  /** The certificate's subject, as a distinguished name. */
  subject: string
}

const MAX_CHAIN = 5

/** Checks a chain: it leads to an accepted root (DER, or a test of a root's fingerprint, for a chain that includes its
 *  root), is in date, its leaf is an Ed25519 certificate for signing documents, and current evidence says that none of
 *  it is revoked. */
export async function checkSignerChain(
  agentContext: AgentContext,
  chain: Uint8Array[],
  accepted: Uint8Array[] | ((rootFingerprint: string) => boolean),
  trust: Pick<Trust, 'certificateStatus'>
): Promise<SignoffSigner> {
  const untrusted = (reason: string) => new SignoffRefusal(SignoffProblem.untrustedCert, reason)
  if (!chain.length || chain.length > MAX_CHAIN) throw untrusted('the certificate chain is empty or too long')
  const last = chain[chain.length - 1]
  const roots = typeof accepted === 'function' ? (accepted(certificateFingerprint(last)) ? [last] : []) : accepted
  if (!roots.length) throw untrusted('the certificate chain does not lead to an accepted CAWG root')
  let leaf: X509Certificate
  let didKey: string
  // Leaf first, with the root, also when the chain came without it
  let complete = chain
  try {
    leaf = X509Certificate.fromRawCertificate(chain[0])
    try {
      const validated = await agentContext.dependencyManager.resolve(X509Api).validateCertificateChain({
        certificateChain: chain,
        trustedCertificates: roots,
        allowNonRootTrustedCertificate: false,
      })
      complete = validated.map((c) => c.rawCertificate).reverse()
    } catch (error) {
      // Revocation is Credo's last check. When only it could not be done, `certificateStatus` decides
      const revocation =
        error instanceof X509ValidationError
          ? (error.validationResult.validations.revocationStatus as X509RevocationCheckResult | undefined)
          : undefined
      if (!revocation || revocation.isValid || revocation.isRevoked) throw error
    }
    didKey = new DidKey(leaf.publicJwk).did
  } catch (error) {
    throw untrusted(`the certificate chain is not valid: ${(error as Error).message}`)
  }
  if (leaf.isCertificateAuthority) throw untrusted('the certificate is a CA certificate')
  if (!leaf.keyUsage?.includes(X509KeyUsage.DigitalSignature)) {
    throw untrusted('the certificate does not allow digital signatures')
  }
  if (!leaf.extendedKeyUsage.map(String).includes(EKU_DOCUMENT_SIGNING)) {
    throw untrusted('the certificate is not for document signing')
  }
  let x: string
  try {
    x = ed25519Jwk(didKey).x
  } catch {
    throw untrusted('the certificate’s key is not Ed25519')
  }
  const status = await trust.certificateStatus(complete)
  if (status === 'revoked') throw untrusted('the certificate was revoked')
  if (status !== 'active') {
    throw new SignoffRefusal(SignoffProblem.statusUnavailable, 'the status of the certificate is unavailable')
  }
  return {
    didKey,
    publicKey: TypedArrayEncoder.fromBase64Url(x),
    chain,
    // Copied: Credo's list is a class of its own, and so is what its `filter` makes
    emails: [...leaf.subjectAlternativeNames].filter((n) => n.type === 'email').map((n) => n.value),
    subject: leaf.subject,
  }
}
