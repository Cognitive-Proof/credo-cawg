// What a requester checks about the wallet that answered: its certificate chain, and the proof on its message.
import {
  type AgentContext,
  DidKey,
  TypedArrayEncoder,
  X509Api,
  X509Certificate,
  X509KeyUsage,
} from '@credo-ts/core'
import type { DidCommV2PlaintextMessage } from '@credo-ts/didcomm'

import { EKU_DOCUMENT_SIGNING, jcs, PROOF_ID, proofStatement } from '../../cert-enroll/protocol.js'
import { SignoffRefusal } from '../checks.js'
import { ed25519Jwk, verifyEd25519 } from '../credentials.js'
import { SIGNOFF_PROOF_TYPE, SignoffProblem } from '../protocol.js'

/** Who approved: the holder of a CAWG certificate that leads to an accepted root. */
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
const utf8 = (text: string) => TypedArrayEncoder.fromUtf8String(text)

/** Checks a wallet's chain: it leads to one of `acceptedRoots` (DER), is in date and not revoked (a revocation list
 *  that can't be used refuses it), and its leaf is an Ed25519 certificate for signing documents. */
export async function checkSignerChain(
  agentContext: AgentContext,
  chain: Uint8Array[],
  acceptedRoots: Uint8Array[]
): Promise<SignoffSigner> {
  const untrusted = (reason: string) => new SignoffRefusal(SignoffProblem.untrustedCert, reason)
  if (!chain.length || chain.length > MAX_CHAIN) throw untrusted('the certificate chain is empty or too long')
  if (!acceptedRoots.length) throw untrusted('no CAWG root is accepted')
  let leaf: X509Certificate
  let didKey: string
  try {
    leaf = X509Certificate.fromRawCertificate(chain[0])
    await agentContext.dependencyManager
      .resolve(X509Api)
      .validateCertificateChain({
        certificateChain: chain,
        trustedCertificates: acceptedRoots,
        allowNonRootTrustedCertificate: false,
      })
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
  return {
    didKey,
    publicKey: TypedArrayEncoder.fromBase64Url(x),
    chain,
    emails: leaf.subjectAlternativeNames.filter((n) => n.type === 'email').map((n) => n.value),
    subject: leaf.subject,
  }
}

/** Verifies the `proof` attachment of a signed message, given as it was sent: a detached JWS by `didKey` over the
 *  message's addressing, body and other attachments. The statement is made again from the message, never taken from
 *  the attachment. */
export async function verifySignoffProof(
  agentContext: AgentContext,
  message: DidCommV2PlaintextMessage,
  didKey: string
): Promise<boolean> {
  const proofs = (message.attachments ?? []).filter((a) => a.id === PROOF_ID)
  const jws = (proofs[0]?.data as { jws?: unknown } | undefined)?.jws
  if (proofs.length !== 1 || typeof jws !== 'string') return false
  const [header, payload, signature, ...more] = jws.split('.')
  if (!header || payload !== '' || !signature || more.length) return false
  try {
    const { alg, kid } = JSON.parse(TypedArrayEncoder.toUtf8String(TypedArrayEncoder.fromBase64Url(header))) as {
      alg?: unknown
      kid?: unknown
    }
    if (alg !== 'EdDSA' || typeof kid !== 'string' || kid.split('#')[0] !== didKey) return false
    const statement = TypedArrayEncoder.toBase64Url(utf8(jcs(proofStatement(message, SIGNOFF_PROOF_TYPE))))
    return await verifyEd25519(
      agentContext,
      didKey,
      utf8(`${header}.${statement}`),
      TypedArrayEncoder.fromBase64Url(signature)
    )
  } catch {
    return false
  }
}
