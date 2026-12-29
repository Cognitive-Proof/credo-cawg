// The issued certificate: the checks a wallet makes before acking it, and where it is kept.
import {
  type AgentContext,
  GenericRecordsApi,
  Hasher,
  type Kms,
  TypedArrayEncoder,
  X509Api,
  X509Certificate,
  X509KeyUsage,
  type X509RevocationCheckResult,
  X509ValidationError,
} from '@credo-ts/core'
import { AsnConvert } from '@peculiar/asn1-schema'
import { Certificate, CertificatePolicies } from '@peculiar/asn1-x509'

import type { StatusDecision } from '../common/trust.js'
import { EKU_DOCUMENT_SIGNING, EKU_EMAIL_PROTECTION } from './protocol.js'

/** A CAWG certificate the wallet holds, kept as a generic record. */
export interface CawgCertificate {
  serial: string
  /** The leaf first, then the root, as PEM. */
  chainPem: string
  /** The certified key, in the wallet's key store. */
  keyId: string
  didKey: string
  email: string
  notAfter: string
  assurance?: string
  /** The proofing method the CA used. */
  method: string
  /** base64url(SHA-256(DER)) of the root. */
  rootFingerprint: string
  /** The did:web of the CA, proved on its challenge. Certificates from before draft revision 3 have none. */
  caDid?: string
  /** When the wallet accepted it (ISO 8601). */
  issuedAt: string
  /** The serial of the certificate it renewed. That one stays valid, and grants made with it still need it. */
  renews?: string
  /** The connection it was issued on, when the wallet kept that to hear from the CA (`keepConnection`). */
  connectionId?: string
  /** Once revoked, the wallet no longer answers with it. */
  revoked?: CertificateRevocation
}

export interface CertificateRevocation {
  by: 'wallet' | 'ca'
  at: string
  reason?: string
  /** What the CA's CRL said then. The CRL is what others go by: anything but `revoked` means that they may not know yet. */
  status: StatusDecision
}

export const CAWG_CERTIFICATE_RECORD_TYPE = 'cawg-certificate'

/** The certificates in a PEM chain, as DER. */
export function pemCertificates(pem: string): Uint8Array[] {
  return [...pem.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/g)].map((m) =>
    TypedArrayEncoder.fromBase64(m[1].replace(/\s+/g, ''))
  )
}

/** base64url(SHA-256(DER)): how a root is pinned. */
export const certificateFingerprint = (der: Uint8Array) => TypedArrayEncoder.toBase64Url(Hasher.hash(der, 'sha-256'))

export interface ChainExpectations {
  /** The key the certificate must certify. */
  publicJwk: Kms.PublicJwk
  /** The email the certificate must name. */
  email: string
  /** Root fingerprints the wallet trusts. */
  acceptedRoots: string[]
}

export class CertificateChainError extends Error {}

/**
 * The checks before `ack`: the chain builds to a trusted root and is in date; the leaf certifies the wallet's key,
 * has digitalSignature and the documentSigning EKU, is not a CA, and names the email. Returns the root's
 * fingerprint; throws a CertificateChainError with the reason otherwise.
 */
export async function checkIssuedChain(
  agentContext: AgentContext,
  chainPem: string,
  expect: ChainExpectations
): Promise<string> {
  const ders = pemCertificates(chainPem)
  if (ders.length < 2)
    throw new CertificateChainError(`The chain has ${ders.length} certificate(s), not a leaf and a root`)
  const root = ders[ders.length - 1]
  const rootFingerprint = certificateFingerprint(root)
  if (!expect.acceptedRoots.includes(rootFingerprint)) {
    throw new CertificateChainError(
      `The certificate authority's root (${rootFingerprint}) is not one this wallet trusts`
    )
  }
  try {
    await agentContext.dependencyManager
      .resolve(X509Api)
      .validateCertificateChain({ certificateChain: ders, trustedCertificates: [root] })
  } catch (error) {
    // Revocation is Credo's last check, so when only it failed the chain is otherwise valid. The CA issued this
    // certificate a moment ago, so its CRL can say little; and refusing the certificate makes the CA revoke it.
    // A CRL that lists it as revoked is still refused; one that can't be used (unreachable, or a thisUpdate a few
    // seconds ahead of this device's clock) is not. Verifiers check revocation when the certificate is used.
    const revocation =
      error instanceof X509ValidationError
        ? (error.validationResult.validations.revocationStatus as X509RevocationCheckResult | undefined)
        : undefined
    if (!revocation || revocation.isValid || revocation.isRevoked) {
      throw new CertificateChainError(`The certificate chain is not valid: ${(error as Error).message}`)
    }
  }

  const leaf = X509Certificate.fromRawCertificate(ders[0])
  if (!leaf.publicJwk.equals(expect.publicJwk))
    throw new CertificateChainError("The certificate is not for this wallet's key")
  if (!leaf.keyUsage?.includes(X509KeyUsage.DigitalSignature)) {
    throw new CertificateChainError('The certificate does not allow digital signatures')
  }
  if (!leaf.extendedKeyUsage.map(String).includes(EKU_DOCUMENT_SIGNING)) {
    throw new CertificateChainError('The certificate is not for document signing')
  }
  if (!leaf.extendedKeyUsage.map(String).includes(EKU_EMAIL_PROTECTION)) {
    throw new CertificateChainError('The certificate is not for a person’s email')
  }
  if (leaf.isCertificateAuthority) throw new CertificateChainError('The certificate is a CA certificate')
  const emails = leaf.subjectAlternativeNames.filter((n) => n.type === 'email').map((n) => n.value)
  if (emails.length !== 1 || emails[0].toLowerCase() !== expect.email.toLowerCase()) {
    throw new CertificateChainError(`The certificate names ${emails.join(', ') || 'no email'}, not ${expect.email}`)
  }
  return rootFingerprint
}

const CERTIFICATE_POLICIES = '2.5.29.32'

/** Checks what an `issue` says about its certificate: the leaf's serial in lowercase hex without leading zeros, its
 *  end in UTC, and a policy that is in it. Throws a CertificateChainError otherwise. */
export function checkIssueBody(leafDer: Uint8Array, issue: { serial?: unknown; not_after?: unknown; assurance?: unknown }) {
  const leaf = X509Certificate.fromRawCertificate(leafDer)
  const serial = leaf.data.serialNumber.toLowerCase().replace(/^0+/, '') || '0'
  if (issue.serial !== serial) throw new CertificateChainError(`The certificate's serial is ${serial}, not ${String(issue.serial)}`)
  const notAfter = leaf.data.notAfter.toISOString().replace(/\.\d+Z$/, 'Z')
  if (issue.not_after !== notAfter) {
    throw new CertificateChainError(`The certificate ends ${notAfter}, not ${String(issue.not_after)}`)
  }
  if (issue.assurance !== undefined && !certificatePolicies(leaf).includes(String(issue.assurance))) {
    throw new CertificateChainError(`The certificate does not carry the policy ${String(issue.assurance)}`)
  }
}

/** The policy OIDs of a certificate. */
export function certificatePolicies(certificate: X509Certificate): string[] {
  const extension = AsnConvert.parse(certificate.rawCertificate, Certificate).tbsCertificate.extensions?.find(
    (e) => e.extnID === CERTIFICATE_POLICIES
  )
  if (!extension) return []
  return AsnConvert.parse(extension.extnValue.buffer, CertificatePolicies).map((p) => decimalOid(p.policyIdentifier))
}

/** An OID in decimal throughout. asn1js writes a number too long for it, as in an OID made from a UUID (`2.25.…`), as
 *  `{0d511b…}`: the hex of its base-128 digits, a byte each. */
const decimalOid = (oid: string) =>
  oid.replace(/\{((?:[0-9a-f]{2})+)\}/gi, (_, digits: string) =>
    (digits.match(/../g) as string[]).reduce((n, digit) => n * BigInt(128) + BigInt(parseInt(digit, 16)), BigInt(0)).toString()
  )

export async function saveCawgCertificate(agentContext: AgentContext, certificate: CawgCertificate) {
  await agentContext.dependencyManager.resolve(GenericRecordsApi).save({
    content: { ...certificate },
    tags: { type: CAWG_CERTIFICATE_RECORD_TYPE, serial: certificate.serial, email: certificate.email },
  })
}

export async function findCawgCertificates(agentContext: AgentContext): Promise<CawgCertificate[]> {
  const records = await agentContext.dependencyManager
    .resolve(GenericRecordsApi)
    .findAllByQuery({ type: CAWG_CERTIFICATE_RECORD_TYPE })
  return records.map((r) => r.content as unknown as CawgCertificate)
}

/** Applies `change` to the stored certificate for the key `didKey`; returns the result, or undefined if there is none. */
export async function updateCawgCertificate(
  agentContext: AgentContext,
  didKey: string,
  change: (certificate: CawgCertificate) => CawgCertificate
): Promise<CawgCertificate | undefined> {
  const api = agentContext.dependencyManager.resolve(GenericRecordsApi)
  const records = await api.findAllByQuery({ type: CAWG_CERTIFICATE_RECORD_TYPE })
  const record = records.find((r) => (r.content as unknown as CawgCertificate).didKey === didKey)
  if (!record) return undefined
  const updated = change(record.content as unknown as CawgCertificate)
  record.content = { ...updated } as unknown as typeof record.content
  await api.update(record)
  return updated
}
