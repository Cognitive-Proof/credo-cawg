// Whether a certificate or a credential is still good: active, revoked, or unknown. Unknown never authorizes anything.
import { type AgentContext, TypedArrayEncoder, X509Api, X509Certificate } from '@credo-ts/core'
import { Inflate } from 'pako'

import { verifyProofsWith } from './dataIntegrity.js'
import { assertionKeys, didWebResolver, type ResolveDid } from './didWeb.js'
import { DAY_SECONDS, isObject, type JsonObject } from './messages.js'

export type StatusDecision = 'active' | 'revoked' | 'unknown'

/** A `BitstringStatusListEntry`, as far as it matters here. */
export interface StatusEntry {
  statusListCredential: string
  statusListIndex: string
  /** The did:web that may sign the list. */
  statusListIssuer: string
}

/** Where the answers come from. An app can replace any of them, for example in tests. */
export interface Trust {
  resolveDid: ResolveDid
  /** The status of every certificate in a chain (DER, leaf first, root last) but the root. */
  certificateStatus: (chain: Uint8Array[]) => Promise<StatusDecision>
  credentialStatus: (entry: StatusEntry) => Promise<StatusDecision>
}

export type TrustOverrides = Partial<Trust>

export function makeTrust(agentContext: AgentContext, overrides: TrustOverrides = {}): Trust {
  const resolveDid = overrides.resolveDid ?? didWebResolver(agentContext)
  return {
    resolveDid,
    certificateStatus: overrides.certificateStatus ?? ((chain) => certificateStatus(agentContext, chain)),
    credentialStatus: overrides.credentialStatus ?? ((entry) => credentialStatus(agentContext, resolveDid, entry)),
  }
}

/** A CRL older than this says nothing, whatever its `nextUpdate`. */
const MAX_CRL_AGE_MS = DAY_SECONDS * 1000
const ISSUING_DISTRIBUTION_POINT = '2.5.29.28'

/** Reads each certificate's complete, direct CRL. No distribution point, or a list that can't be used, is `unknown`. */
export async function certificateStatus(
  agentContext: AgentContext,
  chain: Uint8Array[],
  now = new Date()
): Promise<StatusDecision> {
  const certificates = chain.map((der) => X509Certificate.fromRawCertificate(der))
  if (certificates.length < 2) return 'unknown'
  const decisions = await Promise.all(
    certificates.slice(0, -1).map((certificate, n) => oneCertificate(agentContext, certificate, certificates[n + 1], now))
  )
  return decisions.find((d) => d === 'revoked') ?? decisions.find((d) => d === 'unknown') ?? 'active'
}

async function oneCertificate(
  agentContext: AgentContext,
  certificate: X509Certificate,
  issuerCertificate: X509Certificate,
  now: Date
): Promise<StatusDecision> {
  const api = agentContext.dependencyManager.resolve(X509Api)
  const points = certificate.crlDistributionPoints.filter((p) => !p.reasons && !p.crlIssuer)
  for (const url of points.flatMap((p) => p.urls)) {
    try {
      // Verifies the CRL's signature, issuer and window
      const crl = await api.fetchCertificateRevocationList({ url, issuerCertificate, verificationDate: now })
      if (now.getTime() - crl.thisUpdate.getTime() >= MAX_CRL_AGE_MS || !crl.nextUpdate || crl.nextUpdate <= now) continue
      const scope = crl.issuingDistributionPoint
      const partial =
        crl.deltaCrlIndicator !== undefined ||
        crl.criticalExtensionIds.some((id) => id !== ISSUING_DISTRIBUTION_POINT) ||
        (scope &&
          (scope.indirectCRL ||
            scope.onlyContainsAttributeCerts ||
            scope.onlySomeReasons ||
            (certificate.isCertificateAuthority ? scope.onlyContainsUserCerts : scope.onlyContainsCACerts)))
      if (partial) continue
      return crl.findRevoked(certificate) ? 'revoked' : 'active'
    } catch {
      // The next URL may do
    }
  }
  return 'unknown'
}

const MAX_LIST_BYTES = 4 * 1024 * 1024
const MAX_BITSTRING_BYTES = 16 * 1024 * 1024

/** Fetches a status list and reads one entry. The list must be signed by the DID that the entry names. */
export async function credentialStatus(
  agentContext: AgentContext,
  resolveDid: ResolveDid,
  entry: StatusEntry,
  now = Date.now()
): Promise<StatusDecision> {
  try {
    if (!entry.statusListCredential.startsWith('https://')) return 'unknown'
    const response = await agentContext.config.fetch(entry.statusListCredential, {
      headers: { accept: 'application/vc, application/json' },
      cache: 'no-store',
      maxResponseBytes: MAX_LIST_BYTES,
    })
    if (!response.ok) return 'unknown'
    const list = (await response.json()) as unknown
    if (!isObject(list)) return 'unknown'
    return await readStatusList(agentContext, resolveDid, list, entry, now)
  } catch {
    return 'unknown'
  }
}

/** The decision a status list credential gives for `entry`; `unknown` when anything about the list doesn't hold. */
export async function readStatusList(
  agentContext: AgentContext,
  resolveDid: ResolveDid,
  list: JsonObject,
  entry: StatusEntry,
  now = Date.now()
): Promise<StatusDecision> {
  try {
    const subject = list.credentialSubject
    if (list.id !== entry.statusListCredential || list.issuer !== entry.statusListIssuer || !isObject(subject)) return 'unknown'
    if (!Array.isArray(list.type) || !list.type.includes('BitstringStatusListCredential')) return 'unknown'
    if (subject.type !== 'BitstringStatusList' || subject.statusPurpose !== 'revocation') return 'unknown'
    // Fresh: inside its window or, when it doesn't say when it ends, made in the last day
    const from = Date.parse(String(list.validFrom ?? ''))
    const until = list.validUntil === undefined ? from + DAY_SECONDS * 1000 : Date.parse(String(list.validUntil))
    if (!(from <= now + 60_000) || !(now < until)) return 'unknown'

    const keys = assertionKeys(await resolveDid(entry.statusListIssuer), entry.statusListIssuer)
    const proofs = await verifyProofsWith(agentContext, list, (method) => keys.find((k) => k.kid === method)?.x)
    if (proofs.length !== 1 || !proofs[0].valid) return 'unknown'

    const bits = decodeBitstring(String(subject.encodedList))
    if (!/^\d{1,15}$/.test(entry.statusListIndex)) return 'unknown'
    const index = Number(entry.statusListIndex)
    const byte = bits[Math.floor(index / 8)]
    if (byte === undefined) return 'unknown'
    return byte & (0x80 >> index % 8) ? 'revoked' : 'active'
  } catch {
    return 'unknown'
  }
}

/** A Bitstring Status List's bits: multibase base64url of GZIP. */
function decodeBitstring(encoded: string): Uint8Array {
  if (!encoded.startsWith('u')) throw new Error('the status list is not base64url')
  const inflate = new Inflate()
  const chunks: Uint8Array[] = []
  let size = 0
  inflate.onData = (chunk) => {
    size += chunk.length
    if (size > MAX_BITSTRING_BYTES) throw new Error('the status list is too large')
    chunks.push(chunk as Uint8Array)
  }
  inflate.push(TypedArrayEncoder.fromBase64Url(encoded.slice(1)), true)
  if (inflate.err) throw new Error('the status list is not GZIP')
  const bits = new Uint8Array(size)
  let at = 0
  for (const chunk of chunks) {
    bits.set(chunk, at)
    at += chunk.length
  }
  return bits
}
