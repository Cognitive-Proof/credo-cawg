// did:web identities: who a requester or a certificate authority is, and who may sign a status list.
import { type AgentContext, DidKey, Kms, WebDidResolver } from '@credo-ts/core'
import type { DidCommV2PlaintextMessage } from '@credo-ts/didcomm'

import { isObject, type JsonObject } from './messages.js'
import { proofKid, verifyProof } from './proof.js'

/** Resolves a DID to its document. Must fetch it again each time: keys are rotated by changing it. */
export type ResolveDid = (did: string) => Promise<JsonObject>

const MAX_DOCUMENT_BYTES = 64 * 1024
/** ASCII only, so an internationalized name can only be in its `xn--` form. */
const HOST = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d{1,5})?$/

/** The host (with any port) and path of a did:web; throws if it isn't one. */
export function parseDidWeb(did: string): { host: string; path: string } {
  const [scheme, method, encodedHost, ...path] = did.split(':')
  if (scheme !== 'did' || method !== 'web' || !encodedHost || /[#?/\s]/.test(did) || path.some((p) => !p)) {
    throw new Error(`${did} is not a did:web`)
  }
  let host: string
  try {
    host = decodeURIComponent(encodedHost).toLowerCase()
  } catch {
    throw new Error(`${did} is not a did:web`)
  }
  if (!HOST.test(host)) throw new Error(`${did} does not name a host`)
  return { host, path: path.map((p) => `/${p}`).join('') }
}

/** How a wallet shows a did:web: its host, with the port and path if it has them. */
export const didWebName = (did: string) => {
  const { host, path } = parseDidWeb(did)
  return `${host}${path}`
}

/** Fetches did:web documents over HTTPS, past Credo's cache. */
export function didWebResolver(agentContext: AgentContext): ResolveDid {
  const resolver = new WebDidResolver({ maxDidDocumentBytes: MAX_DOCUMENT_BYTES })
  return async (did) => {
    parseDidWeb(did)
    const { didDocument, didResolutionMetadata } = await resolver.resolve(agentContext, did, undefined as never, {})
    if (!didDocument) throw new Error(`${did} could not be resolved: ${didResolutionMetadata.message ?? didResolutionMetadata.error}`)
    return didDocument.toJSON() as JsonObject
  }
}

/** The raw Ed25519 public key (base64url) of a verification method, if it has one. */
function methodKey(method: JsonObject): string | undefined {
  const jwk = method.publicKeyJwk
  if (isObject(jwk)) return jwk.kty === 'OKP' && jwk.crv === 'Ed25519' && typeof jwk.x === 'string' ? jwk.x : undefined
  if (typeof method.publicKeyMultibase !== 'string') return undefined
  try {
    const key = DidKey.fromDid(`did:key:${method.publicKeyMultibase}`).publicJwk.toJson() as Kms.KmsJwkPublicOkp
    return key.kty === 'OKP' && key.crv === 'Ed25519' ? key.x : undefined
  } catch {
    return undefined
  }
}

/** The Ed25519 keys a document lists under `assertionMethod`, by reference or embedded. */
export function assertionKeys(document: JsonObject, did: string): { kid: string; x: string }[] {
  if (document.id !== did) throw new Error(`the document of ${did} is for another DID`)
  const absolute = (id: unknown) => (typeof id === 'string' ? (id.startsWith('#') ? `${did}${id}` : id) : '')
  const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : value === undefined ? [] : [value])
  const methods = list(document.verificationMethod).filter(isObject)
  return list(document.assertionMethod).flatMap((entry) => {
    const method = isObject(entry) ? entry : methods.find((m) => absolute(m.id) === absolute(entry))
    const x = method && methodKey(method)
    const kid = absolute(method?.id)
    return x && kid.startsWith(`${did}#`) ? [{ kid, x }] : []
  })
}

/** Checks that the proof `id` on `msg` is by a key that the did:web `did` lists. Throws with the reason otherwise. */
export async function verifyDidWebProof(
  agentContext: AgentContext,
  resolveDid: ResolveDid,
  msg: DidCommV2PlaintextMessage,
  did: string,
  options: { type: string; id: string }
) {
  const { host } = parseDidWeb(did)
  const kid = proofKid(msg, options.id)
  if (!kid) throw new Error(`the message carries no readable \`${options.id}\``)
  if (kid.split('#')[0] !== did) throw new Error(`the \`${options.id}\` is by ${kid}, not by ${did}`)
  const key = assertionKeys(await resolveDid(did), did).find((k) => k.kid === kid)
  if (!key) throw new Error(`${host} does not list ${kid} as one of its keys`)
  if (!(await verifyProof(agentContext, msg, key, options))) throw new Error(`the \`${options.id}\` does not verify`)
}

/** Checks who may sign a status list (common conventions, "Status authority"): a did:web of its own on the requester's
 *  host, with no key in common with the requester's. Returns its keys; throws with the reason otherwise. */
export async function checkStatusAuthority(resolveDid: ResolveDid, requesterDid: string, statusDid: string) {
  const [requester, status] = [parseDidWeb(requesterDid), parseDidWeb(statusDid)]
  if (status.host !== requester.host) throw new Error(`the status DID ${statusDid} is not on ${requester.host}`)
  if (statusDid === requesterDid || !status.path) throw new Error('the status DID must differ from the requester’s and have a path')
  const [requesterDocument, statusDocument] = await Promise.all([resolveDid(requesterDid), resolveDid(statusDid)])
  const requesterKeys = allKeys(requesterDocument)
  const keys = assertionKeys(statusDocument, statusDid)
  if (requesterDocument.id !== requesterDid) throw new Error(`the document of ${requesterDid} is for another DID`)
  if (!keys.length) throw new Error(`${statusDid} lists no key that can sign a status list`)
  if (allKeys(statusDocument).some((x) => requesterKeys.includes(x))) {
    throw new Error('the requester and its status DID share a key')
  }
  return keys
}

/** Every Ed25519 key a document mentions, whatever for. */
function allKeys(document: JsonObject): string[] {
  const relationships = ['verificationMethod', 'assertionMethod', 'authentication', 'capabilityInvocation', 'capabilityDelegation']
  return relationships
    .flatMap((name) => (Array.isArray(document[name]) ? (document[name] as unknown[]) : []))
    .flatMap((method) => (isObject(method) ? [methodKey(method)] : []))
    .filter((x): x is string => Boolean(x))
}
