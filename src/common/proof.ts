// The proof attachments of the CAWG DIDComm protocols (common conventions, draft revision 3): a detached EdDSA JWS over
// a statement of the message's addressing, times, body and other attachments.
import { type AgentContext, DidKey, Hasher, Kms, TypedArrayEncoder } from '@credo-ts/core'
import type { DidCommV2PlaintextMessage } from '@credo-ts/didcomm'

import { jcs, sameJson } from './jcs.js'

/** The draft these statements follow. Proofs of earlier drafts don't verify, and are never accepted instead. */
export const PROTOCOL_REVISION = 3

const utf8 = (text: string) => TypedArrayEncoder.fromUtf8String(text)
const b64url = (bytes: Uint8Array) => TypedArrayEncoder.toBase64Url(bytes)
const digest = (value: unknown) => b64url(Hasher.hash(utf8(jcs(value)), 'sha-256'))

/** Signs bytes with the key being proved: EdDSA (Ed25519). */
export interface ProofSigner {
  /** The key's verification method: `did:key:z6Mk…#z6Mk…`, or the id of a key in a did:web document. */
  kid: string
  sign: (data: Uint8Array) => Promise<Uint8Array>
}

/** The verification method of a did:key: `did:key:M#M`, the only form a proof's `kid` may have. */
export const didKeyMethod = (didKey: string) => `${didKey}#${didKey.slice('did:key:'.length)}`

/** What a proof signs. The attachments in `proofIds` are left out, so two proofs on a message sign the same thing. */
export function proofStatement(msg: DidCommV2PlaintextMessage, statementType: string, proofIds: readonly string[]) {
  if (!msg.from || !msg.to || msg.created_time === undefined || msg.expires_time === undefined) {
    throw new Error('set from, to, created_time and expires_time before adding a proof')
  }
  const attachments: Record<string, string> = {}
  for (const a of msg.attachments ?? []) {
    if (!a.id) throw new Error('an attachment needs an id to be covered by a proof')
    if (!proofIds.includes(a.id)) attachments[a.id] = digest(a.data)
  }
  return {
    type: statementType,
    revision: PROTOCOL_REVISION,
    message: {
      id: msg.id,
      type: msg.type,
      ...(msg.thid === undefined ? {} : { thid: msg.thid }),
      ...(msg.pthid === undefined ? {} : { pthid: msg.pthid }),
      from: msg.from,
      to: msg.to,
      created_time: msg.created_time,
      expires_time: msg.expires_time,
    },
    body_sha256: digest(msg.body ?? {}),
    attachments_sha256: attachments,
  }
}

/** Adds the proof attachment `id` to `msg`, whose addressing, times, body and other attachments must be final. */
export async function attachProof(
  msg: DidCommV2PlaintextMessage,
  signer: ProofSigner,
  options: { type: string; id: string; proofIds?: readonly string[] }
): Promise<DidCommV2PlaintextMessage> {
  const statement = proofStatement(msg, options.type, options.proofIds ?? [options.id])
  const header = b64url(utf8(jcs({ alg: 'EdDSA', kid: signer.kid })))
  const signature = await signer.sign(utf8(`${header}.${b64url(utf8(jcs(statement)))}`))
  return {
    ...msg,
    attachments: [
      ...(msg.attachments ?? []).filter((a) => a.id !== options.id),
      {
        id: options.id,
        media_type: 'application/json',
        data: { json: statement, jws: `${header}..${b64url(signature)}` },
      },
    ],
  }
}

/** The Ed25519 public JWK of a did:key or one of its verification methods; throws for anything else. */
export function ed25519Jwk(didOrKid: string): Kms.KmsJwkPublicOkp & { crv: 'Ed25519' } {
  const did = didOrKid.split('#')[0]
  if (!did.startsWith('did:key:')) throw new Error(`${didOrKid} is not a did:key`)
  const jwk = DidKey.fromDid(did).publicJwk.toJson() as Kms.KmsJwkPublicOkp
  if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519') throw new Error(`${didOrKid} is not an Ed25519 did:key`)
  return { kty: 'OKP', crv: 'Ed25519', x: jwk.x }
}

/** Verifies an Ed25519 signature by the raw public key `x` (base64url). */
export async function verifyWithKey(agentContext: AgentContext, x: string, data: Uint8Array, signature: Uint8Array) {
  try {
    const result = await agentContext.dependencyManager
      .resolve(Kms.KeyManagementApi)
      .verify({ key: { publicJwk: { kty: 'OKP', crv: 'Ed25519', x } }, algorithm: 'EdDSA', data, signature })
    return result.verified
  } catch {
    return false
  }
}

/** The `kid` of the proof `id` on `msg`. Unverified: use it only to look the key up. */
export function proofKid(msg: DidCommV2PlaintextMessage, id: string): string | undefined {
  return readProof(msg, id)?.kid
}

function readProof(msg: DidCommV2PlaintextMessage, id: string) {
  const found = (msg.attachments ?? []).filter((a) => a.id === id)
  const data = found[0]?.data as { json?: unknown; jws?: unknown } | undefined
  if (found.length !== 1 || typeof data?.jws !== 'string') return undefined
  const [header, payload, signature, ...more] = data.jws.split('.')
  if (!header || payload !== '' || !signature || more.length) return undefined
  try {
    const parsed = JSON.parse(TypedArrayEncoder.toUtf8String(TypedArrayEncoder.fromBase64Url(header))) as {
      alg?: unknown
      kid?: unknown
      crit?: unknown
    }
    if (parsed.alg !== 'EdDSA' || typeof parsed.kid !== 'string' || parsed.crit !== undefined) return undefined
    return { statement: data.json, header, kid: parsed.kid, signature: TypedArrayEncoder.fromBase64Url(signature) }
  } catch {
    return undefined
  }
}

/** Verifies the proof `id` on a message, given as it was sent, by the key `x` whose verification method is `kid`. The
 *  statement is made again from the message, and the one attached must equal it. */
export async function verifyProof(
  agentContext: AgentContext,
  msg: DidCommV2PlaintextMessage,
  key: { kid: string; x: string },
  options: { type: string; id: string; proofIds?: readonly string[] }
): Promise<boolean> {
  const proof = readProof(msg, options.id)
  if (!proof || proof.kid !== key.kid) return false
  try {
    const statement = proofStatement(msg, options.type, options.proofIds ?? [options.id])
    if (!sameJson(statement, proof.statement)) return false
    const input = utf8(`${proof.header}.${b64url(utf8(jcs(statement)))}`)
    return await verifyWithKey(agentContext, key.x, input, proof.signature)
  } catch {
    return false
  }
}
