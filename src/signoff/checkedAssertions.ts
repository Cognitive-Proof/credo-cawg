// Checked assertions (CAWG Sign-off 1.0, `sign-request`): for an assertion announced with `content`, the requester sends
// the bytes that its hashed URI covers, and the wallet checks that they hash to what it is about to sign and say what
// the person was shown. The requester runs the same check before it asks.
import { Hasher } from '@credo-ts/core'

import { sameCbor, type SignerPayloadInfo } from './sigStructure.js'

/** The media type of a checked assertion's attachment in `sign-request`; its id is the label. */
export const CHECKED_ASSERTION_MEDIA_TYPE = 'application/x-jumbf-payload'

const HASHES = { sha256: 'sha-256', sha384: 'sha-384', sha512: 'sha-512' } as const
/** The JUMBF content type of a CBOR assertion. */
const CBOR_UUID = '63626f7200110010800000aa00389b71'

const hex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
const text = (bytes: Uint8Array) => new TextDecoder('utf-8', { fatal: true }).decode(bytes)

/** One JUMBF box at the start of `bytes`, and what follows it. */
function readBox(bytes: Uint8Array): { type: string; content: Uint8Array; rest: Uint8Array } {
  if (bytes.length < 8) throw new Error('the assertion’s bytes end inside a box')
  const size = new DataView(bytes.buffer, bytes.byteOffset).getUint32(0)
  if (size < 8 || size > bytes.length) throw new Error('the assertion’s bytes have a box of the wrong size')
  return { type: text(bytes.subarray(4, 8)), content: bytes.subarray(8, size), rest: bytes.subarray(size) }
}

/** The label and CBOR of an assertion's superbox payload: a `jumd` box (CBOR type, label, at most a salt), then one
 *  `cbor` box and nothing after it. */
export function readCborAssertion(payload: Uint8Array): { label: string; cbor: Uint8Array } {
  const description = readBox(payload)
  if (description.type !== 'jumd') throw new Error('the assertion’s bytes do not start with a description box')
  const d = description.content
  if (d.length < 18 || hex(d.subarray(0, 16)) !== CBOR_UUID) throw new Error('the assertion is not a CBOR assertion')
  const toggles = d[16]
  // Requestable (0x01), label (0x02) and private data (0x10, the salt); an id (0x04) or a signature (0x08) isn't used
  if (!(toggles & 0x02) || toggles & ~0x13) throw new Error('the assertion’s description is not one this wallet reads')
  const end = d.indexOf(0, 17)
  if (end < 0) throw new Error('the assertion’s label does not end')
  const label = text(d.subarray(17, end))
  const after = d.subarray(end + 1)
  if (toggles & 0x10) {
    const salt = readBox(after)
    if (salt.type !== 'c2sh' || salt.rest.length) throw new Error('the assertion’s description holds more than a salt')
  } else if (after.length) {
    throw new Error('the assertion’s description holds more than its label')
  }
  const content = readBox(description.rest)
  if (content.type !== 'cbor' || content.rest.length) throw new Error('the assertion is not one CBOR box')
  return { label, cbor: content.content }
}

/**
 * Decodes the CBOR of a JSON value. Stricter than a general decoder, so that a validator can't read the bytes another
 * way than the wallet did: map keys are text and not repeated, lengths are definite, and tags, byte strings and
 * trailing bytes are refused.
 */
export function decodeJsonCbor(bytes: Uint8Array): unknown {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length)
  let at = 0
  const take = (n: number) => {
    if (n > bytes.length - at) throw new Error('the assertion’s CBOR ends early')
    at += n
    return at - n
  }
  const read = (depth: number): unknown => {
    if (depth > 32) throw new Error('the assertion’s CBOR is nested too deeply')
    const head = bytes[take(1)]
    const [major, info] = [head >> 5, head & 0x1f]
    if (major === 7) {
      if (info === 20 || info === 21) return info === 21
      if (info === 22) return null
      if (info === 26) return view.getFloat32(take(4))
      if (info === 27) return view.getFloat64(take(8))
      throw new Error('the assertion’s CBOR has a value that is not JSON')
    }
    let n = info
    if (info === 24) n = view.getUint8(take(1))
    else if (info === 25) n = view.getUint16(take(2))
    else if (info === 26) n = view.getUint32(take(4))
    else if (info === 27) n = Number(view.getBigUint64(take(8)))
    else if (info > 27) throw new Error('the assertion’s CBOR has an indefinite length')
    if (!Number.isSafeInteger(n)) throw new Error('the assertion’s CBOR has a number too large to compare')
    if (major === 0) return n
    if (major === 1) return -1 - n
    if (major === 3) {
      const start = take(n)
      return text(bytes.subarray(start, start + n))
    }
    if (major === 4) {
      const items: unknown[] = []
      for (let i = 0; i < n; i++) items.push(read(depth + 1))
      return items
    }
    if (major === 5) {
      const map = new Map<string, unknown>()
      for (let i = 0; i < n; i++) {
        const key = read(depth + 1)
        if (typeof key !== 'string') throw new Error('the assertion’s CBOR has a map key that is not text')
        if (map.has(key)) throw new Error(`the assertion’s CBOR repeats the key ${key}`)
        map.set(key, read(depth + 1))
      }
      return map
    }
    throw new Error('the assertion’s CBOR has a value that is not JSON')
  }
  const value = read(0)
  if (at !== bytes.length) throw new Error('the assertion’s CBOR has bytes after its value')
  return value
}

/** Checks that `payload` hashes to the one reference to `label` in the signer_payload. Throws otherwise. */
export function checkReference(info: SignerPayloadInfo, label: string, payload?: Uint8Array): asserts payload {
  if (!payload) throw new Error(`the bytes of ${label} are missing`)
  const reference = info.references.filter((r) => r.label === label)
  if (reference.length !== 1) throw new Error(`${label} is not referenced once`)
  const { alg = 'sha256', hash } = reference[0]
  if (!Object.hasOwn(HASHES, alg)) throw new Error(`${label} is referenced with an unknown hash, ${alg}`)
  if (!hash || !sameCbor(Hasher.hash(payload, HASHES[alg as keyof typeof HASHES]), hash)) {
    throw new Error(`the bytes of ${label} are not what is being signed`)
  }
}

/** Checks one checked assertion: `payload` hashes to the reference to `label` in the signer_payload, is that
 *  assertion, and says `content`. Throws with the reason otherwise. */
export function checkAssertion(info: SignerPayloadInfo, label: string, content: unknown, payload?: Uint8Array) {
  checkReference(info, label, payload)
  const assertion = readCborAssertion(payload)
  if (assertion.label !== label) throw new Error(`the bytes sent for ${label} are ${assertion.label}`)
  if (!sameCbor(decodeJsonCbor(assertion.cbor), content)) throw new Error(`${label} does not say what the request said`)
}
