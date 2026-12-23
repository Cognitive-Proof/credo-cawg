import { createHash } from 'node:crypto'

import { encode } from 'cbor-x'

export const box = (type: string, ...content: Uint8Array[]) => {
  const body = Buffer.concat(content)
  const head = Buffer.alloc(8)
  head.writeUInt32BE(body.length + 8)
  head.write(type, 4, 'latin1')
  return Buffer.concat([head, body])
}

/** A CBOR assertion's superbox payload, as c2pa-rs writes it. */
export function assertionPayload(label: string, cbor: Uint8Array, options: { salt?: Uint8Array; uuid?: string } = {}) {
  const uuid = Buffer.from(options.uuid ?? '63626f7200110010800000aa00389b71', 'hex')
  const toggles = Buffer.from([options.salt ? 0x13 : 0x03])
  const salt = options.salt ? [box('c2sh', options.salt)] : []
  return new Uint8Array(
    Buffer.concat([box('jumd', uuid, toggles, Buffer.from(`${label}\0`), ...salt), box('cbor', cbor)])
  )
}

export const sha256 = (bytes: Uint8Array) => new Uint8Array(createHash('sha256').update(bytes).digest())

/** The Sig_structure of an identity assertion that references `hashes`, and the parts to finish the assertion. */
export function identityToSign(hashes: Record<string, Uint8Array>, chain: Uint8Array[], role: string[]) {
  const signerPayload = {
    referenced_assertions: Object.entries(hashes).map(([label, hash]) => ({
      url: `self#jumbf=/c2pa/urn:c2pa:1234/c2pa.assertions/${label}`,
      hash: Buffer.from(hash),
    })),
    sig_type: 'cawg.x509.cose',
    role,
  }
  const protectedHeader = encode(
    new Map<number, unknown>([
      [1, -8],
      [33, chain.map((c) => Buffer.from(c))],
    ])
  )
  const toBeSigned = new Uint8Array(
    encode(['Signature1', protectedHeader, Buffer.alloc(0), encode(signerPayload)])
  )
  const finish = (signature: Uint8Array) =>
    new Uint8Array(
      encode({
        signer_payload: signerPayload,
        signature: Buffer.concat([
          Buffer.from([0xd2]),
          encode([protectedHeader, {}, null, Buffer.from(signature)]),
        ]),
        pad1: Buffer.alloc(16),
      })
    )
  return { toBeSigned, finish }
}
