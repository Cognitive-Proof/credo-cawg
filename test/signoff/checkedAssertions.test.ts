import { encode } from 'cbor-x'

import { checkAssertion, decodeJsonCbor, decodeSigStructure, readCborAssertion } from '../../src/signoff/index.js'
import { assertionPayload, box, identityToSign, sha256 } from '../jumbf.js'

const LABEL = 'cawg.registry'
const content = { registries: [{ url: 'https://film-registry.example/f/arqwmiAVdD' }] }
const cbor = new Uint8Array(encode(content))
const salt = new Uint8Array(16).fill(7)
const info = (hashes: Record<string, Uint8Array>) =>
  decodeSigStructure(identityToSign(hashes, [new Uint8Array([1])], []).toBeSigned)

describe('checkAssertion', () => {
  const payload = assertionPayload(LABEL, cbor, { salt })
  const signed = info({ [LABEL]: sha256(payload), 'c2pa.hash.bmff.v3': new Uint8Array(32) })

  test('passes the bytes that are signed and say what was announced, salted or not', () => {
    expect(() => checkAssertion(signed, LABEL, content, payload)).not.toThrow()
    const unsalted = assertionPayload(LABEL, cbor)
    expect(() => checkAssertion(info({ [LABEL]: sha256(unsalted) }), LABEL, content, unsalted)).not.toThrow()
  })

  test('refuses missing bytes, other bytes, and an assertion that is not referenced', () => {
    expect(() => checkAssertion(signed, LABEL, content)).toThrow('missing')
    const other = assertionPayload(LABEL, cbor, { salt: new Uint8Array(16).fill(8) })
    expect(() => checkAssertion(signed, LABEL, content, other)).toThrow('not what is being signed')
    expect(() => checkAssertion(info({ 'c2pa.hash.data': new Uint8Array(32) }), LABEL, content, payload)).toThrow(
      'not referenced once'
    )
  })

  test('refuses bytes that are signed but say something else', () => {
    const elsewhere = { registries: [{ url: 'https://film-registry.example/f/another' }] }
    const lie = assertionPayload(LABEL, new Uint8Array(encode(elsewhere)), { salt })
    expect(() => checkAssertion(info({ [LABEL]: sha256(lie) }), LABEL, content, lie)).toThrow('does not say')
    const extra = { ...content, note: 'more' }
    const more = assertionPayload(LABEL, new Uint8Array(encode(extra)), { salt })
    expect(() => checkAssertion(info({ [LABEL]: sha256(more) }), LABEL, content, more)).toThrow('does not say')
  })

  test('refuses another assertion’s bytes under this label', () => {
    const wrong = assertionPayload('cawg.other', cbor, { salt })
    expect(() => checkAssertion(info({ [LABEL]: sha256(wrong) }), LABEL, content, wrong)).toThrow('are cawg.other')
  })
})

describe('readCborAssertion', () => {
  const ok = assertionPayload(LABEL, cbor)
  test.each([
    ['not CBOR', assertionPayload(LABEL, cbor, { uuid: '6a736f6e00110010800000aa00389b71' }), 'not a CBOR assertion'],
    ['a second box', new Uint8Array([...ok, ...box('cbor', cbor)]), 'not one CBOR box'],
    ['cut short', ok.subarray(0, ok.length - 1), 'wrong size'],
    ['empty', new Uint8Array(), 'end inside a box'],
  ])('refuses %s', (_, bytes, reason) => {
    expect(() => readCborAssertion(bytes)).toThrow(reason)
  })
})

describe('decodeJsonCbor', () => {
  const bytes = (hex: string) => new Uint8Array(Buffer.from(hex, 'hex'))
  test('reads JSON values', () => {
    const value = { a: [1, -5, 70000, 1.5, true, null, 'é'], b: {} }
    const map = decodeJsonCbor(new Uint8Array(encode(value))) as Map<string, unknown>
    expect(map.get('a')).toEqual(value.a)
  })
  test.each([
    ['a repeated key', 'a2616101616102', 'repeats the key a'],
    ['an indefinite length', '9f01ff', 'indefinite length'],
    ['a byte string', '4101', 'not JSON'],
    ['a tag', 'c001', 'not JSON'],
    ['trailing bytes', '0101', 'after its value'],
    ['a length past the end', '7affffffff', 'ends early'],
    ['deep nesting', `${'81'.repeat(100)}01`, 'too deeply'],
  ])('refuses %s', (_, hex, reason) => {
    expect(() => decodeJsonCbor(bytes(hex))).toThrow(reason)
  })
})
