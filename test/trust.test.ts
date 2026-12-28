// Status lists and did:web documents, as they come over HTTPS.
import type { Agent } from '@credo-ts/core'
import { gzipSync } from 'node:zlib'

import { addProof, type JsonObject, makeTrust, type ProofSigner } from '../src/index.js'
import { DAY, makeAgent, makeDidWeb, mockFetch } from './agents.js'

const status = makeDidWeb('did:web:requester.example:status')
const URL_ = 'https://requester.example/status/1'
const entry = (statusListIndex: string) => ({ statusListCredential: URL_, statusListIndex, statusListIssuer: status.did })

let agent: Agent
beforeAll(async () => {
  agent = makeAgent({})
  await agent.initialize()
})
afterAll(() => agent?.shutdown())

const encoded = (bits: Uint8Array) => `u${gzipSync(bits).toString('base64url')}`
const bits = new Uint8Array(16 * 1024)
bits[1] = 0b0100_0000 // entry 9

const makeList = (change: JsonObject = {}, signer: ProofSigner = status.signer, subject: JsonObject = {}) =>
  addProof(
    {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential', 'BitstringStatusListCredential'],
      id: URL_,
      issuer: status.did,
      validFrom: new Date().toISOString(),
      credentialSubject: { type: 'BitstringStatusList', statusPurpose: 'revocation', encodedList: encoded(bits), ...subject },
      ...change,
    },
    signer as never
  )

async function decide(list: JsonObject | undefined, index = '8') {
  const served: Record<string, unknown> = {
    [URL_]: list,
    'https://requester.example/status/did.json': status.document,
  }
  const fetched: string[] = []
  const mock = mockFetch(agent, async (url) => {
    fetched.push(url)
    return served[url] ? Response.json(served[url]) : new Response('', { status: 404 })
  })
  try {
    return { decision: await makeTrust(agent.context).credentialStatus(entry(index)), fetched }
  } finally {
    mock.mockRestore()
  }
}

test('a current list, signed by its did:web, says active or revoked', async () => {
  const list = await makeList()
  const { decision, fetched } = await decide(list)
  expect(decision).toBe('active')
  expect(fetched).toEqual([URL_, 'https://requester.example/status/did.json'])
  expect((await decide(list, '9')).decision).toBe('revoked')
  expect((await decide(list, '10')).decision).toBe('active')
})

test('anything else about the list says nothing', async () => {
  const ago = (days: number) => new Date(Date.now() - days * DAY).toISOString()
  const list = await makeList()
  const unknown: [string, JsonObject | undefined][] = [
    ['missing', undefined],
    ['by another key', await makeList({}, makeDidWeb(status.did).signer)],
    ['by another issuer', await makeList({ issuer: 'did:web:requester.example' })],
    ['for another URL', await makeList({ id: `${URL_}0` })],
    ['too old', await makeList({ validFrom: ago(2) })],
    ['ended', await makeList({ validFrom: ago(2), validUntil: ago(1) })],
    ['not yet valid', await makeList({ validFrom: ago(-1) })],
    ['for suspension', await makeList({}, status.signer, { statusPurpose: 'suspension' })],
    ['not GZIP', await makeList({}, status.signer, { encodedList: 'uAAAA' })],
    ['changed', { ...list, validFrom: ago(0.5) }],
    ['unsigned', { ...list, proof: undefined }],
  ]
  for (const [what, value] of unknown) expect([what, (await decide(value)).decision]).toEqual([what, 'unknown'])
  expect((await decide(list, String(bits.length * 8))).decision).toBe('unknown')
  expect((await decide(list, '-1')).decision).toBe('unknown')
})

test('a did:web document is fetched each time, so a removed key stops working at once', async () => {
  let count = 0
  const mock = mockFetch(agent, async () => {
    count += 1
    return Response.json(status.document)
  })
  const { resolveDid } = makeTrust(agent.context)
  await resolveDid(status.did)
  await expect(resolveDid(status.did)).resolves.toMatchObject({ id: status.did })
  expect(count).toBe(2)
  mock.mockRestore()
})
