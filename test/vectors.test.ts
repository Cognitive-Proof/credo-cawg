// The offline exchange vectors of the CAWG DIDComm protocols, draft revision 3 (did-com-o-tron/docs/protocols:
// revision-3-vectors and revision-3-fixture.json), through this package's own checks.
import { type Agent, TypedArrayEncoder, X509Certificate } from '@credo-ts/core'
import type { DidCommConnectionRecord, DidCommV2PlaintextMessage } from '@credo-ts/didcomm'
import { createPublicKey, verify as verifyEd25519 } from 'node:crypto'
import { readFileSync } from 'node:fs'

import {
  addProof,
  type CawgCertificate,
  CawgSignoff,
  CawgSignoffModule,
  certificateFingerprint,
  certificateStatus,
  checkGrantedDelegation,
  checkIssueBody,
  checkRequest,
  checkRequestMessage,
  type DidKeySigner,
  didKeyMethod,
  ed25519Jwk,
  issueZcap,
  type JsonObject,
  keyFingerprint,
  pemCertificates,
  privateTermsDigest,
  PROOF_STATEMENT_TYPE,
  readRequest,
  ReceivedMessage,
  SIGNOFF_PROOF_TYPE,
  SignoffProblem,
  type SignoffRequest,
  type Trust,
  verifyDidWebProof,
  verifyProof,
  verifyProofs,
} from '../src/index.js'
import { makeAgent, mockFetch } from './agents.js'

type Message = DidCommV2PlaintextMessage & { body: JsonObject }
interface Vector extends JsonObject {
  messages: Message[]
}
const load = <T = Vector>(name: string) =>
  JSON.parse(readFileSync(new URL(`./vectors/${name}.json`, import.meta.url), 'utf8')) as T
const byId = (vector: Vector, id: string) => new ReceivedMessage(vector.messages.find((m) => m.id === id) as Message)

const world = load<Record<string, never> & { now: number; [name: string]: unknown }>('trust')
const der = (name: string) => new Uint8Array(Buffer.from(world[name] as string, 'base64'))
const documents = Object.fromEntries(
  ['requester', 'status_authority', 'ca'].map((name) => [(world[name] as { id: string }).id, world[name] as JsonObject])
)
const trust: Trust = {
  resolveDid: async (did) => {
    if (!documents[did]) throw new Error(`no ${did}`)
    return documents[did]
  },
  certificateStatus: async () => 'active',
  credentialStatus: async () => 'active',
}
const rootFingerprint = certificateFingerprint(der('root'))

const module = new CawgSignoffModule({ trust })
let agent: Agent
beforeAll(async () => {
  vi.useFakeTimers({ toFake: ['Date'], now: world.now * 1000 })
  agent = makeAgent({ signoff: module })
  await agent.initialize()
})
afterAll(async () => {
  await agent?.shutdown()
  vi.useRealTimers()
})

/** The chain the wallet answers with in a vector, and who that makes it. */
function answerer(answer: ReceivedMessage) {
  const chain = answer.json<string[]>('x5c')!.map((c) => new Uint8Array(Buffer.from(c, 'base64')))
  const leaf = X509Certificate.fromRawCertificate(chain[0])
  const emails = leaf.subjectAlternativeNames.filter((n) => n.type === 'email').map((n) => n.value)
  return { chain, emails, didKey: answer.text('signer_key')!, rootFingerprint }
}

/** What the app says it can show. */
const ACCEPT = ['identify', 'cosign', 'zcap'] as const

/** Each request this package takes: its file, its id and the id of the wallet's answer, unless that shows an identity card. */
const REQUESTS = [
  ['direct-preview', 'direct-preview', 'direct-preview-consent'],
  ['direct-asset', 'direct-asset', 'direct-asset-consent'],
  ['direct-all', 'direct-all', 'direct-all-consent'],
  ['direct-consent', 'direct-consent', 'direct-consent-consent'],
  ['delegated', 'delegated', 'delegated-consent'],
  ['remote', 'remote', 'remote-grant'],
  ['remote', 'accept', 'accept-acceptance'],
  ['identify', 'identify', undefined],
  ['cosign-issuer', 'cosign-issuer', 'cosign-issuer-consent'],
  ['cosign-participant', 'cosign-participant', undefined],
  ['zcap-public', 'zcap-public', 'zcap-public-grant'],
  ['zcap-pseudonymous', 'zcap-pseudonymous', 'zcap-pseudonymous-grant'],
] as const

describe('each request', () => {
  const check = async (message: ReceivedMessage, self: ReturnType<typeof answerer>) => {
    await checkRequestMessage(agent.context, message, trust, Date.now(), ACCEPT)
    await checkRequest(agent.context, readRequest(message), self, { invitationId: `${message.id}-invitation`, trust })
  }

  test.each(REQUESTS)('%s: %s passes, and the answer’s proof verifies', async (file, id, answerId) => {
    const vector = load(file)
    const answer = answerId && byId(vector, answerId)
    const self = answerer(answer ?? byId(load('direct-all'), 'direct-all-consent'))
    await expect(check(byId(vector, id), self)).resolves.toBeUndefined()
    if (!answer) return
    const key = { kid: didKeyMethod(self.didKey), x: ed25519Jwk(self.didKey).x }
    const proofIds = id === 'zcap-pseudonymous' ? ['proof', 'principal-proof'] : ['proof']
    const proof = { type: SIGNOFF_PROOF_TYPE, id: 'proof', proofIds }
    await expect(verifyProof(agent.context, answer.plaintext, key, proof)).resolves.toBe(true)
  })

  test.each(REQUESTS)('%s: %s is refused once anything the proof covers changes', async (file, id) => {
    const original = byId(load(file), id).plaintext as Message
    const changes: Partial<Message>[] = [
      { id: 'another' },
      { from: 'did:peer:2.mallory' },
      { to: ['did:peer:2.mallory'] },
      { pthid: 'another-invitation' },
      { thid: 'a-thread' },
      { expires_time: (original.expires_time as number) - 1 },
      { created_time: (original.created_time as number) + 1 },
      { body: { ...original.body, purpose: 'Something else' } },
      { attachments: [...original.attachments!, { id: 'extra', data: { json: {} } }] },
    ]
    for (const change of changes) {
      const message = new ReceivedMessage({ ...original, ...change })
      await expect(checkRequestMessage(agent.context, message, trust)).rejects.toMatchObject({
        code: SignoffProblem.requesterUnverified,
      })
    }
  })

  test('is refused when the requester no longer lists the key', async () => {
    const rotated = { ...documents['did:web:example.org'], assertionMethod: [] }
    await expect(
      checkRequestMessage(agent.context, byId(load('direct-all'), 'direct-all'), { resolveDid: async () => rotated })
    ).rejects.toMatchObject({ code: SignoffProblem.requesterUnverified })
  })

  test('is refused before and after its time', async () => {
    const message = byId(load('direct-all'), 'direct-all')
    const at = (seconds: number) => checkRequestMessage(agent.context, message, trust, seconds * 1000)
    await expect(at(1_800_000_299)).resolves.toBeUndefined()
    await expect(at(1_800_000_300)).rejects.toMatchObject({ kind: 'expired' })
    await expect(at(1_799_999_939)).rejects.toMatchObject({ kind: 'malformed' })
  })

  test.each(['identify', 'cosign-issuer', 'zcap-public'])('%s is refused as unsupported unless the app can show it', async (file) => {
    await expect(checkRequestMessage(agent.context, byId(load(file), file), trust)).rejects.toMatchObject({
      code: SignoffProblem.unsupportedMode,
    })
  })
})

describe('the wallet’s side of an exchange', () => {
  /** Runs CawgSignoff against the requester's messages in a vector, with a signer that has the vector's signature. */
  async function run(name: string, change = (m: Message): Message[] => [m]) {
    const vector = load(name)
    const signature = Buffer.from(byId(vector, `${name}-signature`).text('signature')!, 'base64url')
    const self = answerer(byId(vector, `${name}-consent`))
    const request = readRequest(byId(vector, name)) as SignoffRequest
    const pem = self.chain
      .map((c) => `-----BEGIN CERTIFICATE-----\n${Buffer.from(c).toString('base64')}\n-----END CERTIFICATE-----\n`)
      .join('')
    const certificate = { ...self, email: self.emails[0], chainPem: pem, keyId: 'none' } as unknown as CawgCertificate
    const connection = { id: `connection-${name}` } as DidCommConnectionRecord
    const signoff = Reflect.construct(CawgSignoff, [agent.context, connection, request, certificate]) as CawgSignoff
    Object.defineProperty(signoff, 'signer', {
      value: { didKey: self.didKey, kid: didKeyMethod(self.didKey), sign: async () => new Uint8Array(signature) },
    })
    const inbound = vector.messages.filter((m) => /(sign-request|ack)$/.test(m.type)).flatMap(change)
    const sent: Message[] = []
    const send = vi.spyOn(module, 'send').mockImplementation(async (_, __, message, finish) => {
      const addressed = { created_time: world.now, id: `sent-${sent.length}`, from: 'did:peer:2.w', to: ['did:peer:2.s'], ...message }
      sent.push((finish ? await finish(addressed) : addressed) as Message)
      return addressed
    })
    const next = vi.spyOn(module, 'next').mockImplementation(async () => {
      const message = inbound.shift()
      if (!message) throw new Error('no more messages')
      return { kind: message.type.endsWith('ack') ? 'ack' : 'sign-request', message: new ReceivedMessage(message) }
    })
    const outcome = await signoff.approve().then(
      (value) => value as unknown,
      (error: unknown) => error
    )
    send.mockRestore()
    next.mockRestore()
    return { vector, sent, outcome }
  }

  test.each(['direct-preview', 'direct-asset', 'direct-all', 'delegated'])('%s: signs, and the ack is confirmed', async (name) => {
    const { vector, sent, outcome } = await run(name)
    const ack = byId(vector, `${name}-ack`)
    expect(outcome).toMatchObject({ status: 'signed', manifestLabel: ack.text('manifest_label') })
    expect(sent.map((m) => m.type.split('/').at(-1))).toEqual(['consent', 'signature'])
    expect(sent[0].body).toEqual(byId(vector, `${name}-consent`).body)
    expect(sent[1].body).toEqual(byId(vector, `${name}-signature`).body)
    if (name === 'delegated') {
      const relayed = new ReceivedMessage(sent[0]).json('delegation')
      expect(relayed).toEqual(byId(vector, 'delegated-consent').json('delegation'))
    }
  })

  test('a repeated sign-request gets the same answer; a different one is refused', async () => {
    const twice = await run('direct-all', (m) => (m.type.endsWith('sign-request') ? [m, m] : [m]))
    expect(twice.outcome).toMatchObject({ status: 'signed' })
    expect(twice.sent[2]).toEqual(twice.sent[1])
    const other = await run('direct-all', (m) => (m.type.endsWith('sign-request') ? [m, { ...m, id: 'second' }] : [m]))
    expect(other.outcome).toMatchObject({ code: SignoffProblem.payloadMismatch, refused: true })
  })

  test('evidence that is not what is signed, or not asked for, is refused', async () => {
    const tampered = await run('direct-all', (m) => [
      {
        ...m,
        attachments: m.attachments?.map((a) => (a.id === 'c2pa.actions.v2' ? { ...a, data: { base64: 'AAAA' } } : a)),
      },
    ])
    expect(tampered.outcome).toMatchObject({ code: SignoffProblem.assertionMismatch, refused: true })
    const extra = await run('direct-preview', (m) => [
      { ...m, attachments: [...(m.attachments ?? []), { id: 'c2pa.metadata', data: { base64: 'AAAA' } }] },
    ])
    expect(extra.outcome).toMatchObject({ code: SignoffProblem.payloadMismatch, refused: true })
  })
})

/** A signer that has a signature already, and says whether it is one for what it is asked to sign. */
function signedBefore(didKey: string, proofValue: string): DidKeySigner {
  const signature = TypedArrayEncoder.fromBase58(proofValue.slice(1))
  const key = createPublicKey({ key: { ...ed25519Jwk(didKey) } as never, format: 'jwk' })
  const sign = async (data: Uint8Array) => {
    if (!verifyEd25519(null, data, key, signature)) throw new Error('these are not the bytes that were signed')
    return new Uint8Array(signature)
  }
  return { didKey, kid: didKeyMethod(didKey), sign }
}

test.each(['zcap-public', 'zcap-pseudonymous'])('%s: the capability is the same, to the byte', async (name) => {
  const vector = load(name)
  const { zcap } = readRequest(byId(vector, name))
  const grant = byId(vector, `${name}-grant`)
  const expected = grant.json<JsonObject & { id: string; proof: { created: string; proofValue: string } }>('delegation')!
  const principal = signedBefore(grant.text('principal_key')!, expected.proof.proofValue)
  const { id, proof } = expected
  await expect(issueZcap(zcap!, principal, { id, created: proof.created })).resolves.toEqual(expected)
  const other = { ...zcap!, delegate_name: 'Somebody else' }
  await expect(issueZcap(other, principal, { id, created: proof.created })).rejects.toThrow('not the bytes')
})

test.each([
  ['cosign-issuer', 0],
  ['cosign-participant', 1],
])('%s: the credential gets the same proof, to the byte', async (name, index) => {
  const vector = load(name)
  const [credential] = readRequest(byId(vector, name)).credentials!
  const expected = byId(vector, `${name}-consent`).json<JsonObject & { proof: JsonObject[] }>('credential-0')!
  const { created, proofValue, signerIdentity } = expected.proof[index] as Record<string, never>
  const signer = signedBefore(byId(vector, `${name}-consent`).text('signer_key')!, proofValue)
  const signed = await addProof(credential, signer, created, signerIdentity ? { signerIdentity } : {})
  expect(signed).toEqual(expected)
  expect((await verifyProofs(agent.context, signed)).map((p) => p.valid)).toEqual(expected.proof.map(() => true))
})

test('renewal: both keys sign the response, over the same statement', async () => {
  const response = byId(load('renewal'), 'renewal-response')
  const proofIds = ['proof', 'prior-proof']
  const verify = (did: string, id: string, message = response.plaintext) =>
    verifyProof(agent.context, message, { kid: didKeyMethod(did), x: ed25519Jwk(did).x }, { type: PROOF_STATEMENT_TYPE, id, proofIds })
  const newKey = byId(load('renewal'), 'renewal').text('key')!
  const oldKey = load<{ stored: { authorized_key: string } }>('cert-revoke').stored.authorized_key
  await expect(verify(newKey, 'proof')).resolves.toBe(true)
  await expect(verify(oldKey, 'prior-proof')).resolves.toBe(true)
  await expect(verify(newKey, 'prior-proof')).resolves.toBe(false)
})

test.each([
  ['cert-revoke', PROOF_STATEMENT_TYPE],
  ['withdraw', SIGNOFF_PROOF_TYPE],
])('%s is signed by the key it is for', async (name, type) => {
  const { stored, ...vector } = load<Vector & { stored: { authorized_key: string } }>(name)
  const did = stored.authorized_key
  const key = { kid: didKeyMethod(did), x: ed25519Jwk(did).x }
  await expect(verifyProof(agent.context, byId(vector as Vector, name).plaintext, key, { type, id: 'proof' })).resolves.toBe(true)
})

test('remote: the acks carry the grant with the agent’s proof added, and nothing else will do', async () => {
  const vector = load('remote')
  const issued = byId(vector, 'remote-grant').json<JsonObject>('delegation')!
  for (const id of ['accept-ack', 'remote-ack']) {
    const granted = byId(vector, id).json<JsonObject>('delegation')!
    await expect(checkGrantedDelegation(agent.context, granted, issued)).resolves.toBeUndefined()
    await expect(checkGrantedDelegation(agent.context, { ...granted, id: 'urn:uuid:x' }, issued)).rejects.toThrow()
  }
  await expect(checkGrantedDelegation(agent.context, issued, issued)).rejects.toThrow('one proof by the agent')
})

test('the requester’s revocation is signed by a key its did:web lists', async () => {
  const { document, plaintext } = load<{ document: JsonObject; plaintext: Message }>('requester-revoke')
  const verify = (message: Message, listed = document) =>
    verifyDidWebProof(agent.context, async () => listed, message, 'did:web:example.org', {
      type: SIGNOFF_PROOF_TYPE,
      id: 'proof',
    })
  await expect(verify(plaintext)).resolves.toBeUndefined()
  await expect(verify({ ...plaintext, body: { ...plaintext.body, request_id: 'x' } })).rejects.toThrow('does not verify')
  await expect(verify(plaintext, documents['did:web:example.org'])).rejects.toThrow('does not list')
})

test('email-code: the CA’s proof, the fingerprint and the certificate', async () => {
  const vector = load<Vector & { email: { fingerprint: string } }>('email-code')
  const challenge = byId(vector, 'email-code-challenge').plaintext as Message
  const verify = (message: Message, did = 'did:web:ca.example') =>
    verifyDidWebProof(agent.context, trust.resolveDid, message, did, { type: PROOF_STATEMENT_TYPE, id: 'ca-proof' })
  await expect(verify(challenge)).resolves.toBeUndefined()
  await expect(verify({ ...challenge, body: { ...challenge.body, nonce: 'x' } })).rejects.toThrow('does not verify')
  await expect(verify(challenge, 'did:web:example.org')).rejects.toThrow('not by did:web:example.org')

  const didKey = byId(vector, 'email-code').text('key')!
  expect(keyFingerprint(didKey)).toBe(vector.email.fingerprint)
  const proof = { type: PROOF_STATEMENT_TYPE, id: 'proof' }
  const key = { kid: didKeyMethod(didKey), x: ed25519Jwk(didKey).x }
  await expect(verifyProof(agent.context, byId(vector, 'email-code-response').plaintext, key, proof)).resolves.toBe(true)

  const issue = byId(vector, 'email-code-issue')
  const [leaf] = pemCertificates(Buffer.from(issue.bytes('chain')!).toString())
  expect(() => checkIssueBody(leaf, issue.body)).not.toThrow()
  expect(() => checkIssueBody(leaf, { ...issue.body, serial: '11' })).toThrow('serial')
  expect(() => checkIssueBody(leaf, { ...issue.body, not_after: '2027-01-26T08:00:00Z' })).toThrow('ends')
})

test('agreement: the digest of the salt and the agreement', () => {
  const { salt, agreement, privateTermsDigest: terms } = load<{
    salt: string
    agreement: unknown
    privateTermsDigest: { digest: string }
  }>('agreement')
  expect(privateTermsDigest(salt, agreement)).toBe(terms.digest)
})

describe('certificate status, from the CRLs', () => {
  const decide = async (body: Uint8Array | undefined, now = world.now) => {
    // The vectors' certificate names no CRL: without one, nobody can tell
    const points = vi
      .spyOn(X509Certificate.prototype, 'crlDistributionPoints', 'get')
      .mockReturnValue([{ urls: ['https://ca.example/crl'] }] as never)
    const fetch = mockFetch(agent, async () => new Response((body ?? '') as never, { status: body ? 200 : 404 }))
    try {
      return await certificateStatus(agent.context, [der('wallet_leaf'), der('root')], new Date(now * 1000))
    } finally {
      fetch.mockRestore()
      points.mockRestore()
    }
  }

  test('current, revoked, missing, stale, future and tampered lists', async () => {
    await expect(certificateStatus(agent.context, [der('wallet_leaf'), der('root')])).resolves.toBe('unknown')
    await expect(decide(der('active_crl'))).resolves.toBe('active')
    await expect(decide(der('revoked_crl'))).resolves.toBe('revoked')
    await expect(decide(undefined)).resolves.toBe('unknown')
    await expect(decide(der('active_crl'), world.now + 40 * 86_400)).resolves.toBe('unknown')
    await expect(decide(der('active_crl'), world.now - 40 * 86_400)).resolves.toBe('unknown')
    const tampered = der('active_crl')
    tampered[tampered.length - 1] ^= 1
    await expect(decide(tampered)).resolves.toBe('unknown')
  })
})
