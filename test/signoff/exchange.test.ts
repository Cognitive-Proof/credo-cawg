// Whole `direct` exchanges between this package's requester and its wallet: two Credo agents over a WebSocket.
import type { Agent, X509Certificate } from '@credo-ts/core'
import { DidCommV2EnvelopeService, type DidCommV2PlaintextMessage } from '@credo-ts/didcomm'
import { encode } from 'cbor-x'
import { generateKeyPairSync, sign as nodeSign, verify as nodeVerify } from 'node:crypto'
import { WebSocketServer } from 'ws'

import {
  CawgSignoff,
  CawgSignoffModule,
  CawgSignoffRequester,
  CawgSignoffRequesterModule,
  checkSignerChain,
  jcs,
  proofStatement,
  SignoffDeclined,
  SignoffProblem,
  type SignoffRequesterOptions,
  SignoffWalletProblem,
  type StatusDecision,
  type TrustOverrides,
} from '../../src/index.js'
import { ed25519, makeAgent, makeCa } from '../agents.js'
import { assertionPayload, identityToSign, sha256 } from '../jumbf.js'

const REGISTRY = 'cawg.registry'
const content = { registries: [{ url: 'https://film-registry.example/f/arqwmiAVdD' }] }
const email = 'participant@example.com'

const REQUESTER = 'did:web:film-registry.example'
const requesterKeys = generateKeyPairSync('ed25519')
const requesterKey = {
  kid: `${REQUESTER}#key-1`,
  sign: async (data: Uint8Array) => new Uint8Array(nodeSign(null, data, requesterKeys.privateKey)),
}
/** What the test certificates' CRLs would say, if they had any. */
let certificateStatus: StatusDecision = 'active'
const trust: TrustOverrides = {
  resolveDid: async (did) => ({
    id: did,
    assertionMethod: [
      {
        id: `${did}#key-1`,
        type: 'JsonWebKey2020',
        controller: did,
        publicKeyJwk: requesterKeys.publicKey.export({ format: 'jwk' }),
      },
    ],
  }),
  certificateStatus: async () => certificateStatus,
}

/** The requests as they came out of their envelopes. */
const sentRequests: DidCommV2PlaintextMessage[] = []
let requester: Agent
let wallet: Agent
let server: WebSocketServer
let root: Uint8Array
let otherRoot: Uint8Array
let issue: (days?: number, usage?: string) => Promise<X509Certificate>

beforeAll(async () => {
  server = new WebSocketServer({ port: 0 })
  requester = makeAgent({ signoff: new CawgSignoffRequesterModule({ trust }) }, server)
  wallet = makeAgent({ signoff: new CawgSignoffModule({ trust }) })
  await requester.initialize()
  const envelopes = wallet.context.dependencyManager.resolve(DidCommV2EnvelopeService)
  const unpack = envelopes.unpack.bind(envelopes)
  envelopes.unpack = async (...args) => {
    const result = await unpack(...args)
    if (result.plaintext.type.endsWith('/request')) sentRequests.push(JSON.parse(JSON.stringify(result.plaintext)))
    return result
  }
  await wallet.initialize()

  const ca = await makeCa(wallet)
  root = ca.root.rawCertificate
  otherRoot = (await makeCa(wallet, 'Another Root')).root.rawCertificate
  await ca.certify(wallet, email)
  const key = await ed25519(wallet)
  issue = (days = 30, usage = '1.3.6.1.5.5.7.3.36') => ca.issue(key.jwk, email, { days, usages: [usage] })
})

afterAll(async () => {
  await wallet?.shutdown()
  await requester?.shutdown()
})

const ask = (extra: Partial<SignoffRequesterOptions> = {}) =>
  CawgSignoffRequester.create(requester.context, {
    label: 'Film Registry',
    goal: 'Sign a video',
    domain: 'https://film-registry.example/sign-off',
    purpose: 'Sign clip.mp4',
    requesterDid: REQUESTER,
    requesterKey,
    asset: { format: 'video/mp4', sha256: Buffer.alloc(32, 9).toString('base64url') },
    thumbnail: new Uint8Array([0xff, 0xd8, 0xff]),
    assertions: [
      { label: 'c2pa.actions.v2', summary: 'Opened' },
      { label: REGISTRY, summary: 'Belongs to a film', content },
    ],
    role: ['cawg.creator'],
    acceptedRoots: [root],
    ...extra,
  })

/** What a C2PA library asks to have signed, for an assertion that says `says`. */
function manifest(chain: Uint8Array[], says: unknown = content) {
  const payload = assertionPayload(REGISTRY, new Uint8Array(encode(says)), { salt: new Uint8Array(16).fill(3) })
  const hashes = {
    'c2pa.actions.v2': new Uint8Array(32),
    [REGISTRY]: sha256(payload),
    'c2pa.hash.bmff.v3': new Uint8Array(32).fill(1),
  }
  return { payload, ...identityToSign(hashes, chain, ['cawg.creator']) }
}

/** The requester's side, to the end. */
async function runRequester(exchange: CawgSignoffRequester, says?: unknown) {
  try {
    await exchange.connected()
    const signer = await exchange.consent()
    const { payload, toBeSigned, finish } = manifest(signer.chain, says)
    const signature = await exchange.sign(toBeSigned, { [REGISTRY]: payload })
    await exchange.ack({ asset: new Uint8Array([1]), manifestLabel: 'urn:c2pa:1', identity: finish(signature) })
    return signer
  } catch (error) {
    await exchange.fail(error)
    throw error
  }
}

const startWallet = (exchange: CawgSignoffRequester) =>
  CawgSignoff.start(wallet.context, { invitationUrl: exchange.invitationUrl })

describe('checkSignerChain', () => {
  const check = (...chain: Uint8Array[]) => checkSignerChain(requester.context, chain, [root], { certificateStatus: async () => 'active' })

  test('accepts a document-signing certificate, with or without the root', async () => {
    const leaf = (await issue()).rawCertificate
    await expect(check(leaf, root)).resolves.toMatchObject({ emails: [email] })
    await expect(check(leaf)).resolves.toMatchObject({ emails: [email] })
  })

  test('refuses other chains', async () => {
    const leaf = (await issue()).rawCertificate
    await expect(check((await issue(-1)).rawCertificate, root)).rejects.toMatchObject({ code: SignoffProblem.untrustedCert })
    await expect(check((await issue(30, '1.3.6.1.5.5.7.3.4')).rawCertificate, root)).rejects.toThrow('not for document signing')
    await expect(check(leaf, otherRoot)).rejects.toMatchObject({ code: SignoffProblem.untrustedCert })
    await expect(check(root)).rejects.toMatchObject({ code: SignoffProblem.untrustedCert })
    await expect(check()).rejects.toThrow('empty')
    await expect(check(new Uint8Array([1, 2]))).rejects.toMatchObject({ code: SignoffProblem.untrustedCert })
  })
})

describe('a direct sign-off', () => {
  const module = () => requester.context.dependencyManager.resolve(CawgSignoffRequesterModule)

  test('is approved, signed and acknowledged', async () => {
    const exchange = await ask()
    expect(module().active).toBe(true)
    const requesting = runRequester(exchange)
    const signoff = await startWallet(exchange)
    expect(signoff.request.assertions[1]).toEqual({ label: REGISTRY, summary: 'Belongs to a film', content })
    expect(signoff.request.requesterDid).toBe('did:web:film-registry.example')
    expect(signoff.request.thumbnail?.mediaType).toBe('image/jpeg')
    const outcome = await signoff.approve()
    const signer = await requesting
    expect(outcome).toMatchObject({ status: 'signed', manifestLabel: 'urn:c2pa:1' })
    expect(signer.emails).toEqual([email])
    expect(signer.didKey).toBe(signoff.certificate.didKey)
    expect(module().active).toBe(false)
  })

  test('carries a proof of who asks, by a key of its did:web', async () => {
    const exchange = await ask()
    const requesting = runRequester(exchange)
    const signoff = await startWallet(exchange)
    expect(signoff.requester).toBe('film-registry.example')
    const sent = sentRequests.at(-1)!
    const proof = sent.attachments!.at(-1)! as unknown as { id: string; data: { json: unknown; jws: string } }
    expect(proof.id).toBe('requester-proof')
    const others = { ...sent, attachments: sent.attachments!.slice(0, -1) }
    expect(proof.data.json).toEqual(proofStatement(others, 'https://cawg.io/protocols/cawg-signoff/1.0/proof', []))
    const [header, , signature] = proof.data.jws.split('.')
    expect(JSON.parse(Buffer.from(header, 'base64url').toString())).toEqual({ alg: 'EdDSA', kid: requesterKey.kid })
    const input = Buffer.from(`${header}.${Buffer.from(jcs(proof.data.json)).toString('base64url')}`)
    expect(nodeVerify(null, input, requesterKeys.publicKey, Buffer.from(signature, 'base64url'))).toBe(true)
    await expect(signoff.approve()).resolves.toMatchObject({ status: 'signed' })
    await requesting
  })

  test('is refused by the wallet when who asks is not proven', async () => {
    const { privateKey } = generateKeyPairSync('ed25519')
    const sign = async (data: Uint8Array) => new Uint8Array(nodeSign(null, data, privateKey))
    for (const kid of [requesterKey.kid, `${REQUESTER}#key-2`]) {
      const exchange = await ask({ requesterKey: { kid, sign } })
      const refused = expect(runRequester(exchange)).rejects.toMatchObject({ code: SignoffProblem.requesterUnverified })
      await expect(startWallet(exchange)).rejects.toMatchObject({ code: SignoffProblem.requesterUnverified, refused: true })
      await refused
    }
  })

  test('is refused by the requester when the certificate was revoked, or nobody can tell', async () => {
    for (const [status, code] of [
      ['revoked', SignoffProblem.untrustedCert],
      ['unknown', SignoffProblem.statusUnavailable],
    ] as const) {
      const exchange = await ask()
      const requesting = expect(runRequester(exchange)).rejects.toMatchObject({ code })
      const signoff = await startWallet(exchange)
      certificateStatus = status
      try {
        await expect(signoff.approve()).rejects.toMatchObject({ code })
        await requesting
      } finally {
        certificateStatus = 'active'
      }
    }
  })

  test('is not made with a key of another DID', async () => {
    const sign = async () => new Uint8Array(64)
    for (const kid of ['did:web:elsewhere.example#key-1', 'did:web:film-registry.example', 'did:web:film-registry.example.net#key-1']) {
      await expect(ask({ requesterKey: { kid, sign } })).rejects.toThrow('not a key of the did:web')
    }
  })

  test('is declined', async () => {
    const exchange = await ask()
    const requesting = runRequester(exchange)
    const declined = expect(requesting).rejects.toThrow(SignoffDeclined)
    await (await startWallet(exchange)).decline('not mine')
    await declined
  })

  test('is not asked of the wallet when the assertion says something else', async () => {
    const exchange = await ask()
    const requesting = runRequester(exchange, { registries: [{ url: 'https://elsewhere.example/f/1' }] })
    const failed = expect(requesting).rejects.toThrow('does not say what the request said')
    await expect((await startWallet(exchange)).approve()).rejects.toThrow('the asset was not signed')
    await failed
  })

  test('is refused by the wallet when the bytes are not the ones it signs', async () => {
    const exchange = await ask()
    const requesting = (async () => {
      await exchange.connected()
      const signer = await exchange.consent()
      const { payload, toBeSigned } = manifest(signer.chain)
      // A requester that skips its own check, and sends bytes that say one thing with hashes that cover another
      const lying = manifest(signer.chain, { registries: [{ url: 'https://elsewhere.example/f/1' }] })
      expect(lying.toBeSigned).not.toEqual(toBeSigned)
      const send = (exchange as unknown as { send: (m: unknown) => Promise<string> }).send.bind(exchange)
      await send({
        type: 'https://cawg.io/protocols/cawg-signoff/1.0/sign-request',
        thid: (exchange as unknown as { requestId: string }).requestId,
        expires_time: Math.floor(Date.now() / 1000) + 60,
        body: { alg: 'Ed25519', to_be_signed: Buffer.from(lying.toBeSigned).toString('base64url') },
        attachments: [{ id: REGISTRY, data: { base64: Buffer.from(payload).toString('base64') } }],
      })
      await (exchange as unknown as { next: (t: string, ms: number, l: string) => Promise<unknown> }).next('x', 5000, 'late')
    })()
    const refused = expect(requesting).rejects.toMatchObject({ code: SignoffProblem.assertionMismatch })
    await expect((await startWallet(exchange)).approve()).rejects.toMatchObject({
      code: SignoffProblem.assertionMismatch,
      refused: true,
    })
    await refused
    exchange.close()
  })

  test('is refused by a wallet whose root is not accepted', async () => {
    const exchange = await ask({ acceptedRoots: [otherRoot] })
    const requesting = runRequester(exchange)
    const refused = expect(requesting).rejects.toThrow(SignoffWalletProblem)
    await expect(startWallet(exchange)).rejects.toMatchObject({ code: SignoffProblem.untrustedCert })
    await refused
  })

  test('is refused by the requester when the chain leads elsewhere', async () => {
    const exchange = await ask()
    const requesting = runRequester(exchange)
    const refused = expect(requesting).rejects.toMatchObject({ code: SignoffProblem.untrustedCert })
    const signoff = await startWallet(exchange)
    ;(exchange as unknown as { options: { acceptedRoots: Uint8Array[] } }).options.acceptedRoots = [otherRoot]
    await expect(signoff.approve()).rejects.toMatchObject({ code: SignoffProblem.untrustedCert })
    await refused
  })

  test.each([
    ['changed after it was signed', undefined, SignoffProblem.keyBinding],
    ['given a field the protocol does not have', { extra: true }, SignoffProblem.payloadMismatch],
  ])('is refused by the requester when the consent was %s', async (_, extra, code) => {
    const exchange = await ask()
    const requesting = runRequester(exchange)
    const refused = expect(requesting).rejects.toMatchObject({ code })
    const signoff = await startWallet(exchange)
    const walletModule = wallet.context.dependencyManager.resolve(CawgSignoffModule)
    const send = walletModule.send.bind(walletModule)
    const spy = vi.spyOn(walletModule, 'send').mockImplementation((context, connection, message, finish) =>
      send(context, connection, message, async (addressed) => {
        const signed = finish ? await finish(addressed) : addressed
        if (!signed.type.endsWith('/consent')) return signed
        if (!extra) return { ...signed, expires_time: (signed.expires_time as number) - 1 }
        return { ...signed, body: { ...(signed.body as object), ...extra } }
      })
    )
    await expect(signoff.approve()).rejects.toMatchObject({ code })
    await refused
    spy.mockRestore()
  })

  test('ends when nobody comes, or when it is closed', async () => {
    await expect(runRequester(await ask({ approvalMs: 50 }))).rejects.toThrow('No wallet took the invitation')
    const exchange = await ask()
    const waiting = expect(exchange.connected()).rejects.toThrow('cancelled')
    exchange.close('cancelled')
    await waiting
    expect(module().active).toBe(false)
  })

  test('announces cawg.registry only with its content', async () => {
    await expect(ask({ assertions: [{ label: REGISTRY, summary: 'no content' }] })).rejects.toThrow('lists no registries')
  })
})
