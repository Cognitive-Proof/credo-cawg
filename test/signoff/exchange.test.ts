// Whole `direct` exchanges between this package's requester and its wallet: two Credo agents over a WebSocket.
import { Agent, DidKey, DidsModule, Kms, KeyDidResolver, PeerDidResolver, type X509Certificate, X509KeyUsage } from '@credo-ts/core'
import { DidCommModule, DidCommV2EnvelopeService, type DidCommV2PlaintextMessage, DidCommWsOutboundTransport } from '@credo-ts/didcomm'
import {
  agentDependencies,
  DidCommWsInboundTransport,
  NodeInMemoryKeyManagementStorage,
  NodeKeyManagementService,
} from '@credo-ts/node'
import { encode } from 'cbor-x'
import { generateKeyPairSync, sign as nodeSign, verify as nodeVerify } from 'node:crypto'
import type { AddressInfo } from 'node:net'
import { WebSocketServer } from 'ws'

import {
  CawgSignoff,
  CawgSignoffModule,
  CawgSignoffRequester,
  CawgSignoffRequesterModule,
  certificateFingerprint,
  checkSignerChain,
  jcs,
  proofStatement,
  saveCawgCertificate,
  SignoffDeclined,
  SignoffProblem,
  type SignoffRequesterOptions,
  SignoffWalletProblem,
} from '../../src/index.js'
import { assertionPayload, identityToSign, sha256 } from '../jumbf.js'
import { MemoryStorageModule } from '../memory.js'

const REGISTRY = 'cawg.registry'
const content = { registries: [{ url: 'https://film-registry.example/f/arqwmiAVdD' }] }
const email = 'participant@example.com'

const modules = (server?: WebSocketServer) => ({
  storage: new MemoryStorageModule(),
  kms: new Kms.KeyManagementModule({ backends: [new NodeKeyManagementService(new NodeInMemoryKeyManagementStorage())] }),
  dids: new DidsModule({ resolvers: [new PeerDidResolver(), new KeyDidResolver()] }),
  didcomm: new DidCommModule({
    endpoints: server ? [`ws://localhost:${(server.address() as AddressInfo).port}`] : [],
    didcommVersions: ['v2'],
    transports: {
      inbound: server ? [new DidCommWsInboundTransport({ server })] : [],
      outbound: [new DidCommWsOutboundTransport()],
    },
    connections: { autoAcceptConnections: true, autoCreateConnectionOnFirstMessage: true },
    credentials: false,
    proofs: false,
    mediator: false,
    mediationRecipient: false,
  }),
})
const config = { allowInsecureHttpUrls: true }

/** The requests as they came out of their envelopes. */
const sentRequests: DidCommV2PlaintextMessage[] = []
let requester: Agent
let wallet: Agent
let server: WebSocketServer
let root: Uint8Array
let otherRoot: Uint8Array
let issue: (days?: number, usage?: string) => Promise<X509Certificate>

const ed25519 = async (agent: Agent) => {
  const { publicJwk, keyId } = await agent.kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })
  return { keyId, jwk: Kms.PublicJwk.fromPublicJwk({ ...publicJwk, kid: keyId } as Kms.KmsJwkPublicOkp & { kid: string }) }
}
const DAY = 86_400_000

beforeAll(async () => {
  server = new WebSocketServer({ port: 0 })
  requester = new Agent({
    config,
    dependencies: agentDependencies,
    modules: { ...modules(server), signoff: new CawgSignoffRequesterModule() },
  }) as unknown as Agent
  wallet = new Agent({
    config,
    dependencies: agentDependencies,
    modules: { ...modules(), signoff: new CawgSignoffModule() },
  }) as unknown as Agent
  await requester.initialize()
  const envelopes = wallet.context.dependencyManager.resolve(DidCommV2EnvelopeService)
  const unpack = envelopes.unpack.bind(envelopes)
  envelopes.unpack = async (...args) => {
    const result = await unpack(...args)
    if (result.plaintext.type.endsWith('/request')) sentRequests.push(JSON.parse(JSON.stringify(result.plaintext)))
    return result
  }
  await wallet.initialize()

  const authority = await ed25519(wallet)
  const makeRoot = (commonName: string, key: Kms.PublicJwk) =>
    wallet.x509.createCertificate({
      authorityKey: key,
      issuer: { commonName },
      validity: { notBefore: new Date(Date.now() - DAY), notAfter: new Date(Date.now() + 90 * DAY) },
      extensions: {
        basicConstraints: { ca: true },
        keyUsage: { usages: [X509KeyUsage.KeyCertSign, X509KeyUsage.CrlSign] },
        subjectKeyIdentifier: { include: true },
      },
    })
  const rootCert = await makeRoot('Test CAWG Root', authority.jwk)
  otherRoot = (await makeRoot('Another Root', (await ed25519(wallet)).jwk)).rawCertificate
  const key = await ed25519(wallet)
  issue = (days = 30, usage = '1.3.6.1.5.5.7.3.36') =>
    wallet.x509.createCertificate({
      authorityKey: authority.jwk,
      subjectPublicKey: key.jwk,
      issuer: { commonName: 'Test CAWG Root' },
      subject: { commonName: 'Pat Participant' },
      validity: { notBefore: new Date(Date.now() - 20 * DAY), notAfter: new Date(Date.now() + days * DAY) },
      extensions: {
        keyUsage: { usages: [X509KeyUsage.DigitalSignature] },
        extendedKeyUsage: { usages: [usage as never] },
        subjectAlternativeName: { name: [{ type: 'email', value: email }] },
        authorityKeyIdentifier: { include: true },
        subjectKeyIdentifier: { include: true },
      },
    })
  const leaf = await issue()
  root = rootCert.rawCertificate
  await saveCawgCertificate(wallet.context, {
    serial: leaf.data.serialNumber ?? '1',
    chainPem: `${leaf.toString('pem')}\n${rootCert.toString('pem')}`,
    keyId: key.keyId,
    didKey: new DidKey(key.jwk).did,
    email,
    notAfter: new Date(Date.now() + 30 * DAY).toISOString(),
    method: 'enrollment',
    rootFingerprint: certificateFingerprint(root),
    issuedAt: new Date().toISOString(),
  })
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
    requesterDid: 'did:web:film-registry.example',
    asset: { format: 'video/mp4', sha256: 'abc', title: 'clip.mp4' },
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
  const check = (...chain: Uint8Array[]) => checkSignerChain(requester.context, chain, [root])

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
    const { privateKey, publicKey } = generateKeyPairSync('ed25519')
    const kid = 'did:web:film-registry.example#key-1'
    const exchange = await ask({ requesterKey: { kid, sign: async (data) => nodeSign(null, data, privateKey) } })
    const requesting = runRequester(exchange)
    const signoff = await startWallet(exchange)
    const sent = sentRequests.at(-1)!
    const proof = sent.attachments!.at(-1)! as unknown as { id: string; data: { json: unknown; jws: string } }
    expect(proof.id).toBe('requester-proof')
    const others = { ...sent, attachments: sent.attachments!.slice(0, -1) }
    expect(proof.data.json).toEqual(proofStatement(others, 'https://cawg.io/protocols/cawg-signoff/1.0/proof'))
    expect(proof.data.json).toMatchObject({ message: { from: sent.from, to: sent.to }, attachments_sha256: { thumb: expect.any(String) } })
    const [header, , signature] = proof.data.jws.split('.')
    expect(JSON.parse(Buffer.from(header, 'base64url').toString())).toEqual({ alg: 'EdDSA', kid })
    const input = Buffer.from(`${header}.${Buffer.from(jcs(proof.data.json)).toString('base64url')}`)
    expect(nodeVerify(null, input, publicKey, Buffer.from(signature, 'base64url'))).toBe(true)
    // A wallet that doesn't know the proof goes on as before
    await expect(signoff.approve()).resolves.toMatchObject({ status: 'signed' })
    await requesting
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

  test('is refused by the requester when the consent was changed after it was signed', async () => {
    const exchange = await ask()
    const requesting = runRequester(exchange)
    const refused = expect(requesting).rejects.toMatchObject({ code: SignoffProblem.keyBinding })
    const signoff = await startWallet(exchange)
    const walletModule = wallet.context.dependencyManager.resolve(CawgSignoffModule)
    const send = walletModule.send.bind(walletModule)
    const spy = vi.spyOn(walletModule, 'send').mockImplementation((context, connection, message, finish) =>
      send(context, connection, message, async (addressed) => {
        const signed = finish ? await finish(addressed) : addressed
        return { ...signed, body: { ...(signed.body as object), extra: true } }
      })
    )
    await expect(signoff.approve()).rejects.toMatchObject({ code: SignoffProblem.keyBinding })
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
