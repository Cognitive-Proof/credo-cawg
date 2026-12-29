// Whole `identify`, `cosign` and ZCAP `delegate` exchanges, and withdrawing a consent: this package's wallet, and a
// requester that the test plays.
import { type Agent, EventEmitter, Kms } from '@credo-ts/core'
import { WebSocketServer } from 'ws'

import {
  addProof,
  type Attribution,
  CawgSignoff,
  CawgSignoffModule,
  CawgSignoffRequesterModule,
  type DidKeySigner,
  didKeyMethod,
  ed25519Jwk,
  findConsents,
  findZcapGrants,
  type JsonObject,
  PROBLEM_REPORT_TYPE,
  REQUESTER_PROOF_ID,
  type ReceivedMessage,
  revokeGrant,
  SIGNOFF_PROOF_TYPE,
  SIGNOFF_TYPES,
  SIGNOFF_ZCAP_GRANT_CHANGED_EVENT,
  SignoffProblem,
  type SignoffZcapGrantChangedEvent,
  verifyProof,
  verifyProofs,
  walletKeySigner,
  withdrawConsent,
  type ZcapGrant,
  type ZcapRequest,
} from '../../src/index.js'
import { DAY, ed25519, makeAgent, makeCa, makeDidWeb, makePeer, takeTypes } from '../agents.js'

const requester = makeDidWeb('did:web:requester.example')
const status = makeDidWeb('did:web:requester.example:status')
const documents: Record<string, JsonObject> = { [requester.did]: requester.document, [status.did]: status.document }
const email = 'pat@example.com'

let service: Agent
let wallet: Agent
let root: string
let didKey: string
let walletSigner: DidKeySigner
/** Another person's key, held by the service's agent. */
let other: DidKeySigner

beforeAll(async () => {
  const server = new WebSocketServer({ port: 0 })
  service = makeAgent({ peer: new CawgSignoffRequesterModule() }, server)
  wallet = makeAgent({
    signoff: new CawgSignoffModule({
      accept: ['identify', 'cosign', 'zcap'],
      trust: {
        resolveDid: async (did) => documents[did],
        certificateStatus: async () => 'active',
        credentialStatus: async () => 'active',
      },
    }),
  })
  takeTypes(service, [SIGNOFF_TYPES.grant, SIGNOFF_TYPES.revoke, SIGNOFF_TYPES.withdraw])
  await service.initialize()
  await wallet.initialize()
  const ca = await makeCa(wallet)
  root = ca.fingerprint
  didKey = (await ca.certify(wallet, email)).didKey
  const { keyId, jwk } = await ed25519(service)
  const { DidKey } = await import('@credo-ts/core')
  other = walletKeySigner(service.context, keyId, new DidKey(jwk).did)
  const { findCawgCertificates } = await import('../../src/index.js')
  walletSigner = walletKeySigner(wallet.context, (await findCawgCertificates(wallet.context))[0].keyId, didKey)
})
afterAll(async () => {
  await wallet?.shutdown()
  await service?.shutdown()
})

const iso = (days: number) => new Date(Date.now() + days * DAY).toISOString().replace(/\.\d+Z$/, 'Z')
const challenge = Buffer.alloc(32, 4).toString('base64url')
const entry = { statusListCredential: 'https://requester.example/status/1', statusListIndex: '7', statusListIssuer: status.did }

/** Opens an exchange: sends `body` once the wallet has connected. */
async function begin(body: JsonObject, attachments: unknown[] = []) {
  const peer = await makePeer(service, 'cawg.signoff')
  const started = CawgSignoff.start(wallet.context, { invitationUrl: peer.url })
  started.catch(() => undefined)
  await peer.next('/ping')
  const requestId = await peer.send(
    {
      type: SIGNOFF_TYPES.request,
      pthid: peer.invitationId,
      expires_time: Math.floor(Date.now() / 1000) + 900,
      body: { purpose: 'Test', requester_did: requester.did, challenge, x509: { accepted_roots: [root], alg: ['Ed25519'] }, ...body },
      attachments: attachments as never,
    },
    { signer: requester.signer, type: SIGNOFF_PROOF_TYPE, id: REQUESTER_PROOF_ID }
  )
  const ack = (reply: JsonObject) => peer.send({ type: SIGNOFF_TYPES.ack, thid: requestId, body: reply })
  return { peer, started, requestId, ack }
}

const proves = (message: ReceivedMessage, did: string, id = 'proof', proofIds = ['proof']) =>
  verifyProof(
    service.context,
    message.plaintext,
    { kid: didKeyMethod(did), x: ed25519Jwk(did).x },
    { type: SIGNOFF_PROOF_TYPE, id, proofIds }
  )

test('identify: the certificate, in a message its key signed', async () => {
  const { peer, started, ack } = await begin({ mode: 'identify' })
  const signoff = await started
  const approved = signoff.approve()
  const consent = await peer.next('/consent')
  expect(consent.body).toEqual({ challenge, signer_key: didKey })
  expect(consent.attachments.map((a) => a.id)).toEqual(['x5c', 'proof'])
  await expect(proves(consent, didKey)).resolves.toBe(true)
  await ack({ status: 'signed' })
  await expect(approved).resolves.toEqual({ status: 'identified' })
})

describe('cosign', () => {
  const hash = Buffer.alloc(32, 7).toString('base64')
  const binding = { bindingType: 'c2pa.hash.data', alg: 'sha256', hash }
  const asset = { format: 'image/jpeg', sha256: challenge, thumbnail: '#thumb', binding }
  const thumb = { id: 'thumb', media_type: 'image/jpeg', data: { base64: '_9j_' } }
  let n = 0
  const consent = (issuer: string, id: string, change: JsonObject = {}): JsonObject => ({
    '@context': ['https://www.w3.org/ns/credentials/v2', 'https://cawg.io/consent/v1', 'https://cawg.io/delegation/status/v3'],
    type: ['VerifiableCredential', 'CawgConsentCredential'],
    id: `urn:uuid:consent-${++n}`,
    issuer,
    validFrom: iso(0),
    credentialSubject: { id, consentDomain: 'identity', assetBinding: binding, consent: { permittedUses: ['editorial'] } },
    credentialStatus: { id: 'https://requester.example/status/1#7', type: 'BitstringStatusListEntry', statusPurpose: 'revocation', ...entry },
    ...change,
  })
  const ask = (credentials: JsonObject[]) =>
    begin({ mode: 'cosign', asset }, [
      thumb,
      ...credentials.map((json, i) => ({ id: `credential-${i}`, media_type: 'application/vc', data: { json } })),
    ])

  test('as the one who asks: each credential gets the issuer’s proof', async () => {
    const asked = [consent(didKey, 'https://requester.example/p/a'), consent(didKey, 'https://requester.example/p/b')]
    const { peer, started, ack } = await ask(asked)
    const signoff = await started
    expect(signoff.request.credentials).toEqual(asked)
    const approved = signoff.approve()
    const answer = await peer.next('/consent')
    for (const [i, credential] of asked.entries()) {
      const { proof, ...rest } = answer.json<JsonObject>(`credential-${i}`)!
      expect(rest).toEqual(credential)
      await expect(verifyProofs(service.context, { ...rest, proof })).resolves.toMatchObject([{ valid: true, signer: didKey }])
    }
    await ack({ status: 'signed' })
    await expect(approved).resolves.toMatchObject({ status: 'cosigned' })
    // Asking is not consenting: there is nothing to withdraw
    await expect(findConsents(wallet.context)).resolves.toEqual([])
  })

  test('as the one who consents: signed with who that is, kept, and withdrawn', async () => {
    const asked = await addProof(consent(other.didKey, 'https://requester.example/p/a'), other)
    const { peer, started, ack } = await ask([asked])
    const approved = (await started).approve()
    const signed = (await peer.next('/consent')).json<JsonObject & { proof: JsonObject[] }>('credential-0')!
    expect((await verifyProofs(service.context, signed)).map((p) => [p.valid, p.signer])).toEqual([
      [true, other.didKey],
      [true, didKey],
    ])
    expect(signed.proof[1].signerIdentity).toMatchObject({ type: 'x509', x5c: [expect.any(String), expect.any(String)] })
    await ack({ status: 'signed' })
    await expect(approved).resolves.toMatchObject({ status: 'cosigned', credentials: [signed] })

    const consentId = String(asked.id)
    await expect(findConsents(wallet.context)).resolves.toMatchObject([{ consentId, mode: 'cosign', credential: signed }])
    const withdrawing = withdrawConsent(wallet.context, consentId, 'changed my mind')
    const withdraw = await peer.next('/withdraw')
    expect(withdraw.body).toEqual({ consent_id: consentId, reason: 'changed my mind' })
    await expect(proves(withdraw, didKey)).resolves.toBe(true)
    await peer.send({ type: SIGNOFF_TYPES.ack, thid: withdraw.id, body: { status: 'revoked', consent_id: consentId } })
    await expect(withdrawing).resolves.toMatchObject({ withdrawnAt: expect.any(String) })
    await expect(findConsents(wallet.context)).resolves.toMatchObject([{ withdrawnAt: expect.any(String) }])
  })

  test('an issuer that cannot revoke leaves the consent as it was', async () => {
    const asked = await addProof(consent(other.didKey, `mailto:${email}`), other)
    const { peer, started, ack } = await ask([asked])
    const approved = (await started).approve()
    await peer.next('/consent')
    await ack({ status: 'signed' })
    await approved
    const withdrawing = withdrawConsent(wallet.context, String(asked.id))
    withdrawing.catch(() => undefined)
    const { id } = await peer.next('/withdraw')
    await peer.send({ type: PROBLEM_REPORT_TYPE, pthid: id, body: { code: SignoffProblem.revocationFailed, comment: 'later' } })
    await expect(withdrawing).rejects.toMatchObject({ code: SignoffProblem.revocationFailed })
    const kept = (await findConsents(wallet.context)).find((c) => c.consentId === asked.id)
    expect(kept).toBeDefined()
    expect(kept?.withdrawnAt).toBeUndefined()
  })

  const otherBinding = { ...binding, hash: Buffer.alloc(32, 8).toString('base64') }
  const { consentTampered, emailMismatch, untrustedCert } = SignoffProblem
  test.each<[string, () => Promise<JsonObject[]>, string]>([
    ['asked for by somebody else’s key, unsigned', async () => [consent(other.didKey, 'https://requester.example/p/a')], untrustedCert],
    ['that names somebody else', async () => [await addProof(consent(other.didKey, 'mailto:sam@example.com'), other)], emailMismatch],
    ['about somebody on another host', async () => [await addProof(consent(other.didKey, 'https://requester.example.evil.example/p'), other)], emailMismatch],
    ['from the future', async () => [consent(didKey, 'https://requester.example/p', { validFrom: iso(1) })], consentTampered],
    ['for another asset', async () => [consent(didKey, 'https://requester.example/p', { credentialSubject: { id: 'x', assetBinding: otherBinding } })], consentTampered],
    ['changed after it was signed', async () => [{ ...(await addProof(consent(other.didKey, didKey), other)), validUntil: iso(9) }], consentTampered],
    ['signed by another than its issuer', async () => [await addProof(consent(other.didKey, didKey), walletSigner)], consentTampered],
    ['signed by both already', async () => [await addProof(await addProof(consent(other.didKey, didKey), other), walletSigner)], consentTampered],
    ['at different stages', async () => [consent(didKey, didKey), await addProof(consent(didKey, didKey), walletSigner)], consentTampered],
  ])('refuses a consent %s', async (_, credentials, code) => {
    const { peer, started } = await ask(await credentials())
    await expect(started).rejects.toMatchObject({ code })
    peer.close()
  })
})

describe('a capability (ZCAP)', () => {
  const delegation = (change: Partial<ZcapRequest> = {}) => ({
    format: 'zcap',
    agent: other.didKey,
    delegate_type: 'cawg.ai_agent',
    delegate_name: 'Photo helper',
    allowed_action: ['cawg.editor'],
    valid_until: iso(5),
    status: entry,
    ...change,
  })
  const ask = (change?: Partial<ZcapRequest>) => begin({ mode: 'delegate', delegation: delegation(change) })
  const acked = (grantId: unknown, attribution: Attribution) => ({
    status: 'granted',
    grant_id: grantId,
    attribution,
    delegation_url: 'https://requester.example/d/1',
  })
  const stored = async (id: unknown) => (await findZcapGrants(wallet.context)).find((g) => g.grantId === id)

  test('public: files name the certified key; it is noticed and revoked', async () => {
    const { peer, started, ack } = await ask()
    const signoff = await started
    await expect(signoff.principal('public')).resolves.toEqual({ didKey, email })
    const approved = signoff.approve()
    const grant = await peer.next('/grant')
    expect(grant.body).toEqual({ challenge, attribution: 'public', signer_key: didKey, principal_key: didKey })
    expect(grant.attachments.map((a) => a.id)).toEqual(['delegation', 'x5c', 'proof'])
    await expect(proves(grant, didKey)).resolves.toBe(true)
    const { id: grantId, controller, invocationTarget } = grant.json<JsonObject>('delegation')!
    expect([controller, invocationTarget]).toEqual([other.didKey, didKey])
    await expect(stored(grantId)).resolves.toMatchObject({ status: 'pending' })
    await ack(acked(grantId, 'public'))
    await expect(approved).resolves.toMatchObject({
      status: 'zcap-granted',
      grant: { grantId, status: 'active', delegationUrl: 'https://requester.example/d/1' },
    })
    expect((await stored(grantId))?.message).toBeUndefined()

    const events = wallet.context.dependencyManager.resolve(EventEmitter)
    const heard: ZcapGrant[] = []
    events.on<SignoffZcapGrantChangedEvent>(SIGNOFF_ZCAP_GRANT_CHANGED_EVENT, (e) => void heard.push(e.payload.grant))
    const hard_binding = { url: 'self#jumbf=c2pa.assertions/c2pa.hash.data', hash: 'aa' }
    const notice = { grant_id: grantId, invocation_id: 'urn:uuid:i', hard_binding, role: 'cawg.editor', signed_at: iso(0), agent: other.didKey }
    await peer.send({ type: SIGNOFF_TYPES.notice, body: { ...notice, agent: didKey } })
    await peer.send({ type: SIGNOFF_TYPES.notice, body: notice })
    await vi.waitFor(() => expect(heard).toHaveLength(1), 5000)
    expect(heard[0].notices).toMatchObject([{ invocationId: 'urn:uuid:i', role: 'cawg.editor' }])

    const revoking = revokeGrant<ZcapGrant>(wallet.context, String(grantId))
    const revoke = await peer.next('/revoke')
    await expect(proves(revoke, didKey)).resolves.toBe(true)
    await peer.send({ type: SIGNOFF_TYPES.ack, thid: revoke.id, body: { status: 'revoked', grant_id: grantId } })
    await expect(revoking).resolves.toMatchObject({ status: 'revoked', format: 'zcap' })
  })

  test('pseudonymous: files name a key made for it, which is gone afterwards', async () => {
    const { peer, started, ack } = await ask()
    const signoff = await started
    const principal = await signoff.principal('pseudonymous')
    expect(principal).toEqual({ didKey: expect.stringMatching(/^did:key:z6Mk/) })
    expect(principal.didKey).not.toBe(didKey)
    const deleted = vi.spyOn(wallet.context.dependencyManager.resolve(Kms.KeyManagementApi), 'deleteKey')
    const approved = signoff.approve(undefined, { attribution: 'pseudonymous' })
    const grant = await peer.next('/grant')
    expect(grant.body).toEqual({ challenge, attribution: 'pseudonymous', signer_key: didKey, principal_key: principal.didKey })
    const both = ['proof', 'principal-proof']
    await expect(proves(grant, didKey, 'proof', both)).resolves.toBe(true)
    await expect(proves(grant, principal.didKey, 'principal-proof', both)).resolves.toBe(true)
    const capability = grant.json<JsonObject>('delegation')!
    expect(JSON.stringify(capability)).not.toContain(didKey)
    expect(JSON.stringify(capability)).not.toContain(email)
    await ack(acked(capability.id, 'pseudonymous'))
    await expect(approved).resolves.toMatchObject({ status: 'zcap-granted', grant: { principalKey: principal.didKey } })
    expect(deleted).toHaveBeenCalledTimes(1)
    await expect(deleted.mock.results[0].value).resolves.not.toBe(false)
    deleted.mockRestore()
  })

  test('without a good ack it stays pending, goes out again unchanged, and a late ack makes it active', async () => {
    const { peer, started, ack } = await ask()
    const signoff = await started
    const approved = signoff.approve()
    approved.catch(() => undefined)
    const first = await peer.next('/grant')
    const { id } = first.json<JsonObject>('delegation')!
    await ack(acked(id, 'pseudonymous'))
    await expect(approved).rejects.toThrow('says that the grant is pseudonymous')
    const pending = (await stored(id))!
    expect(pending.status).toBe('pending')
    const { connection } = signoff as unknown as { connection: never }
    await wallet.context.dependencyManager.resolve(CawgSignoffModule).sendGrant(wallet.context, connection, pending)
    expect((await peer.next('/grant')).plaintext).toEqual(first.plaintext)
    await ack(acked(id, 'public'))
    await vi.waitFor(async () => expect((await stored(id))?.status).toBe('active'), 5000)
  })

  test.each<[string, () => Partial<ZcapRequest>]>([
    ['for an AI agent, over 7 days', () => ({ valid_until: iso(8) })],
    ['that has ended', () => ({ valid_until: iso(-1) })],
    ['in an unknown role', () => ({ allowed_action: ['cawg.owner'] })],
    ['in no role', () => ({ allowed_action: [] })],
    ['for the wallet’s own key', () => ({ agent: didKey })],
    ['with a name that hides something', () => ({ delegate_name: 'Photo\u202Erepleh' })],
    ['with a name over two lines', () => ({ delegate_name: 'Photo\nhelper' })],
    ['with an unknown kind of agent', () => ({ delegate_type: 'cawg.robot' as never })],
    ['of another format', () => ({ format: 'macaroon' as never })],
    ['with a field it does not know', () => ({ note: 'x' }) as never],
    ['without a status', () => ({ status: undefined as never })],
    ['whose status another host keeps', () => ({ status: { ...entry, statusListIssuer: 'did:web:evil.example' } })],
  ])('refuses one %s', async (_, change) => {
    const { peer, started } = await ask(change())
    await expect(started).rejects.toMatchObject({ code: SignoffProblem.delegationInvalid })
    peer.close()
  })

  test('takes 90 days for a person', async () => {
    const { peer, started } = await ask({ delegate_type: 'cawg.human', valid_until: iso(89), delegate_name: 'Zoë 李 👩‍🎨'.replace('\u200D', '') })
    const signoff = await started
    const declined = signoff.decline()
    await peer.next('/decline')
    await declined
  })
})
