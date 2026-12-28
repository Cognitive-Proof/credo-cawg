// Whole `delegate`, `accept` and `delegated` exchanges: this package's wallet, and a requester that the test plays.
import { type Agent, EventEmitter } from '@credo-ts/core'
import { WebSocketServer } from 'ws'

import {
  CawgSignoff,
  CawgSignoffModule,
  CawgSignoffRequesterModule,
  checkGrantedDelegation,
  findGrant,
  type JsonObject,
  PROBLEM_REPORT_TYPE,
  type ProofSigner,
  REQUESTER_PROOF_ID,
  revokeGrant,
  SIGNOFF_GRANT_CHANGED_EVENT,
  SIGNOFF_PROOF_TYPE,
  SIGNOFF_TYPES,
  type SignoffGrantChangedEvent,
  SignoffProblem,
  type StatusDecision,
  verifyProofs,
} from '../../src/index.js'
import { DAY, makeAgent, makeCa, makeDidWeb, makePeer, takeTypes } from '../agents.js'

const requester = makeDidWeb('did:web:requester.example')
const status = makeDidWeb('did:web:requester.example:status')
const documents: Record<string, JsonObject> = { [requester.did]: requester.document, [status.did]: status.document }

let service: Agent
let principalWallet: Agent
let agentWallet: Agent
let root: string
let principal: { didKey: string; chain: Uint8Array[] }
let agentKey: string
let statusDecision: StatusDecision = 'active'

const signoffModule = () =>
  new CawgSignoffModule({
    trust: {
      resolveDid: async (did) => documents[did],
      certificateStatus: async () => 'active',
      credentialStatus: async () => statusDecision,
    },
  })

beforeAll(async () => {
  const server = new WebSocketServer({ port: 0 })
  service = makeAgent({ peer: new CawgSignoffRequesterModule() }, server)
  principalWallet = makeAgent({ signoff: signoffModule() })
  agentWallet = makeAgent({ signoff: signoffModule() })
  takeTypes(service, [SIGNOFF_TYPES.grant, SIGNOFF_TYPES.acceptance, SIGNOFF_TYPES.revoke])
  await service.initialize()
  await principalWallet.initialize()
  await agentWallet.initialize()
  const ca = await makeCa(principalWallet)
  root = ca.fingerprint
  principal = await ca.certify(principalWallet, 'pat@example.com')
  // The agent is certified by the same CA
  agentKey = (await ca.certify(agentWallet, 'agent@example.com')).didKey
})
afterAll(async () => {
  await principalWallet?.shutdown()
  await agentWallet?.shutdown()
  await service?.shutdown()
})

const iso = (days: number) => new Date(Date.now() + days * DAY).toISOString().replace(/\.\d+Z$/, 'Z')
const challenge = Buffer.alloc(32, 4).toString('base64url')
const makeDelegation = () => ({
  agent: agentKey,
  scope: { domain: 'asset', production: 'urn:example:production:shoot', uses: ['editorial', 'social'] },
  valid_from: iso(-1),
  valid_until: iso(20),
  status: {
    statusListCredential: 'https://requester.example/status/1',
    statusListIndex: '7',
    statusListIssuer: status.did,
  },
})
const proof = (id: string, signer: ProofSigner = requester.signer) => ({ signer, type: SIGNOFF_PROOF_TYPE, id })

/** Opens an exchange: sends `body` once the wallet has connected. */
async function begin(wallet: Agent, goal: string, body: JsonObject, attachments: unknown[] = []) {
  const peer = await makePeer(service, goal)
  const started = CawgSignoff.start(wallet.context, { invitationUrl: peer.url })
  started.catch(() => undefined)
  await peer.next('/ping')
  const requestId = await peer.send(
    {
      type: SIGNOFF_TYPES.request,
      pthid: peer.invitationId,
      // Longer than the replies' 300 s, which may not outlast it even when the clock ticks in between
      expires_time: Math.floor(Date.now() / 1000) + 900,
      body: {
        purpose: 'Test',
        requester_did: requester.did,
        challenge,
        x509: { accepted_roots: [root], alg: ['Ed25519'] },
        ...body,
      },
      attachments: attachments as never,
    },
    proof(REQUESTER_PROOF_ID)
  )
  return { peer, started, requestId }
}
const vc = (json: unknown) => ({ id: 'delegation', media_type: 'application/vc', data: { json } })

/** The principal grants: up to the `grant`, with the requester's ack still to come. */
async function grant() {
  const delegation = makeDelegation()
  const opened = await begin(principalWallet, 'cawg.delegate', { mode: 'delegate', delegation })
  const signoff = await opened.started
  const approved = signoff.approve()
  approved.catch(() => undefined)
  const message = await opened.peer.next('/grant')
  return { ...opened, delegation, signoff, approved, message, issued: message.json<JsonObject>('delegation')! }
}

/** The agent accepts what `granted` holds; returns the countersigned delegation. */
async function accept(granted: Awaited<ReturnType<typeof grant>>) {
  const chain = principal.chain.map((c) => Buffer.from(c).toString('base64'))
  const { peer, started, requestId } = await begin(
    agentWallet,
    'cawg.delegate',
    { mode: 'accept', delegation: { ...granted.delegation, principal: 'mailto:pat@example.com' } },
    [vc(granted.issued), { id: 'principal_x5c', data: { json: chain } }]
  )
  const signoff = await started
  const approved = signoff.approve()
  const acceptance = await peer.next('/acceptance')
  const credential = acceptance.json<JsonObject>('delegation')!
  const body = { status: 'granted', grant_id: granted.issued.id }
  await peer.send({ type: SIGNOFF_TYPES.ack, thid: requestId, body, attachments: [vc(credential)] })
  await expect(approved).resolves.toMatchObject({ status: 'accepted', grantId: granted.issued.id })
  return credential
}

const changed = (change: string) =>
  new Promise<SignoffGrantChangedEvent['payload']>((resolve) => {
    const events = principalWallet.context.dependencyManager.resolve(EventEmitter)
    const listener = ({ payload }: SignoffGrantChangedEvent) => {
      if (payload.change !== change) return
      events.off(SIGNOFF_GRANT_CHANGED_EVENT, listener)
      resolve(payload)
    }
    events.on<SignoffGrantChangedEvent>(SIGNOFF_GRANT_CHANGED_EVENT, listener)
  })

test('a grant, accepted by another wallet, is used and then revoked by the principal', async () => {
  const granted = await grant()
  const grantId = String(granted.issued.id)
  await expect(findGrant(principalWallet.context, grantId)).resolves.toMatchObject({ status: 'pending' })

  const credential = await accept(granted)
  await expect(checkGrantedDelegation(service.context, credential, granted.issued)).resolves.toBeUndefined()
  expect((await verifyProofs(service.context, credential)).map((p) => p.signer)).toEqual([principal.didKey, agentKey])
  const ack = { status: 'granted', grant_id: grantId }
  await granted.peer.send({ type: SIGNOFF_TYPES.ack, thid: granted.requestId, body: ack, attachments: [vc(credential)] })
  await expect(granted.approved).resolves.toMatchObject({ status: 'granted', grant: { grantId, status: 'active' } })

  // The agent is asked to sign under it
  const direct = {
    mode: 'delegated',
    asset: { format: 'image/jpeg', sha256: challenge, thumbnail: '#thumb' },
    assertions: [{ label: 'cawg.delegation', summary: 'For Pat' }],
    delegation: { ...granted.delegation, principal: 'mailto:pat@example.com' },
  }
  const attachments = [{ id: 'thumb', media_type: 'image/jpeg', data: { base64: '_9j_' } }, vc(credential)]
  const signing = await begin(agentWallet, 'cawg.signoff', direct, attachments)
  const signoff = await signing.started
  expect(signoff.request.thumbnail).toEqual({ mediaType: 'image/jpeg', base64: '/9j/' })
  const declined = signoff.decline()
  await signing.peer.next('/decline')
  await declined
  statusDecision = 'revoked'
  try {
    const refused = await begin(agentWallet, 'cawg.signoff', direct, attachments)
    await expect(refused.started).rejects.toMatchObject({ code: SignoffProblem.delegationRevoked })
  } finally {
    statusDecision = 'active'
  }

  // A notice of its use
  const notice = { grant_id: grantId, asset_sha256: 'a', manifest_label: 'urn:c2pa:1', signed_at: iso(0), agent: agentKey }
  const noticed = changed('notice')
  await granted.peer.send({ type: SIGNOFF_TYPES.notice, body: { ...notice, agent: principal.didKey } })
  await granted.peer.send({ type: SIGNOFF_TYPES.notice, body: notice })
  expect((await noticed).grant.notices).toHaveLength(1)

  const revoking = revokeGrant(principalWallet.context, grantId, 'done')
  const revoke = await granted.peer.next('/revoke')
  expect(revoke.body).toEqual({ grant_id: grantId, reason: 'done' })
  await granted.peer.send({ type: SIGNOFF_TYPES.ack, thid: revoke.id, body: { status: 'revoked', grant_id: grantId } })
  await expect(revoking).resolves.toMatchObject({ status: 'revoked', revokedBy: 'wallet' })
})

/** Ends the wallet's wait for the ack, as when the app is closed or time runs out. */
const stopWaiting = (granted: Awaited<ReturnType<typeof grant>>) => {
  const { connection } = granted.signoff as unknown as { connection: { id: string } }
  principalWallet.context.dependencyManager.resolve(CawgSignoffModule).close(connection.id)
}

test('an acceptance that comes after the wallet stopped waiting still activates the grant', async () => {
  const granted = await grant()
  const grantId = String(granted.issued.id)
  stopWaiting(granted)
  await expect(findGrant(principalWallet.context, grantId)).resolves.toMatchObject({ status: 'pending' })
  const credential = await accept(granted)
  const activated = changed('granted')
  const body = { status: 'granted', grant_id: grantId }
  // Not countersigned: refused, and the grant stays pending
  await granted.peer.send({ type: SIGNOFF_TYPES.ack, thid: granted.requestId, body, attachments: [vc(granted.issued)] })
  await granted.peer.send({ type: SIGNOFF_TYPES.ack, thid: granted.requestId, body, attachments: [vc(credential)] })
  expect((await activated).grant).toMatchObject({ grantId, status: 'active', credential })

  // The requester revokes it: only its own did:web's key counts, and only for the request it came from
  const revoke = { type: SIGNOFF_TYPES.revoke, body: { grant_id: grantId, request_id: granted.requestId } }
  await granted.peer.send(revoke, proof('proof', makeDidWeb(requester.did).signer))
  await expect(granted.peer.next('/ack')).rejects.toThrow(SignoffProblem.keyBinding)
  await granted.peer.send({ ...revoke, body: { ...revoke.body, request_id: 'other' } }, proof('proof'))
  await expect(granted.peer.next('/ack')).rejects.toThrow(SignoffProblem.keyBinding)
  await expect(findGrant(principalWallet.context, grantId)).resolves.toMatchObject({ status: 'active' })
  const revoked = changed('revoked')
  await granted.peer.send(revoke, proof('proof'))
  expect((await revoked).grant).toMatchObject({ status: 'revoked', revokedBy: 'requester', revokedStatus: 'active' })
})

test('a refusal that comes after the wallet stopped waiting fails the grant', async () => {
  const granted = await grant()
  stopWaiting(granted)
  const failed = changed('failed')
  const body = { code: SignoffProblem.timeout, comment: 'the agent did not accept' }
  await granted.peer.send({ type: PROBLEM_REPORT_TYPE, pthid: granted.requestId, body })
  expect((await failed).grant).toMatchObject({ grantId: granted.issued.id, status: 'failed' })
})

test('an acceptance is refused for a delegation that is not the principal’s, or has no status', async () => {
  const granted = await grant()
  const chain = principal.chain.map((c) => Buffer.from(c).toString('base64'))
  const ask = async (who: string, credential: JsonObject = granted.issued) =>
    (
      await begin(agentWallet, 'cawg.delegate', { mode: 'accept', delegation: { ...granted.delegation, principal: who } }, [
        vc(credential),
        { id: 'principal_x5c', data: { json: chain } },
      ])
    ).started
  await expect(ask('mailto:mallory@example.com')).rejects.toMatchObject({ code: SignoffProblem.delegationInvalid })
  await expect(ask('mailto:pat@example.com', { ...granted.issued, validUntil: iso(21) })).rejects.toMatchObject({
    code: SignoffProblem.delegationInvalid,
  })
  statusDecision = 'unknown'
  try {
    await expect(ask('mailto:pat@example.com')).rejects.toMatchObject({ code: SignoffProblem.statusUnavailable })
  } finally {
    statusDecision = 'active'
  }
  stopWaiting(granted)
})
