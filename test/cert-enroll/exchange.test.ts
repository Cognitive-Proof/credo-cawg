// Whole enrollments: this package's wallet, and a CA that the test plays.
import { type Agent, DidKey, EventEmitter, Kms } from '@credo-ts/core'
import { WebSocketServer } from 'ws'

import {
  CA_PROOF_ID,
  CAWG_CERTIFICATE_REVOKED_EVENT,
  type CawgCertificate,
  type CawgCertificateRevokedEvent,
  CawgSignoffRequesterModule,
  CERT_ENROLL_TYPES,
  CertEnrollment,
  CertEnrollModule,
  type CertEnrollOptions,
  CertEnrollProblem,
  didKeyMethod,
  ed25519Jwk,
  findCawgCertificates,
  type JsonObject,
  keyFingerprint,
  PROOF_STATEMENT_TYPE,
  revokeCertificate,
  type StatusDecision,
  verifyProof,
} from '../../src/index.js'
import { makeAgent, makeCa, makeDidWeb, makePeer, takeTypes } from '../agents.js'

const email = 'pat@example.com'
const caDid = makeDidWeb('did:web:ca.example')
const nonce = Buffer.alloc(32, 5).toString('base64url')

let caAgent: Agent
let wallet: Agent
let status: StatusDecision = 'active'
let ca: Awaited<ReturnType<typeof makeCa>>

beforeAll(async () => {
  const server = new WebSocketServer({ port: 0 })
  caAgent = makeAgent({ peer: new CawgSignoffRequesterModule() }, server)
  wallet = makeAgent({ enroll: new CertEnrollModule({
      trust: { resolveDid: async () => caDid.document, certificateStatus: async () => status },
    }) })
  takeTypes(caAgent, [CERT_ENROLL_TYPES.request, CERT_ENROLL_TYPES.response, CERT_ENROLL_TYPES.ack, CERT_ENROLL_TYPES.decline, CERT_ENROLL_TYPES.revoke])
  await caAgent.initialize()
  await wallet.initialize()
  ca = await makeCa(caAgent)
})
afterAll(async () => {
  await wallet?.shutdown()
  await caAgent?.shutdown()
})

/** Starts an enrollment, up to the challenge. */
async function begin(
  method: 'email-code' | 'enrollment' | 'renewal',
  options: Partial<CertEnrollOptions> = {},
  challenge: JsonObject = {},
  signer = caDid.signer
) {
  const peer = await makePeer(caAgent, 'cawg.cert-enroll')
  const started = CertEnrollment.start(wallet.context, {
    invitationUrl: peer.url,
    email,
    acceptedRoots: [ca.fingerprint],
    trustedCas: [caDid.did],
    ...options,
  })
  started.catch(() => undefined)
  const request = await peer.next('/request')
  await peer.send(
    {
      type: CERT_ENROLL_TYPES.challenge,
      thid: request.id,
      body: {
        ca_did: caDid.did,
        nonce,
        method,
        alg: ['EdDSA'],
        ...(method === 'email-code' ? { sent_to: email } : {}),
        ...challenge,
      },
    },
    { signer, type: PROOF_STATEMENT_TYPE, id: CA_PROOF_ID }
  )
  const didKey = request.text('key')!
  const issue = async (body: JsonObject = {}) => {
    const jwk = Kms.PublicJwk.fromPublicJwk(ed25519Jwk(didKey))
    expect(new DidKey(jwk).did).toBe(didKey)
    const leaf = await ca.issue(jwk, email)
    const chain = `${leaf.toString('pem')}\n${ca.root.toString('pem')}\n`
    await peer.send({
      type: CERT_ENROLL_TYPES.issue,
      thid: request.id,
      body: {
        serial: leaf.data.serialNumber.toLowerCase().replace(/^0+/, ''),
        not_after: leaf.data.notAfter.toISOString().replace(/\.\d+Z$/, 'Z'),
        ...body,
      },
      attachments: [
        {
          id: 'chain',
          media_type: 'application/pem-certificate-chain',
          data: { base64: Buffer.from(chain).toString('base64url') },
        },
      ],
    })
  }
  return { peer, started, request, didKey, issue }
}

const provesKey = (message: Awaited<ReturnType<Awaited<ReturnType<typeof makePeer>>['next']>>, didKey: string) =>
  verifyProof(
    caAgent.context,
    message.plaintext,
    { kid: didKeyMethod(didKey), x: ed25519Jwk(didKey).x },
    { type: PROOF_STATEMENT_TYPE, id: 'proof' }
  )

test('email-code: the person approves the CA, then the code gets the certificate', async () => {
  const { peer, started, didKey, issue } = await begin('email-code', { trustedCas: [] })
  const { enrollment, step } = await started
  const fingerprint = keyFingerprint(didKey)
  expect(step).toEqual({ step: 'approve-ca', ca: 'ca.example', caDid: caDid.did, fingerprint })
  await expect(enrollment.submitCode('482910', { matchesEmail: true })).rejects.toThrow('not approved')
  await expect(enrollment.approveCa()).resolves.toEqual({ step: 'code', ca: 'ca.example', fingerprint, sentTo: email })
  await expect(enrollment.submitCode('482910', {} as never)).rejects.toThrow('Confirm that the email')

  const submitted = enrollment.submitCode('482 910', { matchesEmail: true })
  const response = await peer.next('/response')
  expect(response.body).toEqual({ nonce, code: '482910' })
  await expect(provesKey(response, didKey)).resolves.toBe(true)
  await issue()
  const issued = await submitted
  expect(issued).toMatchObject({ step: 'issued', certificate: { email, didKey, caDid: caDid.did, method: 'email-code' } })
  const ack = await peer.next('/ack')
  expect(ack.body).toEqual({ serial: issued.step === 'issued' && issued.certificate.serial })
  expect((await findCawgCertificates(wallet.context)).map((c) => c.didKey)).toContain(didKey)
  await enrollment.close()
})

test('enrollment: waits for the person to confirm the fingerprint on the website', async () => {
  const { peer, started, request, didKey, issue } = await begin('enrollment')
  const { enrollment, step } = await started
  const fingerprint = keyFingerprint(didKey)
  expect(step).toEqual({ step: 'confirm', ca: 'ca.example', fingerprint })
  expect((await peer.next('/response')).body).toEqual({ nonce })
  const waiting = enrollment.waitForIssue()
  await peer.send({ type: CERT_ENROLL_TYPES.status, thid: request.id, body: { state: 'awaiting-confirmation', fingerprint } })
  await issue()
  await expect(waiting).resolves.toMatchObject({ step: 'issued' })
  await enrollment.close()
})

test('a CA that shows another fingerprint is refused', async () => {
  const { peer, started, request } = await begin('enrollment')
  const { enrollment } = await started
  const waiting = expect(enrollment.waitForIssue()).rejects.toMatchObject({ code: CertEnrollProblem.notConfirmed })
  await peer.next('/response')
  const fingerprint = '0000 0000 0000 0000 0000 0000 0000 0000'
  await peer.send({ type: CERT_ENROLL_TYPES.status, thid: request.id, body: { state: 'awaiting-confirmation', fingerprint } })
  await waiting
  await enrollment.close()
})

test.each([
  ['signed by another key', {}, makeDidWeb(caDid.did).signer, CertEnrollProblem.caUnverified],
  ['naming another CA', { ca_did: 'did:web:elsewhere.example' }, caDid.signer, CertEnrollProblem.caUnverified],
  ['with a short nonce', { nonce: 'n-1' }, caDid.signer, CertEnrollProblem.unexpectedMessage],
  ['with an unknown field', { note: 'hello' }, caDid.signer, CertEnrollProblem.unexpectedMessage],
])('a challenge %s is refused before anything is sent', async (_, change, signer, code) => {
  const { peer, started } = await begin('email-code', {}, change, signer)
  await expect(started).rejects.toMatchObject({ code })
  peer.close()
})

test('an issue that misstates its certificate is refused, and nothing is stored', async () => {
  const { peer, started, didKey, issue } = await begin('email-code')
  const { enrollment } = await started
  const submitted = expect(enrollment.submitCode('482910', { matchesEmail: true })).rejects.toMatchObject({
    code: CertEnrollProblem.chainMismatch,
  })
  await peer.next('/response')
  await issue({ serial: '1' })
  await submitted
  expect((await findCawgCertificates(wallet.context)).map((c) => c.didKey)).not.toContain(didKey)
  await enrollment.close()
})

describe('a certificate the wallet has', () => {
  /** One from an enrollment, with the CA's connection kept or not. */
  async function enrolled(options: Partial<CertEnrollOptions> = {}) {
    const { peer, started, issue } = await begin('email-code', options)
    const { enrollment } = await started
    const submitted = enrollment.submitCode('482910', { matchesEmail: true })
    await peer.next('/response')
    await issue()
    const step = await submitted
    await peer.next('/ack')
    await enrollment.close()
    if (step.step !== 'issued') throw new Error(step.step)
    return { peer, certificate: step.certificate }
  }
  const stored = async (certificate: CawgCertificate) =>
    (await findCawgCertificates(wallet.context)).find((c) => c.didKey === certificate.didKey)

  test('is renewed: both keys sign, nobody is asked anything, and the old one stays', async () => {
    const { certificate: old } = await enrolled()
    const { peer, started, request, didKey, issue } = await begin('renewal', { renews: old, trustedCas: [] })
    expect(request.body).toMatchObject({ renews: old.serial, key: didKey })
    expect(didKey).not.toBe(old.didKey)
    const response = await peer.next('/response')
    expect(response.body).toEqual({ nonce })
    const verify = (did: string, id: string) =>
      verifyProof(
        caAgent.context,
        response.plaintext,
        { kid: didKeyMethod(did), x: ed25519Jwk(did).x },
        { type: PROOF_STATEMENT_TYPE, id, proofIds: ['proof', 'prior-proof'] }
      )
    await expect(verify(didKey, 'proof')).resolves.toBe(true)
    await expect(verify(old.didKey, 'prior-proof')).resolves.toBe(true)
    await issue()
    const { enrollment, step } = await started
    expect(step).toMatchObject({ step: 'issued', certificate: { didKey, renews: old.serial, method: 'renewal' } })
    await enrollment.close()
    await expect(stored(old)).resolves.toEqual(old)
  })

  test('is not renewed by another CA, for another email, or once revoked', async () => {
    const { certificate } = await enrolled()
    const elsewhere = await begin('renewal', { renews: { ...certificate, caDid: 'did:web:other.example' } })
    await expect(elsewhere.started).rejects.toMatchObject({ code: CertEnrollProblem.caUnverified })
    const start = (renews: CawgCertificate) =>
      CertEnrollment.start(wallet.context, { invitationUrl: 'https://x.example', email, acceptedRoots: [], renews })
    await expect(start({ ...certificate, email: 'sam@example.com' })).rejects.toThrow('is for sam@example.com')
    const revoked = { by: 'ca' as const, at: '', status: 'revoked' as const }
    await expect(start({ ...certificate, revoked })).rejects.toThrow('was revoked')
  })

  test('a challenge to renew is refused when nothing is renewed', async () => {
    const { started } = await begin('renewal')
    await expect(started).rejects.toMatchObject({ code: CertEnrollProblem.unexpectedMessage })
  })

  test('is revoked by the wallet, and what the CRL says is kept with it', async () => {
    const { certificate } = await enrolled()
    const revoke = async (acked = certificate.serial) => {
      const peer = await makePeer(caAgent, 'cawg.cert-enroll')
      const revoking = revokeCertificate(wallet.context, certificate, { invitationUrl: peer.url, reason: 'keyCompromise' })
      revoking.catch(() => undefined)
      const message = await peer.next('/revoke')
      expect(message.body).toEqual({ serial: certificate.serial, reason: 'keyCompromise' })
      await expect(provesKey(message, certificate.didKey)).resolves.toBe(true)
      await peer.send({ type: CERT_ENROLL_TYPES.ack, thid: message.id, body: { serial: acked } })
      return revoking
    }
    await expect(revoke('ff')).rejects.toThrow('another certificate')
    expect((await stored(certificate))?.revoked).toBeUndefined()
    await expect(revoke()).resolves.toMatchObject({ revoked: { by: 'wallet', status: 'active' } })
    status = 'revoked'
    try {
      await expect(revoke()).resolves.toMatchObject({ revoked: { status: 'revoked' } })
    } finally {
      status = 'active'
    }
    expect((await stored(certificate))?.revoked).toMatchObject({ reason: 'keyCompromise', status: 'revoked' })
  })

  test('is revoked by the CA, on the connection it was issued on and by a key of its did:web', async () => {
    const { peer, certificate } = await enrolled({ keepConnection: true })
    const { peer: other, certificate: another } = await enrolled({ keepConnection: true })
    const events = wallet.context.dependencyManager.resolve(EventEmitter)
    const heard: CawgCertificate[] = []
    events.on<CawgCertificateRevokedEvent>(CAWG_CERTIFICATE_REVOKED_EVENT, (e) => void heard.push(e.payload.certificate))
    const revoke = (from: typeof peer, signer = caDid.signer) =>
      from.send(
        { type: CERT_ENROLL_TYPES.revoke, body: { serial: certificate.serial, reason: 'privilegeWithdrawn' } },
        { signer, type: PROOF_STATEMENT_TYPE, id: 'proof' }
      )
    await revoke(peer, makeDidWeb(caDid.did).signer)
    await expect(peer.next('/ack')).rejects.toThrow(CertEnrollProblem.keyBinding)
    await revoke(other)
    await expect(other.next('/ack')).rejects.toThrow(CertEnrollProblem.keyBinding)
    expect(heard).toEqual([])
    await revoke(peer)
    await vi.waitFor(() => expect(heard).toHaveLength(1), 5000)
    expect(heard[0]).toMatchObject({ serial: certificate.serial, revoked: { by: 'ca', reason: 'privilegeWithdrawn' } })
    expect((await stored(another))?.revoked).toBeUndefined()
  })
})
