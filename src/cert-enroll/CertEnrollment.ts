// One certificate enrollment, as a wallet's screens drive it:
//
//   const { enrollment, step } = await CertEnrollment.start(agentContext, { invitationUrl, email, acceptedRoots })
//   step.step === 'approve-ca' → the CA proved it is step.ca, but isn't in `trustedCas`: ask the person, then
//                                enrollment.approveCa() → the next step
//   step.step === 'code'       → show step.ca and step.fingerprint beside the code field. The person confirms that both
//                                match the email: enrollment.submitCode(code, { matchesEmail: true }) → the next step
//   step.step === 'confirm'    → show step.fingerprint big; enrollment.waitForIssue() → issued, once the person
//                                confirmed it on the CA's website
//   step.step === 'issued'     → step.certificate is checked, stored and acked
//
// With `renews`, a certificate the wallet holds, the CA usually asks for nothing: the first step is then `issued`.
// `revokeCertificate` revokes one.
//
// Spec: CAWG Certificate Enrollment 1.0, draft revision 3. The CA's integration brief:
// ca-example-cawg/docs/wallet-integration.md.
import { type AgentContext, DidKey, Kms, TypedArrayEncoder, X509Api } from '@credo-ts/core'
import {
  type DidCommConnectionRecord,
  DidCommConnectionsApi,
  DidCommOutOfBandApi,
  type DidCommOutOfBandRecord,
  type DidCommV2PlaintextMessage,
} from '@credo-ts/didcomm'

import { didWebName, verifyDidWebProof } from '../common/didWeb.js'
import { attachmentBase64, MessageError, type MessageShape, type ReceivedMessage } from '../common/messages.js'
import { attachProof, didKeyMethod, ed25519Jwk, type ProofSigner } from '../common/proof.js'
import { CertEnrollModule, type CertEnrollReceived } from './CertEnrollModule.js'
import {
  type CawgCertificate,
  CertificateChainError,
  checkIssueBody,
  checkIssuedChain,
  pemCertificates,
  saveCawgCertificate,
  updateCawgCertificate,
} from './certificates.js'
import {
  CA_PROOF_ID,
  CERT_ENROLL_GOAL_CODE,
  CERT_ENROLL_TYPES,
  CertEnrollProblem,
  keyFingerprint,
  PRIOR_PROOF_ID,
  PROBLEM_REPORT_TYPE,
  PROOF_ID,
  PROOF_STATEMENT_TYPE,
  type RevocationReason,
} from './protocol.js'

/** How long to wait for the CA to answer a message. */
export const CERT_ENROLL_REPLY_MS = 60_000
/** How long the whole exchange may take, the person included: the request's `expires_time`. */
export const CERT_ENROLL_EXCHANGE_MS = 60 * 60_000

/** The longest a challenge may wait for its response, in seconds. */
const MAX_CHALLENGE_SECONDS = { 'email-code': 600, enrollment: 900, renewal: 900 } as const
/** How long a `revoke` may take to arrive, in seconds. */
const REVOKE_SECONDS = 3600
type Method = keyof typeof MAX_CHALLENGE_SECONDS

/** `ca` is the CA's domain, proved; `fingerprint` is that of the wallet's own key. */
export type CertEnrollStep =
  /** The CA is not one the wallet trusts already: ask the person whether to go on with it. */
  | { step: 'approve-ca'; ca: string; caDid: string; fingerprint: string }
  /** Ask for the code emailed to `sentTo`, and whether the email names this `ca` and `fingerprint`; `retry` says why the
   *  last code was refused. */
  | { step: 'code'; ca: string; fingerprint: string; sentTo: string; retry?: string }
  /** Show `fingerprint`: the person compares it with the CA's website and confirms there. */
  | { step: 'confirm'; ca: string; fingerprint: string }
  | { step: 'issued'; certificate: CawgCertificate }

export interface CertEnrollOptions {
  invitationUrl: string
  /** For a web enrollment, the email verified on the CA's website. */
  email: string
  /** base64url(SHA-256(DER)) of the CA roots the wallet trusts. */
  acceptedRoots: string[]
  /** The did:web of each CA to go on with without asking the person. */
  trustedCas?: string[]
  /** Renews this certificate: the same email, a new key. The old certificate is not revoked, and its key is kept: the
   *  grants made with it need both. The invitation must be the same CA's. */
  renews?: CawgCertificate
  /** Keeps the connection to the CA after the certificate is issued, to hear when the CA revokes it. The app then has a
   *  connection that is not a contact. Without it, the CA's CRL says the same. */
  keepConnection?: boolean
}

/** The CA refused (its problem report), or the wallet refused the certificate. Show `message` to the person. */
export class CertEnrollError extends Error {
  public constructor(
    message: string,
    public readonly code?: string
  ) {
    super(message)
  }
}

export const isCertEnrollInvitation = (goalCode?: string) => goalCode === CERT_ENROLL_GOAL_CODE

interface Challenge {
  caDid: string
  nonce: string
  method: Method
  sentTo: string
  /** `expires_time`: when the response must have arrived. */
  expiresTime: number
}

export class CertEnrollment {
  private finished = false
  private threadId = ''
  private challenge?: Challenge
  private caApproved = false

  private constructor(
    private readonly agentContext: AgentContext,
    private readonly options: CertEnrollOptions,
    private readonly outOfBandRecord: DidCommOutOfBandRecord,
    private readonly connection: DidCommConnectionRecord,
    private readonly key: { keyId: string; publicJwk: Kms.PublicJwk; didKey: string },
    /** The request's `expires_time`: nothing in the exchange may outlast it. */
    private readonly deadline: number
  ) {}

  private get module() {
    return this.agentContext.dependencyManager.resolve(CertEnrollModule)
  }

  /** The key being certified, as a did:key. */
  public get didKey() {
    return this.key.didKey
  }

  /** Accepts the invitation, makes a new Ed25519 key, sends the request with its CSR, and returns what the CA's
   *  challenge asks for. */
  public static async start(
    agentContext: AgentContext,
    options: CertEnrollOptions
  ): Promise<{ enrollment: CertEnrollment; step: CertEnrollStep }> {
    const deps = agentContext.dependencyManager
    const email = options.email.trim()
    if (!/^[^\s@]+@[^\s@]+$/.test(email)) throw new CertEnrollError(`${options.email} is not an email address`)
    const { renews } = options
    if (renews && renews.email.toLowerCase() !== email.toLowerCase()) {
      throw new CertEnrollError(`The certificate to renew is for ${renews.email}, not ${email}`)
    }
    if (renews && (renews.revoked || Date.parse(renews.notAfter) <= Date.now())) {
      throw new CertEnrollError('That certificate has expired or was revoked. Get a new one instead')
    }

    const { outOfBandRecord, connectionRecord } = await deps
      .resolve(DidCommOutOfBandApi)
      .receiveInvitationFromUrl(options.invitationUrl, { label: 'Wallet' })
    const invitation = outOfBandRecord.outOfBandInvitation
    if (!isCertEnrollInvitation(invitation.goalCode)) {
      throw new CertEnrollError('This invitation is not for certificate enrollment')
    }
    if (!connectionRecord) throw new CertEnrollError('Could not connect to the certificate authority')

    // The key to certify: Ed25519, new for every enrollment (the CA certifies a key for one identity only)
    const kms = deps.resolve(Kms.KeyManagementApi)
    const created = await kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })
    const publicJwk = Kms.PublicJwk.fromPublicJwk(created.publicJwk)
    publicJwk.keyId = created.keyId
    const key = { keyId: created.keyId, publicJwk, didKey: new DidKey(publicJwk).did }

    const csr = await deps
      .resolve(X509Api)
      .createCertificateSigningRequest({ subjectPublicKey: publicJwk, subject: { commonName: `mailto:${email}` } })

    const enrollment = new CertEnrollment(
      agentContext,
      { ...options, email },
      outOfBandRecord,
      connectionRecord,
      key,
      Math.floor((Date.now() + CERT_ENROLL_EXCHANGE_MS) / 1000)
    )
    try {
      const request = await enrollment.send({
        type: CERT_ENROLL_TYPES.request,
        pthid: invitation.id,
        body: {
          profile: 'participant',
          identifier: `mailto:${email}`,
          key: key.didKey,
          // The CA uses `enrollment` for an invitation from its website, `email-code` for a public one
          proofing: ['enrollment', 'email-code'],
          ...(renews ? { renews: renews.serial } : {}),
        },
        attachments: [
          {
            id: 'csr',
            media_type: 'application/pkcs10',
            data: { base64: attachmentBase64(csr.rawCertificateRequest) },
          },
        ],
      })
      enrollment.threadId = request.id
      const received = await enrollment.next(CERT_ENROLL_REPLY_MS)
      if (received.kind !== 'challenge') throw unexpected(received, 'a challenge')
      enrollment.challenge = await enrollment.checkChallenge(received.message)
      return { enrollment, step: await enrollment.trustStep() }
    } catch (error) {
      await enrollment.close()
      throw error
    }
  }

  /** `approve-ca`: the person goes on with this CA. */
  public async approveCa(): Promise<CertEnrollStep> {
    this.caApproved = true
    return this.trustStep()
  }

  /** `email-code`: sends the code the person typed. `matchesEmail` says that they confirmed that the email names the
   *  CA's domain and the fingerprint shown beside the code field: otherwise somebody else may be asking for a
   *  certificate with their address. */
  public async submitCode(code: string, confirmation: { matchesEmail: true }): Promise<CertEnrollStep> {
    const { method, sentTo, caDid } = this.trusted()
    if (method !== 'email-code') throw new CertEnrollError('The certificate authority did not ask for a code')
    if (confirmation?.matchesEmail !== true) {
      throw new CertEnrollError('Confirm that the email names the same certificate authority and fingerprint first')
    }
    await this.respond({ code: code.replace(/[\s-]+/g, '').toUpperCase() })
    const next = await this.next(CERT_ENROLL_REPLY_MS)
    if (next.kind === 'problem' && next.code === CertEnrollProblem.wrongCode) {
      const retry = next.comment || 'That code is not right'
      return { step: 'code', ca: didWebName(caDid), fingerprint: this.fingerprint, sentTo, retry }
    }
    if (next.kind !== 'issue') throw unexpected(next, 'the certificate')
    return this.accept(next.message)
  }

  /** `enrollment`: waits for the person to confirm the fingerprint on the website, then for the certificate. */
  public async waitForIssue(): Promise<CertEnrollStep> {
    this.trusted()
    for (;;) {
      const next = await this.next(this.deadline * 1000 - Date.now())
      if (next.kind === 'status') {
        this.check(next.message, { body: ['state', 'fingerprint'] })
        if (next.message.body.fingerprint !== this.fingerprint) {
          await this.refuse(
            CertEnrollProblem.notConfirmed,
            `The certificate authority shows ${String(next.message.body.fingerprint)}, which is not this wallet's key`
          )
        }
        continue
      }
      if (next.kind !== 'issue') throw unexpected(next, 'the certificate')
      return this.accept(next.message)
    }
  }

  /** The fingerprint of the key being certified. */
  public get fingerprint() {
    return keyFingerprint(this.key.didKey)
  }

  /** Checks the challenge: first who sent it, then what it asks. */
  private async checkChallenge(message: ReceivedMessage): Promise<Challenge> {
    const { ca_did: caDid, nonce, method, alg, sent_to: sentTo } = message.body
    try {
      message.checkTimes({ deadline: this.deadline })
      if (typeof caDid !== 'string') throw new Error('the challenge names no certificate authority')
      if (this.options.renews?.caDid && this.options.renews.caDid !== caDid) {
        throw new Error(`${caDid} did not issue the certificate to renew`)
      }
      await verifyDidWebProof(
        this.agentContext,
        this.module.trust(this.agentContext).resolveDid,
        message.plaintext,
        caDid,
        { type: PROOF_STATEMENT_TYPE, id: CA_PROOF_ID }
      )
    } catch (error) {
      const code = error instanceof MessageError ? problemOf(error) : CertEnrollProblem.caUnverified
      return this.refuse(code, `The certificate authority could not be verified: ${(error as Error).message}`)
    }
    const known = typeof method === 'string' && Object.hasOwn(MAX_CHALLENGE_SECONDS, method)
    if (!known || (method === 'renewal' && !this.options.renews)) {
      return this.refuse(
        CertEnrollProblem.unexpectedMessage,
        `The certificate authority asked for ${String(method)}, which this wallet can't do`
      )
    }
    const byCode = method === 'email-code'
    this.check(
      message,
      { body: ['ca_did', 'nonce', 'method', 'alg', ...(byCode ? ['sent_to'] : [])], attachments: [CA_PROOF_ID] },
      MAX_CHALLENGE_SECONDS[method as Method]
    )
    if (typeof nonce !== 'string' || !/^[\w-]{42}[AEIMQUYcgkosw048]$/.test(nonce)) {
      return this.refuse(CertEnrollProblem.unexpectedMessage, 'The challenge has no usable nonce')
    }
    if (!Array.isArray(alg) || !alg.includes('EdDSA')) {
      return this.refuse(CertEnrollProblem.unexpectedMessage, 'The certificate authority does not take EdDSA')
    }
    return {
      caDid: caDid as string,
      nonce,
      method: method as Method,
      sentTo: typeof sentTo === 'string' ? sentTo : this.options.email,
      expiresTime: message.expiresTime,
    }
  }

  /** What comes after the challenge: nothing is sent to a CA that the wallet or the person doesn't trust. */
  private async trustStep(): Promise<CertEnrollStep> {
    if (!this.challenge) throw new CertEnrollError('There is no challenge to answer')
    const { caDid, method, sentTo } = this.challenge
    const ca = didWebName(caDid)
    const { fingerprint } = this
    // The CA that issued the certificate to renew was approved then
    const trusted = this.options.trustedCas?.includes(caDid) || this.options.renews?.caDid === caDid
    if (!this.caApproved && !trusted) return { step: 'approve-ca', ca, caDid, fingerprint }
    this.caApproved = true
    if (method === 'email-code') return { step: 'code', ca, fingerprint, sentTo }
    await this.respond({})
    if (method === 'renewal') {
      const next = await this.next(CERT_ENROLL_REPLY_MS)
      if (next.kind !== 'issue') throw unexpected(next, 'the certificate')
      return this.accept(next.message)
    }
    return { step: 'confirm', ca, fingerprint }
  }

  private trusted(): Challenge {
    if (!this.challenge || !this.caApproved) throw new CertEnrollError('The certificate authority is not approved yet')
    return this.challenge
  }

  /** The CA's next message in this exchange. */
  private async next(ms: number): Promise<CertEnrollReceived> {
    const until = Date.now() + ms
    for (;;) {
      const received = await this.module.next(this.connection.id, Math.max(0, until - Date.now()))
      if (received.kind === 'problem' || received.message.threadId === this.threadId) return received
    }
  }

  /** Checks a message's times and shape, and refuses it if they don't hold. */
  private check(message: ReceivedMessage, shape: MessageShape, longest?: number) {
    try {
      message.checkTimes({ deadline: this.deadline, longest })
      message.checkShape(shape)
    } catch (error) {
      if (!(error instanceof MessageError)) throw error
      throw new CertEnrollError(`The certificate authority sent a message this wallet refuses: ${error.message}`, problemOf(error))
    }
  }

  private send(
    msg: { type: string; body: Record<string, unknown> } & Pick<DidCommV2PlaintextMessage, 'thid' | 'pthid' | 'attachments'>,
    expiresTime = this.deadline,
    finish?: (addressed: DidCommV2PlaintextMessage) => Promise<DidCommV2PlaintextMessage>
  ) {
    return this.module.send(this.agentContext, this.connection, { ...msg, expires_time: expiresTime }, finish)
  }

  /** Ends the exchange with a problem report. */
  private async refuse(code: string, comment: string): Promise<never> {
    await this.send({ type: PROBLEM_REPORT_TYPE, pthid: this.threadId, body: { code, comment } }).catch(() => undefined)
    throw new CertEnrollError(comment, code)
  }

  /** The person doesn't go on, for example because the email doesn't match. Then `close`. */
  public async decline(reason = 'declined by the wallet user') {
    if (!this.finished) await this.send({ type: CERT_ENROLL_TYPES.decline, thid: this.threadId, body: { reason } })
  }

  /** Ends the exchange: removes the connection to the CA (but see `keepConnection`), and the key if no certificate was
   *  stored for it. */
  public async close() {
    const deps = this.agentContext.dependencyManager
    this.module.close(this.connection.id)
    if (this.finished && this.options.keepConnection) return
    await deps
      .resolve(DidCommConnectionsApi)
      .deleteById(this.connection.id)
      .catch(() => undefined)
    await deps
      .resolve(DidCommOutOfBandApi)
      .deleteById(this.outOfBandRecord.id)
      .catch(() => undefined)
    if (!this.finished) {
      await deps
        .resolve(Kms.KeyManagementApi)
        .deleteKey({ keyId: this.key.keyId })
        .catch(() => undefined)
    }
  }

  private async respond(extra: Record<string, unknown>) {
    const { nonce, expiresTime } = this.trusted()
    if (Date.now() / 1000 >= expiresTime) {
      throw new CertEnrollError('The certificate authority’s challenge has expired. Start again', CertEnrollProblem.expired)
    }
    return this.send(
      { type: CERT_ENROLL_TYPES.response, thid: this.threadId, body: { nonce, ...extra } },
      this.deadline,
      async (msg) => {
        const { renews } = this.options
        const proofIds = renews ? [PROOF_ID, PRIOR_PROOF_ID] : [PROOF_ID]
        const proof = { type: PROOF_STATEMENT_TYPE, proofIds }
        const proved = await attachProof(msg, keySigner(this.agentContext, this.key), { ...proof, id: PROOF_ID })
        if (!renews) return proved
        return attachProof(proved, keySigner(this.agentContext, renews), { ...proof, id: PRIOR_PROOF_ID })
      }
    )
  }

  /** Checks the issued chain; stores and acks it, or refuses it with a problem report. */
  private async accept(issue: ReceivedMessage): Promise<CertEnrollStep> {
    this.check(issue, { body: ['serial', 'not_after'], optionalBody: ['assurance'], attachments: ['chain'] })
    let chainPem: string
    let rootFingerprint: string
    try {
      try {
        chainPem = TypedArrayEncoder.toUtf8String(issue.bytes('chain') ?? new Uint8Array())
      } catch {
        throw new CertificateChainError('The certificate chain cannot be read')
      }
      rootFingerprint = await checkIssuedChain(this.agentContext, chainPem, {
        publicJwk: this.key.publicJwk,
        email: this.options.email,
        acceptedRoots: this.options.acceptedRoots,
      })
      checkIssueBody(pemCertificates(chainPem)[0], issue.body)
    } catch (error) {
      if (!(error instanceof CertificateChainError)) throw error
      return this.refuse(CertEnrollProblem.chainMismatch, error.message)
    }

    const { caDid, method } = this.trusted()
    const certificate: CawgCertificate = {
      serial: issue.text('serial') as string,
      chainPem,
      keyId: this.key.keyId,
      didKey: this.key.didKey,
      email: this.options.email,
      notAfter: issue.text('not_after') as string,
      assurance: issue.text('assurance'),
      method,
      rootFingerprint,
      caDid,
      issuedAt: new Date().toISOString(),
      ...(this.options.renews ? { renews: this.options.renews.serial } : {}),
      ...(this.options.keepConnection ? { connectionId: this.connection.id } : {}),
    }
    // Stored before the ack: once the CA has the ack, the wallet must not lose the certificate
    await saveCawgCertificate(this.agentContext, certificate)
    this.finished = true
    await this.send({ type: CERT_ENROLL_TYPES.ack, thid: this.threadId, body: { serial: certificate.serial } })
    return { step: 'issued', certificate }
  }
}

/** Signs with a key in the wallet's key store. */
function keySigner(agentContext: AgentContext, key: { keyId: string; didKey: string }): ProofSigner {
  const kms = agentContext.dependencyManager.resolve(Kms.KeyManagementApi)
  const expectedPublicJwk = ed25519Jwk(key.didKey)
  return {
    kid: didKeyMethod(key.didKey),
    sign: async (data) => (await kms.sign({ keyId: key.keyId, algorithm: 'EdDSA', data, expectedPublicJwk })).signature,
  }
}

/**
 * Revokes a certificate of this wallet: a `revoke` signed by its key, to the CA of `invitationUrl`, and the CA's ack that
 * it published it. Tell the person first that every grant made with the certificate stops working. Look at `revoked.status`
 * in the result: only `revoked` means that the CA's CRL says so, which is what others check.
 */
export async function revokeCertificate(
  agentContext: AgentContext,
  certificate: CawgCertificate,
  options: { invitationUrl: string; reason?: RevocationReason }
): Promise<CawgCertificate> {
  // Asked again as long as the CRL does not say it
  if (certificate.revoked?.status === 'revoked') return certificate
  const deps = agentContext.dependencyManager
  const { outOfBandRecord, connectionRecord } = await deps
    .resolve(DidCommOutOfBandApi)
    .receiveInvitationFromUrl(options.invitationUrl, { label: 'Wallet' })
  const module = deps.resolve(CertEnrollModule)
  const { reason } = options
  try {
    if (!isCertEnrollInvitation(outOfBandRecord.outOfBandInvitation.goalCode)) {
      throw new CertEnrollError('This invitation is not for certificate enrollment')
    }
    if (!connectionRecord) throw new CertEnrollError('Could not connect to the certificate authority')
    const expires_time = Math.floor(Date.now() / 1000) + REVOKE_SECONDS
    const body = { serial: certificate.serial, ...(reason ? { reason } : {}) }
    // Credo would add `pthid` to a connection's first message itself, but only after the proof, which covers it
    const invitation = outOfBandRecord.outOfBandInvitation.v2Invitation ?? outOfBandRecord.outOfBandInvitation
    const revoke = { type: CERT_ENROLL_TYPES.revoke, pthid: invitation.id, expires_time, body }
    const sent = await module.send(agentContext, connectionRecord, revoke, (msg) =>
      attachProof(msg, keySigner(agentContext, certificate), { type: PROOF_STATEMENT_TYPE, id: PROOF_ID })
    )
    const until = Date.now() + CERT_ENROLL_REPLY_MS
    for (;;) {
      const received = await module.next(connectionRecord.id, Math.max(0, until - Date.now()))
      if (received.kind === 'problem') throw unexpected(received, 'an ack')
      if (received.message.threadId !== sent.id) continue
      if (received.kind !== 'ack') throw unexpected(received, 'an ack')
      try {
        received.message.checkTimes({ deadline: expires_time })
        received.message.checkShape({ body: ['serial'] })
      } catch (error) {
        throw new CertEnrollError(`The certificate authority sent a message this wallet refuses: ${(error as Error).message}`)
      }
      if (received.message.body.serial !== certificate.serial) {
        throw new CertEnrollError('The certificate authority’s ack is for another certificate')
      }
      break
    }
  } finally {
    if (connectionRecord) {
      module.close(connectionRecord.id)
      await deps.resolve(DidCommConnectionsApi).deleteById(connectionRecord.id).catch(() => undefined)
    }
    await deps.resolve(DidCommOutOfBandApi).deleteById(outOfBandRecord.id).catch(() => undefined)
  }
  // An ack proves nothing about who sent it: the CRL does
  const chain = pemCertificates(certificate.chainPem)
  const status = await module.trust(agentContext).certificateStatus(chain).catch(() => 'unknown' as const)
  const revoked = { by: 'wallet' as const, at: new Date().toISOString(), reason, status }
  const change = (c: CawgCertificate): CawgCertificate => ({ ...c, revoked })
  return (await updateCawgCertificate(agentContext, certificate.didKey, change)) ?? change(certificate)
}

const problemOf = (error: MessageError) =>
  error.kind === 'expired' ? CertEnrollProblem.expired : CertEnrollProblem.unexpectedMessage

function unexpected(received: CertEnrollReceived, expected: string) {
  if (received.kind === 'problem') return new CertEnrollError(received.comment || received.code, received.code)
  if (received.kind === 'decline') {
    return new CertEnrollError(received.message.text('reason') ?? 'The certificate authority declined')
  }
  return new CertEnrollError(`The certificate authority sent ${received.kind} instead of ${expected}`)
}
