// The wallet side of one CAWG Sign-off 1.0 exchange (draft revision 3, DIDComm v2), started from a requester's
// invitation. The requester proves who it is on its `request`, or the wallet refuses:
//
// - `direct` (the person signs an asset): check the `request`, show it, answer with a signed `consent` (the X.509
//   chain, the consent credential cosigned), check and sign the `sign-request`, and finish on the `ack`.
// - `delegate` (the person grants an agent): check the scope, window and status authority, issue the delegation
//   credential in a signed `grant`, and keep it. It is pending until the `ack` brings it back countersigned, which can
//   take days when the agent is another wallet (that, notices and revocations: see CawgSignoffModule).
// - `accept` (the wallet is asked to be the agent): check the principal's delegation and certificate, countersign it in
//   a signed `acceptance`, and finish on the `ack`.
// - `delegated` (the wallet is the agent): check that the relayed delegation is one this wallet accepted, valid, not
//   revoked and covering the use; cosign consent within it, and sign.
import { type AgentContext, TypedArrayEncoder } from '@credo-ts/core'
import { DidCommConnectionService, type DidCommConnectionRecord, DidCommOutOfBandApi } from '@credo-ts/didcomm'

import { type CawgCertificate, findCawgCertificates, pemCertificates } from '../cert-enroll/certificates.js'
import { PROBLEM_REPORT_TYPE } from '../cert-enroll/protocol.js'
import { didWebName, verifyDidWebProof } from '../common/didWeb.js'
import { sameJson } from '../common/jcs.js'
import { DAY_SECONDS, isObject, MessageError, type MessageShape, type ReceivedMessage } from '../common/messages.js'
import { attachProof } from '../common/proof.js'
import {
  type CawgSignoffModule as SignoffModuleType,
  CawgSignoffModule,
  type SignoffReceived,
  SignoffTimeoutError,
} from './CawgSignoffModule.js'
import {
  checkRequest,
  checkWindow,
  issueDelegation,
  REQUEST_SHAPES,
  requireActive,
  type SignoffIdentity,
} from './checks.js'
import { addProof, type DidKeySigner, walletKeySigner } from './credentials.js'
import { findGrant, saveGrant, type SignoffGrant, updateGrant } from './grants.js'
import {
  type AnnouncedAssertion,
  type AssetInfo,
  type DelegationRequest,
  type Json,
  REQUESTER_PROOF_ID,
  SIGNOFF_GOAL_CODES,
  SIGNOFF_PROOF_TYPE,
  SIGNOFF_TYPES,
  type SignoffMode,
  type SignoffRequest,
  SignoffProblem,
} from './protocol.js'
import { checkAssertion, checkReference } from './checkedAssertions.js'
import { SignoffRefusal } from './refusal.js'
import { checkSigStructure, confirmIdentityAssertion, decodeSigStructure, type SignerPayloadInfo } from './sigStructure.js'
import { saveSignedAsset, type SignedAsset } from './signed.js'

/** How long the wallet waits for the `request` after accepting the invitation. */
export const SIGNOFF_REQUEST_MS = 60_000
/** After `consent`: the requester builds the manifest before it sends the `sign-request`. */
export const SIGNOFF_SIGN_REQUEST_MS = 5 * 60_000
/** After `signature` or `grant`: the `ack`. */
export const SIGNOFF_ACK_MS = 2 * 60_000

/** How long a `revoke` may take to arrive, in seconds. */
const REVOKE_SECONDS = 3600

export type SignoffStep = 'consent-sent' | 'signing' | 'signature-sent' | 'grant-sent' | 'acceptance-sent'

export type SignoffOutcome =
  | { status: 'signed'; manifestLabel?: string; assetSha256?: string; grantId?: string; signed: SignedAsset }
  | { status: 'granted'; grant: SignoffGrant }
  /** The grant is with the requester, whose agent has yet to accept it. SIGNOFF_GRANT_CHANGED_EVENT tells when it does. */
  | { status: 'pending'; grant: SignoffGrant }
  /** This wallet is now the agent: the countersigned delegation. */
  | { status: 'accepted'; grantId: string; credential: Json }
  | { status: 'declined' }

/** The exchange ended without the outcome: the wallet refused (`refused`), or the requester reported a problem. */
export class SignoffError extends Error {
  public constructor(
    message: string,
    public readonly code?: string,
    public readonly refused = false
  ) {
    super(message)
  }
}

const isSignoffGoal = (goalCode?: string) => (SIGNOFF_GOAL_CODES as readonly string[]).includes(goalCode ?? '')

/** The `request` as the wallet uses it. */
export function readRequest(message: ReceivedMessage): SignoffRequest {
  const { body } = message
  const thumb = message.attachment('thumb')
  const thumbBytes = message.bytes('thumb')
  const chain = message.json('principal_x5c')
  const list = <T>(value: unknown) => (Array.isArray(value) ? (value as T[]) : [])
  return {
    id: message.id,
    parentThreadId: message.parentThreadId,
    expiresAt: message.expiresTime * 1000,
    mode: String(body.mode),
    purpose: String(body.purpose),
    requesterDid: String(body.requester_did),
    challenge: String(body.challenge),
    asset: body.asset as AssetInfo | undefined,
    assertions: list<AnnouncedAssertion>(body.assertions),
    role: list<string>(body.role),
    x509: body.x509 as SignoffRequest['x509'],
    consentRef: body.consent === undefined ? undefined : String(body.consent),
    delegationRequest: body.delegation as DelegationRequest | undefined,
    thumbnail: thumbBytes
      ? { mediaType: thumb?.media_type ?? 'image/jpeg', base64: TypedArrayEncoder.toBase64(thumbBytes) }
      : undefined,
    consent: message.json<Json>('consent'),
    agreement: message.json<{ salt: string; agreement: unknown }>('agreement'),
    signerKey: body.signer_key === undefined ? undefined : String(body.signer_key),
    delegation: message.json<Json>('delegation'),
    principalChain:
      Array.isArray(chain) && chain.every((c): c is string => typeof c === 'string')
        ? chain.map((c) => TypedArrayEncoder.fromBase64(c))
        : undefined,
  }
}

/** The certificate to answer `request` with: in date, under a root the requester accepts; in `delegated` mode, the
 *  one for the delegation's agent key; with consent in `direct` mode, the one naming the consent's subject. */
export function chooseCertificate(request: SignoffRequest, certificates: CawgCertificate[], now = Date.now()) {
  const accepted = request.x509?.accepted_roots ?? []
  const usable = certificates.filter((c) => Date.parse(c.notAfter) > now && accepted.includes(c.rootFingerprint))
  if (request.signerKey) return usable.find((c) => c.didKey === request.signerKey)
  if (request.mode === 'delegated' || request.mode === 'accept') {
    const agentKey = (request.delegation?.credentialSubject as Json | undefined)?.id ?? request.delegationRequest?.agent
    return usable.find((c) => c.didKey === agentKey)
  }
  const subject = String((request.consent?.credentialSubject as Json | undefined)?.id ?? '').toLowerCase()
  if (request.mode === 'direct' && subject) {
    return usable.find((c) => `mailto:${c.email}`.toLowerCase() === subject) ?? usable[0]
  }
  return usable[0]
}

export class CawgSignoff {
  private finished = false
  private answered = false
  /** What this wallet signed, to confirm the identity assertion returned in `ack`. */
  private signedPayload?: { info: SignerPayloadInfo; signature: Uint8Array; request: ReceivedMessage; answer: Json }

  private constructor(
    private readonly agentContext: AgentContext,
    private readonly connection: DidCommConnectionRecord,
    /** The checked request. */
    public readonly request: SignoffRequest,
    /** The certificate the wallet answers with. */
    public readonly certificate: CawgCertificate
  ) {}

  private get module(): SignoffModuleType {
    return this.agentContext.dependencyManager.resolve(CawgSignoffModule)
  }

  private get signer(): DidKeySigner {
    return walletKeySigner(this.agentContext, this.certificate.keyId, this.certificate.didKey)
  }

  private get chain() {
    return pemCertificates(this.certificate.chainPem)
  }

  public get mode() {
    return this.request.mode as SignoffMode
  }

  /** Who asks, proved by a key of its did:web: its domain, with the port and path if it has them. */
  public get requester() {
    return didWebName(this.request.requesterDid)
  }

  /** What the wallet checks about the asset before it signs. At `preview`, say so: the thumbnail and the summaries are
   *  the requester's word. */
  public readonly assurance = 'preview' as const

  /** `delegate`: when the grant stops working, which is the certificate's end if that comes first. Show this date. */
  public get grantUsableUntil(): string | undefined {
    const until = this.request.delegationRequest?.valid_until
    if (this.mode !== 'delegate' || !until) return undefined
    return Date.parse(this.certificate.notAfter) < Date.parse(until) ? this.certificate.notAfter : until
  }

  private get deadline() {
    return Math.floor(this.request.expiresAt / 1000)
  }

  /**
   * Accepts the invitation, opens the WebSocket, waits for the `request` and checks it. Returns the exchange to show
   * the person; throws a SignoffError when the wallet refuses (it has sent the problem report) or nothing comes.
   */
  public static async start(agentContext: AgentContext, options: { invitationUrl: string }): Promise<CawgSignoff> {
    const deps = agentContext.dependencyManager
    const { outOfBandRecord, connectionRecord } = await deps
      .resolve(DidCommOutOfBandApi)
      .receiveInvitationFromUrl(options.invitationUrl.trim(), { label: 'Wallet' })
    const invitation = outOfBandRecord.outOfBandInvitation
    if (!isSignoffGoal(invitation.goalCode)) throw new SignoffError('This invitation is not for CAWG Sign-off')
    if (!connectionRecord) throw new SignoffError('Could not connect to the requester')

    const module = deps.resolve(CawgSignoffModule)
    module.open(connectionRecord.id)
    try {
      return await CawgSignoff.receive(agentContext, connectionRecord, invitation.id)
    } catch (error) {
      module.close(connectionRecord.id)
      throw error
    }
  }

  private static async receive(agentContext: AgentContext, connectionRecord: DidCommConnectionRecord, invitationId: string) {
    const module = agentContext.dependencyManager.resolve(CawgSignoffModule)
    const trust = module.trust(agentContext)
    await module.openSocket(agentContext, connectionRecord)
    const received = await module.next(connectionRecord.id, SIGNOFF_REQUEST_MS)
    if (received.kind !== 'request') throw unexpected(received, 'a request')
    const { message } = received

    const refuse = async (refusal: SignoffRefusal): Promise<never> => {
      await module
        .send(agentContext, connectionRecord, {
          type: PROBLEM_REPORT_TYPE,
          pthid: message.id,
          expires_time: Math.floor(Date.now() / 1000) + REVOKE_SECONDS,
          body: { code: refusal.code, comment: refusal.message },
        })
        .catch(() => undefined)
      throw new SignoffError(refusal.message, refusal.code, true)
    }

    let request: SignoffRequest
    try {
      await checkRequestMessage(agentContext, message, trust)
      request = readRequest(message)
    } catch (error) {
      return refuse(asRefusal(error))
    }

    const certificates = await findCawgCertificates(agentContext)
    const certificate = chooseCertificate(request, certificates)
    if (!certificate) {
      return refuse(
        request.mode === 'delegated' || request.mode === 'accept'
          ? new SignoffRefusal(
              SignoffProblem.delegationInvalid,
              'this wallet holds no certificate for the delegation’s agent key'
            )
          : new SignoffRefusal(
              SignoffProblem.untrustedCert,
              'this wallet has no CAWG certificate the requester accepts'
            )
      )
    }
    const self: SignoffIdentity = {
      didKey: certificate.didKey,
      emails: [certificate.email],
      rootFingerprint: certificate.rootFingerprint,
      trustedRoots: [...certificates.map((c) => c.rootFingerprint), ...(module.options.trustedRoots ?? [])],
    }
    try {
      await checkRequest(agentContext, request, self, { invitationId, trust })
    } catch (error) {
      return refuse(asRefusal(error))
    }
    return new CawgSignoff(agentContext, connectionRecord, request, certificate)
  }

  /** The person approved: sends `consent` (direct, delegated), `grant` (delegate) or `acceptance` (accept) and sees the
   *  exchange through. */
  public async approve(onStep?: (step: SignoffStep) => void): Promise<SignoffOutcome> {
    if (this.answered) throw new SignoffError('This request was already answered')
    this.answered = true
    try {
      if (Date.now() >= this.request.expiresAt) {
        return await this.refuse(SignoffProblem.expired, 'the request has expired')
      }
      if (this.mode === 'delegate') return await this.grant(onStep)
      if (this.mode === 'accept') return await this.accept(onStep)
      return await this.consent(onStep)
    } finally {
      this.finish()
    }
  }

  /** The person declined. */
  public async decline(reason = 'declined by the wallet user'): Promise<SignoffOutcome> {
    if (this.answered) throw new SignoffError('This request was already answered')
    this.answered = true
    try {
      await this.module.send(this.agentContext, this.connection, {
        type: SIGNOFF_TYPES.decline,
        thid: this.request.id,
        expires_time: this.deadline,
        body: { reason },
      })
      return { status: 'declined' }
    } finally {
      this.finish()
    }
  }

  /** Leaves the exchange without answering (the screen closed). */
  public cancel() {
    if (!this.answered) this.finish()
  }

  private finish() {
    if (this.finished) return
    this.finished = true
    this.module.close(this.connection.id)
  }

  private x5c() {
    return {
      id: 'x5c',
      media_type: 'application/pkix-cert',
      data: { json: this.chain.map((der) => TypedArrayEncoder.toBase64(der)) },
    }
  }

  private sendSigned(type: string, body: Json, attachments: unknown[]) {
    return this.module.send(
      this.agentContext,
      this.connection,
      { type, thid: this.request.id, expires_time: this.deadline, body, attachments: attachments as never },
      (msg) => attachProof(msg, this.signer, WALLET_PROOF)
    )
  }

  /** Checks the times and shape of a message in this exchange; refuses it if they don't hold. */
  private async check(message: ReceivedMessage, shape: MessageShape) {
    try {
      message.checkTimes({ deadline: this.deadline })
      message.checkShape(shape)
    } catch (error) {
      const { code, message: reason } = asRefusal(error)
      await this.refuse(code, reason)
    }
  }

  private async refuse(code: string, comment: string): Promise<never> {
    await this.module
      .send(this.agentContext, this.connection, {
        type: PROBLEM_REPORT_TYPE,
        pthid: this.request.id,
        expires_time: Math.floor(Date.now() / 1000) + REVOKE_SECONDS,
        body: { code, comment },
      })
      .catch(() => undefined)
    throw new SignoffError(comment, code, true)
  }

  private async consent(onStep?: (step: SignoffStep) => void): Promise<SignoffOutcome> {
    const signer = this.signer
    const attachments: unknown[] = [this.x5c()]
    if (this.request.delegation) {
      // The delegation this agent accepted goes back unchanged
      attachments.push({ id: 'delegation', media_type: 'application/vc', data: { json: this.request.delegation } })
    }
    if (this.request.consent) {
      attachments.push({
        id: 'consent',
        media_type: 'application/vc',
        data: { json: await addProof(this.request.consent, signer) },
      })
    }
    await this.sendSigned(
      SIGNOFF_TYPES.consent,
      { challenge: this.request.challenge, signer_key: signer.didKey },
      attachments
    )
    onStep?.('consent-sent')

    let wait = SIGNOFF_SIGN_REQUEST_MS
    for (;;) {
      const received = await this.module.next(this.connection.id, wait)
      if (received.kind === 'sign-request') {
        onStep?.('signing')
        await this.sign(received.message)
        onStep?.('signature-sent')
        wait = SIGNOFF_ACK_MS
      } else if (received.kind === 'ack' && received.message.threadId === this.request.id) {
        return this.confirm(received.message)
      } else if (received.kind === 'problem') {
        throw new SignoffError(`The requester reported a problem: ${received.comment}`, received.code)
      }
    }
  }

  /** Checks a `sign-request` and answers with the signature, or refuses it. It signs once: the same message again gets
   *  the same answer. */
  private async sign(message: ReceivedMessage) {
    if (message.threadId !== this.request.id) {
      return this.refuse(SignoffProblem.payloadMismatch, 'no consent was given in this thread')
    }
    if (this.signedPayload) {
      if (!sameJson(message.plaintext, this.signedPayload.request.plaintext)) {
        return this.refuse(SignoffProblem.payloadMismatch, 'this wallet has signed already')
      }
      await this.sendSignature(this.signedPayload.answer)
      return
    }
    await this.check(message, {
      body: ['alg', 'to_be_signed'],
      // Which labels may come is checked below, against what is signed
      optionalAttachments: () => true,
    })
    const { alg, to_be_signed: encoded } = message.body
    if (alg !== 'Ed25519') return this.refuse(SignoffProblem.payloadMismatch, `unsupported alg ${String(alg)}`)
    let toBeSigned: Uint8Array
    let info: SignerPayloadInfo
    try {
      toBeSigned = TypedArrayEncoder.fromBase64Url(String(encoded))
      info = decodeSigStructure(toBeSigned)
      checkSigStructure(info, {
        announced: this.request.assertions.map((a) => a.label),
        roles: this.request.role,
        chain: this.chain,
        cosignedConsent: Boolean(this.request.consent),
        delegated: this.mode === 'delegated',
      })
      const extra = message.attachments.find((a) => a.id !== 'asset-layout' && !info.referenced.includes(a.id as string))
      if (extra) throw new Error(`the sign-request has an unexpected attachment \`${extra.id}\``)
    } catch (error) {
      return this.refuse(SignoffProblem.payloadMismatch, (error as Error).message)
    }
    try {
      for (const { label, content } of this.request.assertions) {
        if (content !== undefined) checkAssertion(info, label, content, message.bytes(label))
      }
      // The bytes of the others are only checked against what is signed: they don't raise the assurance level
      for (const label of info.referenced) if (message.attachment(label)) checkReference(info, label, message.bytes(label))
    } catch (error) {
      return this.refuse(SignoffProblem.assertionMismatch, (error as Error).message)
    }
    if (this.mode === 'delegated') {
      // The person may have taken a while: the grant must still be good
      try {
        checkWindow(this.request.delegation as Json)
        await requireActive(this.module.trust(this.agentContext), this.request.delegationRequest!.status)
      } catch (error) {
        const { code, message: reason } = asRefusal(error)
        return this.refuse(code, reason)
      }
    }
    const signature = await this.signer.sign(toBeSigned)
    const answer = { signature: TypedArrayEncoder.toBase64Url(signature) }
    this.signedPayload = { info, signature, request: message, answer }
    await this.sendSignature(answer)
  }

  private sentSignature?: string
  private async sendSignature(body: Json) {
    const { id } = await this.module.send(this.agentContext, this.connection, {
      ...(this.sentSignature ? { id: this.sentSignature } : {}),
      type: SIGNOFF_TYPES.signature,
      thid: this.request.id,
      expires_time: this.deadline,
      body,
    })
    this.sentSignature = id
  }

  /** Confirms the identity assertion returned in a `signed` `ack` against what this wallet signed, and keeps a record
   *  of the sign-off. Refuses (`assertion-mismatch`) if the assertion is missing or not what was signed. */
  private async confirm(ack: ReceivedMessage): Promise<SignoffOutcome> {
    const delegated = this.mode === 'delegated'
    const { body } = ack
    try {
      ack.checkTimes({ deadline: this.deadline })
      ack.checkShape({
        body: ['status', 'identity_label', 'manifest_label', 'asset_sha256', ...(delegated ? ['grant_id'] : [])],
        attachments: ['identity'],
      })
      if (!this.signedPayload) throw new Error('the ack came before this wallet signed')
      if (body.status !== 'signed') throw new Error('the ack does not say that the asset is signed')
      if (delegated && body.grant_id !== this.request.delegation?.id) throw new Error('the ack names another grant')
      const identity = ack.bytes('identity')
      if (!identity) throw new Error('the ack does not carry the identity assertion')
      confirmIdentityAssertion(identity, this.signedPayload.info, this.signedPayload.signature)
    } catch (error) {
      return this.refuse(SignoffProblem.assertionMismatch, (error as Error).message)
    }
    const manifestLabel = ack.text('manifest_label')
    const assetSha256 = ack.text('asset_sha256')
    const grantId = ack.text('grant_id')
    const principal = (this.request.delegation?.credentialSubject as Json | undefined)?.principal
    const signed: SignedAsset = {
      requestId: this.request.id,
      mode: this.mode === 'delegated' ? 'delegated' : 'direct',
      requesterDid: this.request.requesterDid,
      purpose: this.request.purpose,
      format: this.request.asset?.format,
      assurance: this.assurance,
      manifestLabel,
      assetSha256,
      identityLabel: ack.text('identity_label') ?? 'cawg.identity',
      roles: this.signedPayload.info.roles,
      referenced: this.signedPayload.info.referenced,
      email: this.certificate.email,
      didKey: this.certificate.didKey,
      principal: typeof principal === 'string' ? principal : undefined,
      grantId,
      signedAt: new Date().toISOString(),
    }
    await saveSignedAsset(this.agentContext, signed)
    return { status: 'signed', manifestLabel, assetSha256, grantId, signed }
  }

  private async grant(onStep?: (step: SignoffStep) => void): Promise<SignoffOutcome> {
    const signer = this.signer
    let credential: Json
    try {
      credential = await issueDelegation(this.request, signer, this.certificate.email)
    } catch (error) {
      return this.refuse(SignoffProblem.delegationInvalid, (error as Error).message)
    }
    const d = this.request.delegationRequest!
    const grant: SignoffGrant = {
      grantId: String(credential.id),
      requestId: this.request.id,
      connectionId: this.connection.id,
      requesterDid: this.request.requesterDid,
      agent: d.agent,
      scope: d.scope,
      validFrom: d.valid_from,
      validUntil: d.valid_until,
      credential,
      keyId: this.certificate.keyId,
      didKey: signer.didKey,
      status: 'pending',
      pendingUntil: new Date(this.request.expiresAt).toISOString(),
      notices: [],
      grantedAt: new Date().toISOString(),
    }
    // Kept before it is sent: from then on somebody may accept it, whatever happens here
    await saveGrant(this.agentContext, grant)
    await this.sendSigned(SIGNOFF_TYPES.grant, { challenge: this.request.challenge, signer_key: signer.didKey }, [
      this.x5c(),
      { id: 'delegation', media_type: 'application/vc', data: { json: credential } },
    ])
    onStep?.('grant-sent')

    const until = Math.min(Date.now() + SIGNOFF_ACK_MS, this.request.expiresAt)
    const failed = () => updateGrant(this.agentContext, grant.grantId, (g) => ({ ...g, status: 'failed' }))
    for (;;) {
      const received = await this.module
        .next(this.connection.id, Math.max(0, until - Date.now()))
        .catch((error: unknown) => {
          if (error instanceof SignoffTimeoutError) return undefined
          throw error
        })
      // A remote agent may take days; the module records the ack when it comes
      if (!received) return { status: 'pending', grant }
      if (received.kind === 'problem') {
        await failed()
        throw new SignoffError(`The requester reported a problem: ${received.comment}`, received.code)
      }
      if (received.kind !== 'ack' || received.message.threadId !== this.request.id) continue
      try {
        return { status: 'granted', grant: await this.module.activateGrant(this.agentContext, received.message, grant) }
      } catch (error) {
        throw new SignoffError((error as Error).message, SignoffProblem.delegationInvalid)
      }
    }
  }

  /** `accept`: countersigns the principal's delegation, and waits for the requester to put it in force. */
  private async accept(onStep?: (step: SignoffStep) => void): Promise<SignoffOutcome> {
    const signer = this.signer
    const issued = this.request.delegation as Json
    const grantId = String(issued.id)
    try {
      await requireActive(this.module.trust(this.agentContext), this.request.delegationRequest!.status)
    } catch (error) {
      const { code, message } = asRefusal(error)
      return this.refuse(code, message)
    }
    const credential = await addProof(issued, signer)
    await this.sendSigned(
      SIGNOFF_TYPES.acceptance,
      { challenge: this.request.challenge, grant_id: grantId, signer_key: signer.didKey },
      [this.x5c(), { id: 'delegation', media_type: 'application/vc', data: { json: credential } }]
    )
    onStep?.('acceptance-sent')
    for (;;) {
      const received = await this.module.next(this.connection.id, SIGNOFF_ACK_MS)
      if (received.kind === 'problem') {
        throw new SignoffError(`The requester reported a problem: ${received.comment}`, received.code)
      }
      if (received.kind !== 'ack' || received.message.threadId !== this.request.id) continue
      const ack = received.message
      await this.check(ack, { body: ['status', 'grant_id'], attachments: ['delegation'] })
      if (ack.body.status !== 'granted' || ack.body.grant_id !== grantId || !sameJson(ack.json('delegation'), credential)) {
        return this.refuse(SignoffProblem.delegationInvalid, 'the ack is not for the delegation this wallet accepted')
      }
      return { status: 'accepted', grantId, credential }
    }
  }
}

const WALLET_PROOF = { type: SIGNOFF_PROOF_TYPE, id: 'proof' }

/** The longest a `request` may be valid, in seconds. */
const MAX_REQUEST_SECONDS: Partial<Record<string, number>> = { delegate: 7 * DAY_SECONDS, accept: 7 * DAY_SECONDS }

/** The checks on a `request` as a message: who sent it, before anything else, then its times and shape. */
export async function checkRequestMessage(
  agentContext: AgentContext,
  message: ReceivedMessage,
  trust: { resolveDid: (did: string) => Promise<Json> },
  now = Date.now()
) {
  const { mode, delegation, requester_did: requesterDid, x509, purpose, challenge } = message.body
  const longest = MAX_REQUEST_SECONDS[String(mode)] ?? DAY_SECONDS
  message.checkTimes({ now: now / 1000, longest })
  try {
    if (typeof requesterDid !== 'string') throw new Error('the request names no requester')
    await verifyDidWebProof(agentContext, trust.resolveDid, message.plaintext, requesterDid, {
      type: SIGNOFF_PROOF_TYPE,
      id: REQUESTER_PROOF_ID,
    })
  } catch (error) {
    throw new SignoffRefusal(
      SignoffProblem.requesterUnverified,
      `the requester could not be verified: ${(error as Error).message}`
    )
  }
  if (typeof mode !== 'string' || !Object.hasOwn(REQUEST_SHAPES, mode)) {
    throw new SignoffRefusal(SignoffProblem.unsupportedMode, `mode \`${String(mode)}\` is not supported`)
  }
  if (isObject(delegation) && delegation.format !== undefined) {
    throw new SignoffRefusal(SignoffProblem.unsupportedMode, `a ${String(delegation.format)} delegation is not supported`)
  }
  message.checkShape(REQUEST_SHAPES[mode])
  if (typeof purpose !== 'string' || typeof challenge !== 'string' || !isObject(x509)) {
    throw new MessageError('malformed', 'the request’s purpose, challenge or x509 is not what it should be')
  }
}

/** The problem to report for an error. */
function asRefusal(error: unknown): SignoffRefusal {
  if (error instanceof SignoffRefusal) return error
  const expired = error instanceof MessageError && error.kind === 'expired'
  return new SignoffRefusal(expired ? SignoffProblem.expired : SignoffProblem.payloadMismatch, (error as Error).message)
}

/** Revokes a grant this wallet issued: a signed `revoke` on the connection the grant was made on. Resolves with the
 *  updated grant once the requester acks. */
export async function revokeGrant(agentContext: AgentContext, grantId: string, reason?: string): Promise<SignoffGrant> {
  const grant = await findGrant(agentContext, grantId)
  if (!grant) throw new SignoffError(`No grant ${grantId} from this wallet`)
  if (grant.status === 'revoked') return grant
  const connection = await agentContext.dependencyManager
    .resolve(DidCommConnectionService)
    .getById(agentContext, grant.connectionId)
  const module = agentContext.dependencyManager.resolve(CawgSignoffModule)
  const signer = walletKeySigner(agentContext, grant.keyId, grant.didKey)
  const body: Json = { grant_id: grantId }
  if (reason) body.reason = reason
  const expires_time = Math.floor(Date.now() / 1000) + REVOKE_SECONDS
  module.open(connection.id)
  try {
    const sent = await module.send(agentContext, connection, { type: SIGNOFF_TYPES.revoke, expires_time, body }, (msg) =>
      attachProof(msg, signer, WALLET_PROOF)
    )
    for (;;) {
      const received = await module.next(connection.id, SIGNOFF_ACK_MS)
      if (received.kind === 'problem' && (!received.threadId || received.threadId === sent.id)) {
        throw new SignoffError(`The requester refused the revocation: ${received.comment}`, received.code)
      }
      if (received.kind !== 'ack' || received.message.threadId !== sent.id) continue
      const ack = received.message
      ack.checkTimes({ deadline: expires_time })
      ack.checkShape({ body: ['status', 'grant_id'] })
      if (ack.body.status !== 'revoked' || ack.body.grant_id !== grantId) {
        throw new SignoffError('The requester’s ack is not for this revocation')
      }
      break
    }
  } finally {
    module.close(connection.id)
  }
  const updated = await updateGrant(agentContext, grantId, (g) => ({
    ...g,
    status: 'revoked',
    revokedBy: 'wallet',
    revokedReason: reason,
    revokedAt: new Date().toISOString(),
  }))
  return updated ?? grant
}

function unexpected(received: SignoffReceived, expected: string) {
  if (received.kind === 'problem') {
    return new SignoffError(`The requester reported a problem: ${received.comment}`, received.code)
  }
  return new SignoffError(`Expected ${expected} from the requester, got ${received.kind}`)
}
