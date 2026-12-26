// The requester's side of one CAWG Sign-off 1.0 exchange in `direct` mode: a service asks a person to sign off on an
// asset it is about to sign. In order: `create` makes the invitation; `connected` waits for a wallet; `consent` sends
// the request and checks who approved; `sign` gets the signature over the identity assertion (from a C2PA library's
// callback); `ack` or `fail` ends it. Building the manifest and validating the signed asset are the service's.
import { type AgentContext, Kms, TypedArrayEncoder } from '@credo-ts/core'
import { DidCommOutOfBandApi, type DidCommV2PlaintextMessage } from '@credo-ts/didcomm'

import { certificateFingerprint } from '../../cert-enroll/certificates.js'
import { attachStatement, PROBLEM_REPORT_TYPE, type ProofSigner, proofStatement } from '../../cert-enroll/protocol.js'
import { CHECKED_ASSERTION_MEDIA_TYPE, checkAssertion } from '../checkedAssertions.js'
import { SignoffRefusal } from '../checks.js'
import { sha256, verifyEd25519 } from '../credentials.js'
import {
  type AnnouncedAssertion,
  type AssetInfo,
  MAX_THUMBNAIL_BYTES,
  REGISTRY_LABEL,
  registryUrls,
  REQUESTER_PROOF_ID,
  SIGNOFF_PROOF_TYPE,
  SIGNOFF_TYPES,
  SignoffProblem,
} from '../protocol.js'
import { decodeSigStructure } from '../sigStructure.js'
import { CawgSignoffRequesterModule, type SignoffChannel, type SignoffOutgoing } from './CawgSignoffRequesterModule.js'
import { checkSignerChain, type SignoffSigner, verifySignoffProof } from './signer.js'

/** How long a wallet has to connect and its person to approve. */
export const SIGNOFF_APPROVAL_MS = 10 * 60_000
/** How long the wallet has to answer a `sign-request`: the person has approved already. */
export const SIGNOFF_SIGNATURE_MS = 2 * 60_000

export interface SignoffRequesterOptions {
  /** The service's name, in the invitation. */
  label: string
  /** What the invitation is for, in a few words. */
  goal: string
  /** The address the invitation's URL starts with. */
  domain: string
  /** The request, as the wallet shows it. */
  purpose: string
  requesterDid: string
  /** An Ed25519 key that the did:web `requesterDid` lists under `assertionMethod`: `kid` is its id there. The request
   *  is signed with it, which is how a wallet knows who asks. Without it wallets warn that this isn't proven. */
  requesterKey?: ProofSigner
  asset: Pick<AssetInfo, 'format' | 'sha256' | 'title' | 'active_manifest'>
  /** A JPEG of at most 256 KB. */
  thumbnail?: Uint8Array
  /** What the identity assertion will reference, beside the hard binding. Those with `content` are checked by the
   *  wallet; `cawg.registry` needs it. */
  assertions: AnnouncedAssertion[]
  role: string[]
  /** The CAWG roots (DER) that the wallet's certificate may lead to. */
  acceptedRoots: Uint8Array[]
  /** Default `SIGNOFF_APPROVAL_MS`. */
  approvalMs?: number
}

/** The person declined in their wallet. */
export class SignoffDeclined extends Error {
  public constructor(public readonly reason?: string) {
    super('The request was declined in the wallet')
  }
}

/** The wallet didn't answer in time. */
export class SignoffExpired extends Error {}

/** The wallet reported a problem. */
export class SignoffWalletProblem extends Error {
  public constructor(
    public readonly code: string,
    public readonly comment: string
  ) {
    super(`The wallet refused: ${comment || code}`)
  }
}

/** Text from the wallet, fit to show or log. */
const plain = (value: unknown) => (typeof value === 'string' ? value.replace(/\p{C}/gu, ' ').slice(0, 300) : '')

export class CawgSignoffRequester {
  private requestId?: string
  private signer?: SignoffSigner

  private constructor(
    private readonly agentContext: AgentContext,
    private readonly options: SignoffRequesterOptions,
    private readonly channel: SignoffChannel,
    private readonly outOfBandId: string,
    private readonly invitationId: string,
    private readonly challenge: string,
    /** What the wallet scans or opens. It works once. */
    public readonly invitationUrl: string,
    /** When the request stops being open for approval. */
    public readonly expiresAt: Date
  ) {}

  private get module() {
    return this.agentContext.dependencyManager.resolve(CawgSignoffRequesterModule)
  }

  /** Makes the invitation. End the exchange with `ack`, `fail` or `close`. */
  public static async create(
    agentContext: AgentContext,
    options: SignoffRequesterOptions
  ): Promise<CawgSignoffRequester> {
    if (options.thumbnail && options.thumbnail.length > MAX_THUMBNAIL_BYTES) {
      throw new Error('the thumbnail is larger than 256 KB')
    }
    const { requesterDid, requesterKey } = options
    if (requesterKey && !(requesterDid.startsWith('did:web:') && requesterKey.kid.startsWith(`${requesterDid}#`))) {
      throw new Error('the requester key is not a key of the did:web that asks')
    }
    for (const a of options.assertions) if (a.label === REGISTRY_LABEL) registryUrls(a.content)
    const deps = agentContext.dependencyManager
    const record = await deps.resolve(DidCommOutOfBandApi).createInvitation({
      didCommVersion: 'v2',
      multiUseInvitation: false,
      label: options.label,
      goal: options.goal,
      goalCode: 'cawg.signoff',
    })
    const invitation = record.outOfBandInvitation.v2Invitation ?? record.outOfBandInvitation
    const challenge = deps.resolve(Kms.KeyManagementApi).randomBytes({ length: 32 })
    return new CawgSignoffRequester(
      agentContext,
      options,
      deps.resolve(CawgSignoffRequesterModule).open(record.id),
      record.id,
      invitation.id,
      TypedArrayEncoder.toBase64Url(challenge),
      invitation.toUrl({ domain: options.domain }),
      new Date(Date.now() + (options.approvalMs ?? SIGNOFF_APPROVAL_MS))
    )
  }

  /** Resolves once a wallet has taken the invitation. */
  public async connected(): Promise<void> {
    if (this.channel.connection) return
    await this.channel.next(this.approvalLeft(), () => new SignoffExpired('No wallet took the invitation in time'))
  }

  /** Sends the request, waits for the person to approve it, and checks who they are. Throws SignoffDeclined if they
   *  decline, SignoffRefusal if the answer doesn't check out. */
  public async consent(): Promise<SignoffSigner> {
    if (this.requestId) throw new Error('the request was already sent')
    const { asset, thumbnail, purpose, requesterDid, requesterKey, assertions, role, acceptedRoots } = this.options
    const request: SignoffOutgoing = {
      type: SIGNOFF_TYPES.request,
      pthid: this.invitationId,
      expires_time: Math.floor(this.expiresAt.getTime() / 1000),
      body: {
        mode: 'direct',
        purpose,
        requester_did: requesterDid,
        challenge: this.challenge,
        asset: { ...asset, ...(thumbnail ? { thumbnail: '#thumb' } : {}) },
        assertions,
        role,
        x509: { accepted_roots: acceptedRoots.map(certificateFingerprint), alg: ['Ed25519'] },
      },
      ...(thumbnail
        ? {
            attachments: [
              { id: 'thumb', media_type: 'image/jpeg', data: { base64: TypedArrayEncoder.toBase64(thumbnail) } },
            ],
          }
        : {}),
    }
    this.requestId = await this.send(
      request,
      requesterKey &&
        ((message) => {
          const statement = proofStatement(message, SIGNOFF_PROOF_TYPE, [REQUESTER_PROOF_ID])
          return attachStatement(message, requesterKey, REQUESTER_PROOF_ID, statement)
        })
    )
    const consent = await this.next(SIGNOFF_TYPES.consent, this.approvalLeft(), 'Nobody approved in time')
    this.signer = await this.checkConsent(consent)
    return this.signer
  }

  private async checkConsent(message: DidCommV2PlaintextMessage): Promise<SignoffSigner> {
    const body = (message.body ?? {}) as { challenge?: unknown; signer_key?: unknown }
    if (body.challenge !== this.challenge) {
      throw new SignoffRefusal(SignoffProblem.invalidChallenge, 'the consent answers another request')
    }
    const x5c = message.attachments?.find((a) => a.id === 'x5c')?.data.json as unknown
    if (!Array.isArray(x5c) || !x5c.every((c): c is string => typeof c === 'string')) {
      throw new SignoffRefusal(SignoffProblem.untrustedCert, 'the consent carries no certificate chain')
    }
    let chain: Uint8Array[]
    try {
      chain = x5c.map((c) => TypedArrayEncoder.fromBase64(c))
    } catch {
      throw new SignoffRefusal(SignoffProblem.untrustedCert, 'the certificate chain is not base64')
    }
    const signer = await checkSignerChain(this.agentContext, chain, this.options.acceptedRoots)
    if (body.signer_key !== signer.didKey) {
      throw new SignoffRefusal(SignoffProblem.keyBinding, 'the signer key is not the certificate’s')
    }
    if (!(await verifySignoffProof(this.agentContext, message, signer.didKey))) {
      throw new SignoffRefusal(SignoffProblem.keyBinding, 'the proof on the consent does not verify')
    }
    return signer
  }

  /**
   * Asks the wallet to sign `toBeSigned`, the COSE Sig_structure of the identity assertion, and returns its Ed25519
   * signature, verified. `checked` holds the bytes (JUMBF superbox payload) of each assertion announced with `content`,
   * by label; they are checked here as the wallet will check them.
   */
  public async sign(toBeSigned: Uint8Array, checked: Record<string, Uint8Array> = {}): Promise<Uint8Array> {
    if (!this.signer) throw new Error('nobody has consented')
    const info = decodeSigStructure(toBeSigned)
    const toCheck = this.options.assertions.filter((a) => a.content !== undefined)
    for (const { label, content } of toCheck) checkAssertion(info, label, content, checked[label])
    await this.send({
      type: SIGNOFF_TYPES.signRequest,
      thid: this.requestId,
      expires_time: Math.floor((Date.now() + SIGNOFF_SIGNATURE_MS) / 1000),
      body: { alg: 'Ed25519', to_be_signed: TypedArrayEncoder.toBase64Url(toBeSigned) },
      attachments: toCheck.map(({ label }) => ({
        id: label,
        media_type: CHECKED_ASSERTION_MEDIA_TYPE,
        data: { base64: TypedArrayEncoder.toBase64(checked[label]) },
      })),
    })
    const answer = await this.next(SIGNOFF_TYPES.signature, SIGNOFF_SIGNATURE_MS, 'The wallet did not sign in time')
    const encoded = (answer.body as { signature?: unknown } | undefined)?.signature
    const signature = typeof encoded === 'string' ? TypedArrayEncoder.fromBase64Url(encoded) : new Uint8Array()
    if (!(await verifyEd25519(this.agentContext, this.signer.didKey, toBeSigned, signature))) {
      throw new SignoffRefusal(SignoffProblem.keyBinding, 'the signature does not verify')
    }
    return signature
  }

  /** Tells the wallet that the asset is signed, with the identity assertion (CBOR) that is in it, and ends the
   *  exchange. */
  public async ack(signed: {
    asset: Uint8Array
    manifestLabel: string
    identity: Uint8Array
    identityLabel?: string
  }): Promise<void> {
    try {
      await this.send({
        type: SIGNOFF_TYPES.ack,
        thid: this.requestId,
        body: {
          status: 'signed',
          manifest_label: signed.manifestLabel,
          asset_sha256: TypedArrayEncoder.toBase64Url(sha256(signed.asset)),
          identity_label: signed.identityLabel ?? 'cawg.identity',
        },
        attachments: [
          {
            id: 'identity',
            media_type: 'application/cbor',
            data: { base64: TypedArrayEncoder.toBase64(signed.identity) },
          },
        ],
      })
    } finally {
      this.close()
    }
  }

  /** Ends the exchange after an error, and tells the wallet when there is one to tell. Only a SignoffRefusal's reason
   *  is sent: other errors are the service's own. */
  public async fail(error: unknown): Promise<void> {
    const toldUs = error instanceof SignoffDeclined || error instanceof SignoffWalletProblem
    if (this.channel.connection && this.requestId && !toldUs) {
      const refusal = error instanceof SignoffRefusal ? error : undefined
      const expired = error instanceof SignoffExpired
      await this.send({
        type: PROBLEM_REPORT_TYPE,
        pthid: this.requestId,
        body: {
          code: refusal?.code ?? (expired ? SignoffProblem.timeout : SignoffProblem.signingFailed),
          comment: refusal?.message ?? (expired ? error.message : 'the asset was not signed'),
        },
      }).catch(() => undefined)
    }
    this.close()
  }

  /** Ends the exchange without a word to the wallet; whoever waits for it gets `reason`. */
  public close(reason = 'The sign-off has ended') {
    this.module.close(this.outOfBandId, new Error(reason))
  }

  private approvalLeft() {
    return this.expiresAt.getTime() - Date.now()
  }

  private async send(
    message: SignoffOutgoing,
    finish?: (message: DidCommV2PlaintextMessage) => Promise<DidCommV2PlaintextMessage>
  ) {
    if (!this.channel.connection) throw new Error('no wallet has connected')
    return this.module.send(this.agentContext, this.channel.connection.id, message, finish)
  }

  /** The next message of `type` in this thread. A decline or a problem report ends the wait. */
  private async next(type: string, ms: number, late: string): Promise<DidCommV2PlaintextMessage> {
    const deadline = Date.now() + ms
    for (;;) {
      const message = await this.channel.next(deadline - Date.now(), () => new SignoffExpired(late))
      const body = (message.body ?? {}) as { code?: unknown; comment?: unknown; reason?: unknown }
      if (message.type === PROBLEM_REPORT_TYPE && [message.pthid, message.thid].includes(this.requestId)) {
        throw new SignoffWalletProblem(plain(body.code), plain(body.comment))
      }
      if (message.thid !== this.requestId) continue
      if (message.type === SIGNOFF_TYPES.decline) throw new SignoffDeclined(plain(body.reason) || undefined)
      if (message.type === type) return message
    }
  }
}
