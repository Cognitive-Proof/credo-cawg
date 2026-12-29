// A Credo module for the wallet side of CAWG Certificate Enrollment 1.0 (DIDComm v2): it queues what the CA sends,
// per connection, and sends the wallet's messages as complete v2 plaintexts, so the `proof` covers exactly what is
// sent. The exchange itself is in CertEnrollment.ts.
import { type AgentContext, type DependencyManager, EventEmitter, type Module, utils } from '@credo-ts/core'
import {
  type DidCommConnectionRecord,
  DidCommConnectionService,
  DidCommEventTypes,
  DidCommFeatureRegistry,
  DidCommMessage,
  type DidCommMessageHandler,
  DidCommMessageHandlerRegistry,
  type DidCommMessageProcessedEvent,
  DidCommMessageSender,
  DidCommProtocol,
  type DidCommV2PlaintextMessage,
  getOutboundDidCommMessageContext,
  parseMessageType,
  ReturnRouteTypes,
} from '@credo-ts/didcomm'

import { verifyDidWebProof } from '../common/didWeb.js'
import { DAY_SECONDS, type MessageShape, PlaintextStore, type ReceivedMessage } from '../common/messages.js'
import { makeTrust, type Trust, type TrustOverrides } from '../common/trust.js'
import { type CawgCertificate, findCawgCertificates, pemCertificates, updateCawgCertificate } from './certificates.js'
import {
  CERT_ENROLL_PIURI,
  CERT_ENROLL_TYPES,
  CertEnrollProblem,
  PROBLEM_REPORT_TYPE,
  PROOF_ID,
  PROOF_STATEMENT_TYPE,
} from './protocol.js'

// Credo needs a class for each message it takes. What they say is read from the plaintext (see ReceivedMessage).
abstract class CertEnrollInboundMessage extends DidCommMessage {
  public constructor() {
    super()
    Object.assign(this, { supportedDidCommVersions: ['v2'] })
  }
}
export class CertEnrollChallengeMessage extends CertEnrollInboundMessage {
  public static readonly type = parseMessageType(CERT_ENROLL_TYPES.challenge)
  public readonly type = CertEnrollChallengeMessage.type.messageTypeUri
}
export class CertEnrollStatusMessage extends CertEnrollInboundMessage {
  public static readonly type = parseMessageType(CERT_ENROLL_TYPES.status)
  public readonly type = CertEnrollStatusMessage.type.messageTypeUri
}
export class CertEnrollIssueMessage extends CertEnrollInboundMessage {
  public static readonly type = parseMessageType(CERT_ENROLL_TYPES.issue)
  public readonly type = CertEnrollIssueMessage.type.messageTypeUri
}
export class CertEnrollDeclineMessage extends CertEnrollInboundMessage {
  public static readonly type = parseMessageType(CERT_ENROLL_TYPES.decline)
  public readonly type = CertEnrollDeclineMessage.type.messageTypeUri
}
/** The CA published a revocation that the wallet asked for. */
export class CertEnrollAckMessage extends CertEnrollInboundMessage {
  public static readonly type = parseMessageType(CERT_ENROLL_TYPES.ack)
  public readonly type = CertEnrollAckMessage.type.messageTypeUri
}
/** The CA revoked a certificate of this wallet. */
export class CertEnrollRevokeMessage extends CertEnrollInboundMessage {
  public static readonly type = parseMessageType(CERT_ENROLL_TYPES.revoke)
  public readonly type = CertEnrollRevokeMessage.type.messageTypeUri
}

const REVOKE_SHAPE: MessageShape = { body: ['serial'], optionalBody: ['reason'], attachments: [PROOF_ID] }

/** Emitted (on the agent's event emitter) when the CA says that it revoked a certificate of this wallet. */
export const CAWG_CERTIFICATE_REVOKED_EVENT = 'CawgCertificateRevoked'
export interface CawgCertificateRevokedEvent {
  type: typeof CAWG_CERTIFICATE_REVOKED_EVENT
  payload: { certificate: CawgCertificate }
  metadata: { contextCorrelationId: string }
}

const TRUST_PING = 'https://didcomm.org/trust-ping/2.0/ping'
const PING_SECONDS = 300
/** How long after the agent starts the wallet reopens its connections to CAs. */
const RECONNECT_DELAY_MS = 3_000

/** A message given as its complete v2 plaintext: Credo sends it as it is. */
class CertEnrollOutboundMessage extends DidCommMessage {
  public constructor(private readonly plaintext: DidCommV2PlaintextMessage) {
    super()
    Object.assign(this, { supportedDidCommVersions: ['v2'] })
    this.id = plaintext.id
    ;(this as { type: string }).type = plaintext.type
    // Credo keeps the WebSocket open only for a message that asks for return routing
    if (plaintext.return_route === 'all') this.setReturnRouting(ReturnRouteTypes.all)
  }

  public toV2Plaintext(): DidCommV2PlaintextMessage {
    return JSON.parse(JSON.stringify(this.plaintext)) as DidCommV2PlaintextMessage
  }
}

/** What the CA sent on a connection. */
export type CertEnrollReceived =
  | { kind: 'challenge' | 'status' | 'issue' | 'decline' | 'ack'; message: ReceivedMessage }
  | { kind: 'problem'; code: string; comment: string }

class Inbox {
  private readonly ready: CertEnrollReceived[] = []
  private readonly waiting: ((r: CertEnrollReceived) => void)[] = []

  public push(r: CertEnrollReceived) {
    const next = this.waiting.shift()
    if (next) next(r)
    else this.ready.push(r)
  }

  public next(ms: number): Promise<CertEnrollReceived> {
    const r = this.ready.shift()
    if (r) return Promise.resolve(r)
    return new Promise((resolve, reject) => {
      const take = (value: CertEnrollReceived) => {
        clearTimeout(timer)
        resolve(value)
      }
      const timer = setTimeout(() => {
        this.waiting.splice(this.waiting.indexOf(take), 1)
        reject(new CertEnrollTimeoutError(ms))
      }, ms)
      this.waiting.push(take)
    })
  }
}

export class CertEnrollTimeoutError extends Error {
  public constructor(ms: number) {
    super(`No answer from the certificate authority in ${Math.round(ms / 1000)} s`)
  }
}

/** The CA sends its later messages only on the WebSocket the wallet opened, so the wallet sends on a WebSocket and
 *  asks for return routing. */
const WEBSOCKET_ONLY = { transportPriority: { schemes: ['wss', 'ws'], restrictive: true } }

export class CertEnrollModule implements Module {
  private readonly inboxes = new Map<string, Inbox>()
  // An app may restart an agent by calling initialize() on it again, as Bifold does:
  // handlers and listeners are added only once
  private readonly initialized = new WeakSet<object>()

  /** `trust` replaces how DIDs are resolved, for example in tests. */
  public constructor(private readonly options: { trust?: TrustOverrides } = {}) {}

  public trust(agentContext: AgentContext): Trust {
    return makeTrust(agentContext, this.options.trust)
  }

  public register(dependencyManager: DependencyManager) {
    dependencyManager.registerInstance(CertEnrollModule, this)
  }

  public async initialize(agentContext: AgentContext) {
    // A CA queues its notices while the wallet's WebSocket is closed: reopen it on every start
    setTimeout(() => {
      this.reconnect(agentContext).catch((error: unknown) =>
        agentContext.config.logger.warn('CAWG enrollment: could not reopen the connections to CAs', { error })
      )
    }, RECONNECT_DELAY_MS)

    if (this.initialized.has(agentContext.dependencyManager)) return
    this.initialized.add(agentContext.dependencyManager)
    const plaintexts = PlaintextStore.for(agentContext)
    const queue =
      (kind: 'challenge' | 'status' | 'issue' | 'decline' | 'ack') =>
      async (ctx: { message: DidCommMessage; connection?: DidCommConnectionRecord }) => {
        const message = plaintexts.get(ctx.message.id, ctx.connection)
        if (ctx.connection && message) this.inbox(ctx.connection.id).push({ kind, message })
        return undefined
      }
    const handlers: DidCommMessageHandler[] = [
      { supportedMessages: [CertEnrollChallengeMessage], handle: queue('challenge') },
      { supportedMessages: [CertEnrollStatusMessage], handle: queue('status') },
      { supportedMessages: [CertEnrollIssueMessage], handle: queue('issue') },
      { supportedMessages: [CertEnrollDeclineMessage], handle: queue('decline') },
      { supportedMessages: [CertEnrollAckMessage], handle: queue('ack') },
      {
        supportedMessages: [CertEnrollRevokeMessage],
        handle: async (ctx) => {
          const message = plaintexts.get(ctx.message.id, ctx.connection)
          if (ctx.connection && message) await this.recordRevoked(ctx.agentContext, message, ctx.connection)
          return undefined
        },
      },
    ]
    agentContext.dependencyManager.resolve(DidCommMessageHandlerRegistry).registerMessageHandlers(handlers)
    agentContext.dependencyManager
      .resolve(DidCommFeatureRegistry)
      .register(new DidCommProtocol({ id: CERT_ENROLL_PIURI, roles: ['applicant'] }))

    // Problem reports go through Credo's own handler
    agentContext.dependencyManager
      .resolve(EventEmitter)
      .on<DidCommMessageProcessedEvent>(DidCommEventTypes.DidCommMessageProcessed, ({ payload }) => {
        const m = payload.message as DidCommMessage & {
          code?: string
          comment?: string
          description?: { code?: string; en?: string }
        }
        if (m.type !== PROBLEM_REPORT_TYPE || !payload.connection) return
        this.inbox(payload.connection.id).push({
          kind: 'problem',
          code: m.code ?? m.description?.code ?? 'unknown',
          comment: m.comment ?? m.description?.en ?? '',
        })
      })
  }

  private inbox(connectionId: string) {
    let inbox = this.inboxes.get(connectionId)
    if (!inbox) {
      inbox = new Inbox()
      this.inboxes.set(connectionId, inbox)
    }
    return inbox
  }

  /** The CA's next message on `connectionId`, within `ms`. */
  public next(connectionId: string, ms: number): Promise<CertEnrollReceived> {
    return this.inbox(connectionId).next(ms)
  }

  /** Forgets a finished exchange. */
  public close(connectionId: string) {
    this.inboxes.delete(connectionId)
  }

  /** Reopens the connections kept for the CA's notices (`keepConnection`). */
  private async reconnect(agentContext: AgentContext) {
    const connections = agentContext.dependencyManager.resolve(DidCommConnectionService)
    const kept = (await findCawgCertificates(agentContext)).filter((c) => !c.revoked && Date.parse(c.notAfter) > Date.now())
    for (const connectionId of new Set(kept.flatMap((c) => c.connectionId ?? []))) {
      const connection = await connections.findById(agentContext, connectionId)
      if (!connection) continue
      const expires_time = Math.floor(Date.now() / 1000) + PING_SECONDS
      const ping = { type: TRUST_PING, expires_time, body: { response_requested: true } }
      await this.send(agentContext, connection, ping).catch(() => undefined)
    }
  }

  /** The CA says it revoked a certificate: signed by a key that the did:web it proved at enrollment lists now, on the
   *  connection the certificate was issued on. */
  private async recordRevoked(agentContext: AgentContext, revoke: ReceivedMessage, connection: DidCommConnectionRecord) {
    const trust = this.trust(agentContext)
    const certificate = (await findCawgCertificates(agentContext)).find(
      (c) => c.connectionId === connection.id && c.serial === revoke.body.serial
    )
    if (certificate?.revoked) return
    try {
      revoke.checkTimes({ longest: DAY_SECONDS })
      revoke.checkShape(REVOKE_SHAPE)
      if (!certificate?.caDid) throw new Error('it is not for a certificate issued on this connection')
      await verifyDidWebProof(agentContext, trust.resolveDid, revoke.plaintext, certificate.caDid, {
        type: PROOF_STATEMENT_TYPE,
        id: PROOF_ID,
      })
    } catch (error) {
      agentContext.config.logger.warn(`CAWG enrollment: refused a revocation: ${(error as Error).message}`)
      await this.send(agentContext, connection, {
        type: PROBLEM_REPORT_TYPE,
        pthid: revoke.id,
        expires_time: Math.floor(Date.now() / 1000) + PING_SECONDS,
        body: { code: CertEnrollProblem.keyBinding, comment: 'the revocation could not be verified' },
      }).catch(() => undefined)
      return
    }
    const status = await trust.certificateStatus(pemCertificates(certificate.chainPem)).catch(() => 'unknown' as const)
    const revoked = { by: 'ca' as const, at: new Date().toISOString(), reason: revoke.text('reason'), status }
    const updated = await updateCawgCertificate(agentContext, certificate.didKey, (c) => ({
      ...c,
      revoked: c.revoked ?? revoked,
    }))
    if (!updated) return
    agentContext.dependencyManager.resolve(EventEmitter).emit<CawgCertificateRevokedEvent>(agentContext, {
      type: CAWG_CERTIFICATE_REVOKED_EVENT,
      payload: { certificate: updated },
    })
  }

  /** Addresses `msg` to the CA on `connection`, lets `finish` add proofs (they must come last), and sends it on a
   *  WebSocket. Returns the message as sent. */
  public async send(
    agentContext: AgentContext,
    connection: DidCommConnectionRecord,
    msg: Omit<DidCommV2PlaintextMessage, 'id' | 'from' | 'to'> & { type: string; id?: string; expires_time: number },
    finish?: (addressed: DidCommV2PlaintextMessage) => Promise<DidCommV2PlaintextMessage>
  ): Promise<DidCommV2PlaintextMessage> {
    if (!connection.did || !connection.theirDid) throw new Error('The connection to the CA has no DIDs')
    let addressed: DidCommV2PlaintextMessage = {
      id: utils.uuid(),
      created_time: Math.floor(Date.now() / 1000),
      return_route: 'all',
      ...msg,
      from: connection.did,
      to: [connection.theirDid],
    }
    if (finish) addressed = await finish(addressed)
    const outbound = await getOutboundDidCommMessageContext(agentContext, {
      connectionRecord: connection,
      message: new CertEnrollOutboundMessage(addressed),
    })
    await agentContext.dependencyManager.resolve(DidCommMessageSender).sendMessage(outbound, WEBSOCKET_ONLY)
    return addressed
  }
}
