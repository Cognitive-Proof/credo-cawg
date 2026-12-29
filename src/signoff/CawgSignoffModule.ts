// A Credo module for the wallet side of CAWG Sign-off 1.0 (DIDComm v2). It queues what the requester sends in an
// exchange, per connection; records `notice`s and revocations of the wallet's grants as they arrive; and sends the
// wallet's messages as complete v2 plaintexts over a WebSocket, so the `proof` covers exactly what is sent and the
// requester can answer later on the same socket. The exchange itself is in CawgSignoff.ts.
import { type AgentContext, type DependencyManager, EventEmitter, type Module, utils } from '@credo-ts/core'
import {
  DidCommConnectionService,
  type DidCommConnectionRecord,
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
} from '@credo-ts/didcomm'

import { PROBLEM_REPORT_TYPE } from '../cert-enroll/protocol.js'
import { verifyDidWebProof } from '../common/didWeb.js'
import { DAY_SECONDS, isObject, type MessageShape, PlaintextStore, type ReceivedMessage } from '../common/messages.js'
import { makeTrust, type Trust, type TrustOverrides } from '../common/trust.js'
import { checkGrantedDelegation } from './checks.js'
import {
  type AnyGrant,
  findAnyGrant,
  findGrants,
  findZcapGrants,
  grantStatusEntry,
  isZcapGrant,
  type SignoffGrant,
  updateGrant,
  type ZcapGrant,
} from './grants.js'
import { SignoffOutboundMessage } from './outbound.js'
import { type Json, SIGNOFF_PIURI, SIGNOFF_PROOF_TYPE, SIGNOFF_TYPES, type SignoffExtra, SignoffProblem } from './protocol.js'

/** A Sign-off message from the other side. Credo needs a class for each message it takes; what they say is read from
 *  the plaintext (see ReceivedMessage). */
export abstract class SignoffInboundMessage extends DidCommMessage {
  public constructor() {
    super()
    Object.assign(this, { supportedDidCommVersions: ['v2'] })
  }
}
export class SignoffRequestMessage extends SignoffInboundMessage {
  public static readonly type = parseMessageType(SIGNOFF_TYPES.request)
  public readonly type = SignoffRequestMessage.type.messageTypeUri
}
export class SignoffSignRequestMessage extends SignoffInboundMessage {
  public static readonly type = parseMessageType(SIGNOFF_TYPES.signRequest)
  public readonly type = SignoffSignRequestMessage.type.messageTypeUri
}
export class SignoffAckMessage extends SignoffInboundMessage {
  public static readonly type = parseMessageType(SIGNOFF_TYPES.ack)
  public readonly type = SignoffAckMessage.type.messageTypeUri
}
/** An asset was signed under a grant this wallet issued. */
export class SignoffNoticeMessage extends SignoffInboundMessage {
  public static readonly type = parseMessageType(SIGNOFF_TYPES.notice)
  public readonly type = SignoffNoticeMessage.type.messageTypeUri
}
/** The requester revoked a grant this wallet issued. */
export class SignoffRevokeMessage extends SignoffInboundMessage {
  public static readonly type = parseMessageType(SIGNOFF_TYPES.revoke)
  public readonly type = SignoffRevokeMessage.type.messageTypeUri
}

const NOTICE_SHAPE: MessageShape = { body: ['grant_id', 'asset_sha256', 'manifest_label', 'signed_at', 'agent'] }
const ZCAP_NOTICE_SHAPE: MessageShape = {
  body: ['grant_id', 'invocation_id', 'hard_binding', 'role', 'signed_at', 'agent'],
}
const REVOKE_SHAPE: MessageShape = {
  body: ['grant_id', 'request_id'],
  optionalBody: ['reason'],
  attachments: ['proof'],
}
const GRANTED_SHAPE: MessageShape = { body: ['status', 'grant_id'], attachments: ['delegation'] }
/** `link_url` is only for identity cards, which this wallet does not answer with. */
const ZCAP_GRANTED_SHAPE: MessageShape = { body: ['status', 'grant_id', 'attribution', 'delegation_url'] }

/** What the requester sent in an exchange, on a connection. */
export type SignoffReceived =
  | { kind: 'request' | 'sign-request' | 'ack'; message: ReceivedMessage }
  | { kind: 'problem'; code: string; comment: string; threadId?: string }

export class SignoffTimeoutError extends Error {
  public constructor(ms: number) {
    super(`No answer from the requester in ${Math.round(ms / 1000)} s`)
  }
}

class Inbox {
  private readonly ready: SignoffReceived[] = []
  private readonly waiting: ((r: SignoffReceived) => void)[] = []

  public push(r: SignoffReceived) {
    const next = this.waiting.shift()
    if (next) next(r)
    else this.ready.push(r)
  }

  public next(ms: number): Promise<SignoffReceived> {
    const r = this.ready.shift()
    if (r) return Promise.resolve(r)
    return new Promise((resolve, reject) => {
      const take = (value: SignoffReceived) => {
        clearTimeout(timer)
        resolve(value)
      }
      const timer = setTimeout(() => {
        this.waiting.splice(this.waiting.indexOf(take), 1)
        reject(new SignoffTimeoutError(ms))
      }, ms)
      this.waiting.push(take)
    })
  }
}

/** Emitted (on the agent's event emitter) when a stored grant changes: its agent accepted it after the exchange here had
 *  ended (`granted`) or won't (`failed`), it was used (`notice`), or the requester revoked it. */
export const SIGNOFF_GRANT_CHANGED_EVENT = 'CawgSignoffGrantChanged'
export interface SignoffGrantChangedEvent {
  type: typeof SIGNOFF_GRANT_CHANGED_EVENT
  payload: { grant: SignoffGrant; change: 'granted' | 'failed' | 'notice' | 'revoked' }
  metadata: { contextCorrelationId: string }
}

/** The same for a capability (`zcap`). */
export const SIGNOFF_ZCAP_GRANT_CHANGED_EVENT = 'CawgSignoffZcapGrantChanged'
export interface SignoffZcapGrantChangedEvent {
  type: typeof SIGNOFF_ZCAP_GRANT_CHANGED_EVENT
  payload: { grant: ZcapGrant; change: SignoffGrantChangedEvent['payload']['change'] }
  metadata: { contextCorrelationId: string }
}

/** The requester sends its later messages only on the WebSocket the wallet opened, so the wallet sends on a
 *  WebSocket and asks for return routing. */
const WEBSOCKET_ONLY = { transportPriority: { schemes: ['wss', 'ws'], restrictive: true } }

const TRUST_PING = 'https://didcomm.org/trust-ping/2.0/ping'
const PING_SECONDS = 300

/** How long after the agent starts the wallet reopens its grants' connections. */
const RECONNECT_DELAY_MS = 3_000

const isOpen = (grant: AnyGrant) => Date.parse(grant.pendingUntil ?? '') > Date.now()

export class CawgSignoffModule implements Module {
  private readonly inboxes = new Map<string, Inbox>()
  // An app may restart an agent by calling initialize() on it again, as Bifold does:
  // handlers and listeners are added only once
  private readonly initialized = new WeakSet<object>()

  /** `trustedRoots`: base64url(SHA-256(DER)) of CAWG roots trusted for the certificates of others, besides those of the
   *  wallet's own. `trust` replaces how DIDs are resolved and status is checked, for example in tests. `accept`: what the
   *  app has screens for besides sign-offs and delegation credentials (see SignoffExtra). Without it such a request is
   *  refused, so that nobody approves what their app doesn't show. */
  public constructor(
    public readonly options: { trustedRoots?: string[]; trust?: TrustOverrides; accept?: readonly SignoffExtra[] } = {}
  ) {}

  public trust(agentContext: AgentContext): Trust {
    return makeTrust(agentContext, this.options.trust)
  }

  public register(dependencyManager: DependencyManager) {
    dependencyManager.registerInstance(CawgSignoffModule, this)
  }

  public async initialize(agentContext: AgentContext) {
    // The requester queues notices and revocations while the wallet's WebSocket is closed: reopen it for every active
    // grant once the agent is up, on every start (an app may restart an agent by initializing it again)
    setTimeout(() => {
      this.reconnectGrants(agentContext).catch((error: unknown) =>
        agentContext.config.logger.warn('CAWG Sign-off: could not reopen the grants’ connections', { error })
      )
    }, RECONNECT_DELAY_MS)

    if (this.initialized.has(agentContext.dependencyManager)) return
    this.initialized.add(agentContext.dependencyManager)
    const plaintexts = PlaintextStore.for(agentContext)
    type Take = (context: AgentContext, message: ReceivedMessage, connection: DidCommConnectionRecord) => unknown
    const handler = (supported: DidCommMessageHandler['supportedMessages'][number], take: Take): DidCommMessageHandler => ({
      supportedMessages: [supported],
      handle: async (ctx) => {
        const message = plaintexts.get(ctx.message.id, ctx.connection)
        if (ctx.connection && message) await take(ctx.agentContext, message, ctx.connection)
        return undefined
      },
    })
    const queue =
      (kind: 'request' | 'sign-request'): Take =>
      (_, message, connection) =>
        this.inboxes.get(connection.id)?.push({ kind, message })
    const handlers: DidCommMessageHandler[] = [
      handler(SignoffRequestMessage, queue('request')),
      handler(SignoffSignRequestMessage, queue('sign-request')),
      handler(SignoffAckMessage, async (context, message, connection) => {
        const inbox = this.inboxes.get(connection.id)
        if (inbox) inbox.push({ kind: 'ack', message })
        // The exchange here has ended: a remote agent took its time to accept a grant
        else await this.lateAck(context, message, connection)
      }),
      handler(SignoffNoticeMessage, (context, message, connection) => this.recordNotice(context, message, connection)),
      handler(SignoffRevokeMessage, (context, message, connection) => this.recordRevoked(context, message, connection)),
    ]
    agentContext.dependencyManager.resolve(DidCommMessageHandlerRegistry).registerMessageHandlers(handlers)
    agentContext.dependencyManager
      .resolve(DidCommFeatureRegistry)
      .register(new DidCommProtocol({ id: SIGNOFF_PIURI, roles: ['wallet', 'principal', 'agent'] }))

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
        const problem = {
          kind: 'problem' as const,
          code: m.code ?? m.description?.code ?? 'unknown',
          comment: m.comment ?? m.description?.en ?? '',
          threadId: m.thread?.parentThreadId ?? m.threadId,
        }
        const inbox = this.inboxes.get(payload.connection.id)
        if (inbox) return inbox.push(problem)
        this.lateProblem(agentContext, problem.threadId, payload.connection).catch((error: unknown) =>
          agentContext.config.logger.warn('CAWG Sign-off: could not record that a grant failed', { error })
        )
      })
  }

  /** Starts queueing what the requester sends on `connectionId`, until `close`. */
  public open(connectionId: string) {
    if (!this.inboxes.has(connectionId)) this.inboxes.set(connectionId, new Inbox())
  }

  /** The requester's next message on `connectionId`, within `ms`. */
  public next(connectionId: string, ms: number): Promise<SignoffReceived> {
    const inbox = this.inboxes.get(connectionId)
    if (!inbox) throw new Error('No exchange is open on this connection')
    return inbox.next(ms)
  }

  /** Forgets a finished exchange's queue. */
  public close(connectionId: string) {
    this.inboxes.delete(connectionId)
  }

  /** Addresses `msg` to the requester on `connection`, lets `finish` add a proof (it must come last), and sends it
   *  on a WebSocket. Returns the message as sent. */
  public async send(
    agentContext: AgentContext,
    connection: DidCommConnectionRecord,
    msg: Omit<DidCommV2PlaintextMessage, 'id' | 'from' | 'to'> & { type: string; id?: string; expires_time: number },
    finish?: (addressed: DidCommV2PlaintextMessage) => Promise<DidCommV2PlaintextMessage>
  ): Promise<DidCommV2PlaintextMessage> {
    if (!connection.did || !connection.theirDid) throw new Error('The connection to the requester has no DIDs')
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
      message: new SignoffOutboundMessage(addressed),
    })
    await agentContext.dependencyManager.resolve(DidCommMessageSender).sendMessage(outbound, WEBSOCKET_ONLY)
    return addressed
  }

  /** Opens the WebSocket to the requester with a trust ping that asks for return routing; the requester then sends
   *  on it (the `request`, or queued notices). */
  public async openSocket(agentContext: AgentContext, connection: DidCommConnectionRecord) {
    const expires_time = Math.floor(Date.now() / 1000) + PING_SECONDS
    await this.send(agentContext, connection, { type: TRUST_PING, expires_time, body: { response_requested: true } })
  }

  /** Reopens the connection of every active or pending grant, so the requester can deliver what it queued. */
  public async reconnectGrants(agentContext: AgentContext) {
    const connections = agentContext.dependencyManager.resolve(DidCommConnectionService)
    const grants: AnyGrant[] = [...(await findGrants(agentContext)), ...(await findZcapGrants(agentContext))]
    const active = grants.filter((g) => g.status === 'active' || (g.status === 'pending' && isOpen(g)))
    for (const connectionId of new Set(active.map((g) => g.connectionId))) {
      const connection = await connections.findById(agentContext, connectionId)
      if (!connection) continue
      await this.openSocket(agentContext, connection).catch(() => undefined)
      for (const grant of active) {
        if (grant.connectionId !== connectionId || !isZcapGrant(grant) || grant.status !== 'pending') continue
        await this.sendGrant(agentContext, connection, grant).catch(() => undefined)
      }
    }
  }

  /** Sends a capability's `grant` as it was signed: the service answers a repeat with the same ack. */
  public async sendGrant(agentContext: AgentContext, connection: DidCommConnectionRecord, { message }: ZcapGrant) {
    if (message) await this.send(agentContext, connection, message as DidCommV2PlaintextMessage & { expires_time: number })
  }

  private emit(agentContext: AgentContext, grant: AnyGrant, change: SignoffGrantChangedEvent['payload']['change']) {
    const events = agentContext.dependencyManager.resolve(EventEmitter)
    if (isZcapGrant(grant)) {
      return events.emit<SignoffZcapGrantChangedEvent>(agentContext, {
        type: SIGNOFF_ZCAP_GRANT_CHANGED_EVENT,
        payload: { grant, change },
      })
    }
    events.emit<SignoffGrantChangedEvent>(agentContext, {
      type: SIGNOFF_GRANT_CHANGED_EVENT,
      payload: { grant, change },
    })
  }

  /** Checks a `granted` ack against the pending grant it answers, and makes the grant active. Throws with the reason if
   *  it doesn't hold. */
  public async activateGrant(agentContext: AgentContext, ack: ReceivedMessage, grant: SignoffGrant): Promise<SignoffGrant> {
    ack.checkTimes({ deadline: Date.parse(grant.pendingUntil ?? '') / 1000 })
    ack.checkShape(GRANTED_SHAPE)
    if (ack.body.status !== 'granted' || ack.body.grant_id !== grant.grantId) throw new Error('the ack is not for this grant')
    const credential = ack.json<Json>('delegation') ?? {}
    await checkGrantedDelegation(agentContext, credential, grant.credential)
    const updated = await updateGrant(agentContext, grant.grantId, (g) =>
      g.status === 'pending' ? { ...g, status: 'active', pendingUntil: undefined, credential } : g
    )
    return updated ?? grant
  }

  /** Checks the ack to a capability against the grant it answers, and makes the grant active. Throws with the reason if it
   *  doesn't hold: the grant then stays pending, since the service may have it. */
  public async activateZcap(agentContext: AgentContext, ack: ReceivedMessage, grant: ZcapGrant): Promise<ZcapGrant> {
    ack.checkTimes({ deadline: Date.parse(grant.pendingUntil ?? '') / 1000 })
    ack.checkShape(ZCAP_GRANTED_SHAPE)
    const { status, grant_id, attribution, delegation_url: delegationUrl } = ack.body
    if (status !== 'granted' || grant_id !== grant.grantId) throw new Error('the ack is not for this grant')
    if (attribution !== grant.attribution) throw new Error(`the ack says that the grant is ${String(attribution)}`)
    if (typeof delegationUrl !== 'string' || !/^https:\/\/\S+$/.test(delegationUrl)) throw new Error('the ack has no delegation URL')
    const updated = await updateGrant<ZcapGrant>(agentContext, grant.grantId, (g) =>
      g.status === 'pending' ? { ...g, status: 'active', pendingUntil: undefined, message: undefined, delegationUrl } : g
    )
    return updated ?? grant
  }

  private async pendingGrant(agentContext: AgentContext, threadId: string | undefined, connection: DidCommConnectionRecord) {
    const grants: AnyGrant[] = [...(await findGrants(agentContext)), ...(await findZcapGrants(agentContext))]
    return grants.find(
      (g) => g.status === 'pending' && g.requestId === threadId && g.connectionId === connection.id
    )
  }

  private async lateAck(agentContext: AgentContext, ack: ReceivedMessage, connection: DidCommConnectionRecord) {
    const grant = await this.pendingGrant(agentContext, ack.threadId, connection)
    if (!grant) return
    try {
      const activated = isZcapGrant(grant)
        ? await this.activateZcap(agentContext, ack, grant)
        : await this.activateGrant(agentContext, ack, grant)
      this.emit(agentContext, activated, 'granted')
    } catch (error) {
      agentContext.config.logger.warn(`CAWG Sign-off: refused an ack for ${grant.grantId}: ${(error as Error).message}`)
    }
  }

  private async lateProblem(agentContext: AgentContext, threadId: string | undefined, connection: DidCommConnectionRecord) {
    const grant = await this.pendingGrant(agentContext, threadId, connection)
    if (!grant) return
    const updated = await updateGrant<AnyGrant>(agentContext, grant.grantId, (g) => ({ ...g, status: 'failed' }))
    if (updated) this.emit(agentContext, updated, 'failed')
  }

  /** A `notice` carries no proof: it counts only on the connection the grant was made on. */
  private async recordNotice(agentContext: AgentContext, notice: ReceivedMessage, connection: DidCommConnectionRecord) {
    const { logger } = agentContext.config
    const grant = await findAnyGrant(agentContext, String(notice.body.grant_id))
    if (!grant || grant.connectionId !== connection.id) {
      return logger.warn(`CAWG Sign-off: notice for an unknown grant ${String(notice.body.grant_id)}`)
    }
    if (isZcapGrant(grant)) return this.recordZcapNotice(agentContext, notice, grant)
    try {
      notice.checkTimes({ longest: DAY_SECONDS })
      notice.checkShape(NOTICE_SHAPE)
      if (NOTICE_SHAPE.body.some((name) => typeof notice.body[name] !== 'string')) throw new Error('a field is not text')
      if (notice.body.agent !== grant.agent) throw new Error('it names another agent')
    } catch (error) {
      return logger.warn(`CAWG Sign-off: refused a notice for ${grant.grantId}: ${(error as Error).message}`)
    }
    const { asset_sha256, manifest_label, signed_at, agent } = notice.body as Record<string, string>
    const updated = await updateGrant(agentContext, grant.grantId, (g) => ({
      ...g,
      notices: [
        ...g.notices.filter((n) => n.manifestLabel !== manifest_label),
        {
          manifestLabel: manifest_label,
          assetSha256: asset_sha256,
          signedAt: signed_at,
          agent,
          receivedAt: new Date().toISOString(),
        },
      ],
    }))
    if (updated) this.emit(agentContext, updated, 'notice')
  }

  private async recordZcapNotice(agentContext: AgentContext, notice: ReceivedMessage, grant: ZcapGrant) {
    const { invocation_id, hard_binding, role, signed_at, agent } = notice.body
    try {
      notice.checkTimes({ longest: DAY_SECONDS })
      notice.checkShape(ZCAP_NOTICE_SHAPE)
      if ([invocation_id, role, signed_at, agent].some((value) => typeof value !== 'string')) throw new Error('a field is not text')
      if (!isObject(hard_binding) || typeof hard_binding.url !== 'string' || typeof hard_binding.hash !== 'string') {
        throw new Error('it does not say which file it is for')
      }
      if (agent !== grant.agent) throw new Error('it names another agent')
    } catch (error) {
      agentContext.config.logger.warn(`CAWG Sign-off: refused a notice for ${grant.grantId}: ${(error as Error).message}`)
      return
    }
    const added = {
      invocationId: invocation_id as string,
      hardBinding: { url: hard_binding.url as string, hash: hard_binding.hash as string },
      role: role as string,
      signedAt: signed_at as string,
      agent: agent as string,
      receivedAt: new Date().toISOString(),
    }
    const updated = await updateGrant<ZcapGrant>(agentContext, grant.grantId, (g) => ({
      ...g,
      notices: [...g.notices.filter((n) => n.invocationId !== added.invocationId), added],
    }))
    if (updated) this.emit(agentContext, updated, 'notice')
  }

  /** The requester says it revoked a grant: signed by a key that its did:web lists now, on the grant's connection. */
  private async recordRevoked(agentContext: AgentContext, revoke: ReceivedMessage, connection: DidCommConnectionRecord) {
    const grant = await findAnyGrant(agentContext, String(revoke.body.grant_id))
    if (grant?.status === 'revoked') return
    const trust = this.trust(agentContext)
    try {
      revoke.checkTimes({ longest: DAY_SECONDS })
      revoke.checkShape(REVOKE_SHAPE)
      if (!grant || grant.connectionId !== connection.id || !grant.requestId || grant.requestId !== revoke.body.request_id) {
        throw new Error('it is not for a grant made with this requester')
      }
      await verifyDidWebProof(agentContext, trust.resolveDid, revoke.plaintext, grant.requesterDid, {
        type: SIGNOFF_PROOF_TYPE,
        id: 'proof',
      })
    } catch (error) {
      agentContext.config.logger.warn(`CAWG Sign-off: refused a revocation: ${(error as Error).message}`)
      await this.send(agentContext, connection, {
        type: PROBLEM_REPORT_TYPE,
        pthid: revoke.id,
        expires_time: Math.floor(Date.now() / 1000) + PING_SECONDS,
        body: { code: SignoffProblem.keyBinding, comment: 'the revocation could not be verified' },
      }).catch(() => undefined)
      return
    }
    // The notice says what the requester did; the status list is what others go by
    const revokedStatus = await trust.credentialStatus(grantStatusEntry(grant))
    const updated = await updateGrant<AnyGrant>(agentContext, grant.grantId, (g) =>
      g.status === 'revoked'
        ? g
        : {
            ...g,
            status: 'revoked',
            revokedBy: 'requester',
            revokedReason: revoke.text('reason'),
            revokedAt: new Date().toISOString(),
            revokedStatus,
          }
    )
    if (updated) this.emit(agentContext, updated, 'revoked')
  }
}
