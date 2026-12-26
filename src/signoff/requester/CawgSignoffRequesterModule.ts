// A Credo module for the requester's side of CAWG Sign-off 1.0 (DIDComm v2): it carries the messages between an
// exchange (CawgSignoffRequester) and the wallet that took its invitation.
//
// Credo hands on a message in its own v1-like shape, but a wallet's proof covers the message as it was sent. So the
// module keeps each plaintext as it comes out of its envelope, and exchanges read those.
import {
  type AgentContext,
  areEquivalentDidPeer4Forms,
  type DependencyManager,
  EventEmitter,
  type Module,
  utils,
} from '@credo-ts/core'
import {
  type DidCommConnectionRecord,
  DidCommConnectionService,
  DidCommEventTypes,
  DidCommFeatureRegistry,
  DidCommMessageHandlerRegistry,
  type DidCommMessageProcessedEvent,
  DidCommMessageSender,
  DidCommProtocol,
  DidCommV2EnvelopeService,
  type DidCommV2PlaintextMessage,
  getOutboundDidCommMessageContext,
  parseMessageType,
} from '@credo-ts/didcomm'

import { SignoffInboundMessage } from '../CawgSignoffModule.js'
import { SignoffOutboundMessage } from '../outbound.js'
import { SIGNOFF_PIURI, SIGNOFF_TYPES } from '../protocol.js'

export class SignoffConsentMessage extends SignoffInboundMessage {
  public static readonly type = parseMessageType(SIGNOFF_TYPES.consent)
  public readonly type = SignoffConsentMessage.type.messageTypeUri
}
export class SignoffDeclineMessage extends SignoffInboundMessage {
  public static readonly type = parseMessageType(SIGNOFF_TYPES.decline)
  public readonly type = SignoffDeclineMessage.type.messageTypeUri
}
export class SignoffSignatureMessage extends SignoffInboundMessage {
  public static readonly type = parseMessageType(SIGNOFF_TYPES.signature)
  public readonly type = SignoffSignatureMessage.type.messageTypeUri
}

export type SignoffOutgoing = Omit<DidCommV2PlaintextMessage, 'id' | 'from' | 'to'> & { type: string }

/** Plaintexts kept until their message is processed; those of messages Credo refuses are dropped as others arrive. */
const MAX_PLAINTEXTS = 500
/** Messages a wallet can send ahead of what the exchange waits for. */
const MAX_QUEUED = 20

/** The messages of the one wallet that took an invitation. */
export class SignoffChannel {
  private readonly ready: DidCommV2PlaintextMessage[] = []
  private waiting?: { resolve: (message: DidCommV2PlaintextMessage) => void; reject: (error: Error) => void }
  private closed?: Error
  /** Set once a wallet has taken the invitation. */
  public connection?: DidCommConnectionRecord

  public push(message: DidCommV2PlaintextMessage) {
    if (this.waiting) this.waiting.resolve(message)
    else if (this.ready.length < MAX_QUEUED) this.ready.push(message)
  }

  /** The wallet's next message; rejects with `late()` after `ms`, or when the channel is closed. */
  public next(ms: number, late: () => Error): Promise<DidCommV2PlaintextMessage> {
    if (this.closed) return Promise.reject(this.closed)
    const ready = this.ready.shift()
    if (ready) return Promise.resolve(ready)
    return new Promise((resolve, reject) => {
      const settle = (act: () => void) => {
        clearTimeout(timer)
        this.waiting = undefined
        act()
      }
      const timer = setTimeout(() => settle(() => reject(late())), Math.max(0, ms))
      this.waiting = {
        resolve: (message) => settle(() => resolve(message)),
        reject: (error) => settle(() => reject(error)),
      }
    })
  }

  public close(error: Error) {
    if (this.closed) return
    this.closed = error
    this.waiting?.reject(error)
  }
}

export class CawgSignoffRequesterModule implements Module {
  /** By out-of-band record. */
  private readonly channels = new Map<string, SignoffChannel>()
  private readonly plaintexts = new Map<string, DidCommV2PlaintextMessage>()
  private readonly initialized = new WeakSet<object>()

  public register(dependencyManager: DependencyManager) {
    dependencyManager.registerInstance(CawgSignoffRequesterModule, this)
  }

  public async initialize(agentContext: AgentContext) {
    const deps = agentContext.dependencyManager
    if (this.initialized.has(deps)) return
    this.initialized.add(deps)

    const envelopes = deps.resolve(DidCommV2EnvelopeService)
    const unpack = envelopes.unpack.bind(envelopes)
    envelopes.unpack = async (...args) => {
      const result = await unpack(...args)
      if (this.channels.size) {
        this.plaintexts.set(result.plaintext.id, JSON.parse(JSON.stringify(result.plaintext)))
        if (this.plaintexts.size > MAX_PLAINTEXTS) this.plaintexts.delete([...this.plaintexts.keys()][0])
      }
      return result
    }

    deps
      .resolve(DidCommMessageHandlerRegistry)
      .registerMessageHandlers(
        [SignoffConsentMessage, SignoffDeclineMessage, SignoffSignatureMessage].map((message) => ({
          supportedMessages: [message],
          handle: async () => undefined,
        }))
      )
    deps
      .resolve(DidCommFeatureRegistry)
      .register(new DidCommProtocol({ id: SIGNOFF_PIURI, roles: ['requester'] }))
    // Every message, so that a trust ping tells the exchange that a wallet is there
    deps
      .resolve(EventEmitter)
      .on<DidCommMessageProcessedEvent>(DidCommEventTypes.DidCommMessageProcessed, ({ payload }) =>
        this.received(payload.message.id, payload.connection)
      )
  }

  private received(messageId: string, connection?: DidCommConnectionRecord) {
    const plaintext = this.plaintexts.get(messageId)
    this.plaintexts.delete(messageId)
    const channel = connection?.outOfBandId ? this.channels.get(connection.outOfBandId) : undefined
    if (!plaintext || !connection || !channel) return
    // Credo has authenticated the sender as the connection's peer; ids are the senders' choice, so check that the
    // plaintext kept under this one is the same peer's
    if (!plaintext.from || !connection.theirDid) return
    if (!areEquivalentDidPeer4Forms(plaintext.from, connection.theirDid)) return
    // The first wallet to take the invitation has it
    if (channel.connection && channel.connection.id !== connection.id) return
    channel.connection = connection
    channel.push(plaintext)
  }

  /** Whether an exchange is open. A service can refuse WebSockets while there is none. */
  public get active() {
    return this.channels.size > 0
  }

  public open(outOfBandId: string): SignoffChannel {
    const channel = new SignoffChannel()
    this.channels.set(outOfBandId, channel)
    return channel
  }

  public close(outOfBandId: string, error: Error) {
    this.channels.get(outOfBandId)?.close(error)
    this.channels.delete(outOfBandId)
  }

  /** Sends to the wallet, on the WebSocket it opened. Returns the message's id. `finish` gets the message as it will be
   *  sent, to add a proof. */
  public async send(
    agentContext: AgentContext,
    connectionId: string,
    message: SignoffOutgoing,
    finish: (message: DidCommV2PlaintextMessage) => Promise<DidCommV2PlaintextMessage> = async (m) => m
  ): Promise<string> {
    const deps = agentContext.dependencyManager
    const connectionRecord = await deps.resolve(DidCommConnectionService).getById(agentContext, connectionId)
    if (!connectionRecord.did || !connectionRecord.theirDid) throw new Error('The connection to the wallet has no DIDs')
    const plaintext = await finish({
      created_time: Math.floor(Date.now() / 1000),
      ...message,
      id: utils.uuid(),
      from: connectionRecord.did,
      to: [connectionRecord.theirDid],
    })
    const outbound = await getOutboundDidCommMessageContext(agentContext, {
      connectionRecord,
      message: new SignoffOutboundMessage(plaintext),
    })
    await deps.resolve(DidCommMessageSender).sendMessage(outbound)
    return plaintext.id
  }
}
