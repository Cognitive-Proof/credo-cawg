// Inbound messages as they were sent. Credo hands on a message in its own v1-like shape, but proofs cover the
// plaintext that came out of the envelope, so every check here, and everything shown to the person, uses that.
import { type AgentContext, areEquivalentDidPeer4Forms, EventEmitter, TypedArrayEncoder } from '@credo-ts/core'
import {
  type DidCommConnectionRecord,
  DidCommEventTypes,
  type DidCommMessageProcessedEvent,
  DidCommV2EnvelopeService,
  type DidCommV2PlaintextMessage,
} from '@credo-ts/didcomm'

/** How far ahead of this clock a sender's may be. Expiry has no such allowance. */
export const CLOCK_SKEW_SECONDS = 60
export const DAY_SECONDS = 86_400

export type JsonObject = Record<string, unknown>

export const isObject = (value: unknown): value is JsonObject =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

/** A message that breaks the common rules: its times (`expired`), or its shape or addressing (`malformed`). */
export class MessageError extends Error {
  public constructor(
    public readonly kind: 'expired' | 'malformed',
    message: string
  ) {
    super(message)
  }
}

/** The fields and attachments a message must have, and may have. Anything else is refused. */
export interface MessageShape {
  body: readonly string[]
  optionalBody?: readonly string[]
  attachments?: readonly string[]
  optionalAttachments?: readonly string[] | ((id: string) => boolean)
}

/** An attachment's `data.base64`. DIDComm v2 has it in base64url without padding; some agents send standard base64. */
export const attachmentBase64 = (bytes: Uint8Array) => TypedArrayEncoder.toBase64Url(bytes)
const attachmentBytes = (base64: string) =>
  TypedArrayEncoder.fromBase64Url(base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''))

/** A message that came authenticated from a connection's peer, as it was sent. */
export class ReceivedMessage {
  public constructor(public readonly plaintext: DidCommV2PlaintextMessage) {}

  public get id() {
    return this.plaintext.id
  }
  public get type() {
    return this.plaintext.type
  }
  /** The thread: its own id for a message that starts one. */
  public get threadId() {
    return this.plaintext.thid ?? this.plaintext.id
  }
  public get parentThreadId() {
    return this.plaintext.pthid
  }
  public get body(): JsonObject {
    return isObject(this.plaintext.body) ? this.plaintext.body : {}
  }
  /** `expires_time`, in seconds. */
  public get expiresTime() {
    return this.plaintext.expires_time as number
  }
  public get attachments(): NonNullable<DidCommV2PlaintextMessage['attachments']> {
    return this.plaintext.attachments ?? []
  }
  public attachment(id: string): NonNullable<DidCommV2PlaintextMessage['attachments']>[number] | undefined {
    return this.attachments.find((a) => a.id === id)
  }
  public json<T = unknown>(id: string): T | undefined {
    return (this.attachment(id)?.data as { json?: unknown } | undefined)?.json as T | undefined
  }
  public bytes(id: string): Uint8Array | undefined {
    const base64 = (this.attachment(id)?.data as { base64?: unknown } | undefined)?.base64
    return typeof base64 === 'string' ? attachmentBytes(base64) : undefined
  }
  /** A text field of the body. */
  public text(name: string): string | undefined {
    const value = this.body[name]
    return typeof value === 'string' ? value : undefined
  }

  /** Checks the times: not from the future, not expired, not longer than `longest`, and not past `deadline` (the
   *  `expires_time` of the message that opened the exchange). All in seconds. */
  public checkTimes(options: { now?: number; longest?: number; deadline?: number } = {}) {
    const now = options.now ?? Date.now() / 1000
    const { created_time: created, expires_time: expires } = this.plaintext
    if (!Number.isInteger(created) || !Number.isInteger(expires)) {
      throw new MessageError('malformed', 'a message needs `created_time` and `expires_time`')
    }
    if ((created as number) > now + CLOCK_SKEW_SECONDS) throw new MessageError('malformed', 'the message is from the future')
    if (now >= (expires as number)) throw new MessageError('expired', 'the message has expired')
    if (options.longest !== undefined && (expires as number) - (created as number) > options.longest) {
      throw new MessageError('malformed', 'the message is valid for longer than the protocol allows')
    }
    if (options.deadline !== undefined && (expires as number) > options.deadline) {
      throw new MessageError('malformed', 'the message expires after the exchange it is in')
    }
  }

  /** Checks that the message has what `shape` asks for and nothing else. */
  public checkShape(shape: MessageShape) {
    const malformed = (reason: string) => new MessageError('malformed', reason)
    if (this.plaintext.body !== undefined && !isObject(this.plaintext.body)) throw malformed('the body is not an object')
    const missing = shape.body.find((name) => this.body[name] === undefined || this.body[name] === null)
    if (missing) throw malformed(`the message has no \`${missing}\``)
    const known = [...shape.body, ...(shape.optionalBody ?? [])]
    const extra = Object.keys(this.body).find((name) => !known.includes(name))
    if (extra) throw malformed(`the message has an unexpected field \`${extra}\``)

    const ids = this.attachments.map((a) => a.id)
    const { attachments = [], optionalAttachments = [] } = shape
    const optional =
      typeof optionalAttachments === 'function' ? optionalAttachments : (id: string) => optionalAttachments.includes(id)
    for (const id of attachments) if (!ids.includes(id)) throw malformed(`the message has no \`${id}\` attachment`)
    ids.forEach((id, n) => {
      if (!id || ids.indexOf(id) !== n) throw malformed('the attachments need ids of their own')
      if (!attachments.includes(id) && !optional(id)) throw malformed(`the message has an unexpected attachment \`${id}\``)
    })
  }
}

/** Plaintexts kept until their message is processed; those of messages Credo refuses are dropped as others arrive. */
const MAX_PLAINTEXTS = 100

/** Keeps each authcrypted plaintext while Credo processes its message. */
export class PlaintextStore {
  private static readonly stores = new WeakMap<object, PlaintextStore>()
  private readonly plaintexts = new Map<string, DidCommV2PlaintextMessage>()

  /** The agent's store: one, however many modules use it. */
  public static for(agentContext: AgentContext): PlaintextStore {
    const deps = agentContext.dependencyManager
    let store = PlaintextStore.stores.get(deps)
    if (!store) {
      store = new PlaintextStore()
      PlaintextStore.stores.set(deps, store)
      store.attach(agentContext)
    }
    return store
  }

  private attach(agentContext: AgentContext) {
    const deps = agentContext.dependencyManager
    const envelopes = deps.resolve(DidCommV2EnvelopeService)
    const unpack = envelopes.unpack.bind(envelopes)
    envelopes.unpack = async (...args) => {
      const result = await unpack(...args)
      const { plaintext, senderKid } = result
      // Only authcrypt proves a sender, and it must be the one the message names
      if (senderKid && plaintext.from && areEquivalentDidPeer4Forms(senderKid.split('#')[0], plaintext.from)) {
        this.plaintexts.set(plaintext.id, JSON.parse(JSON.stringify(plaintext)))
        if (this.plaintexts.size > MAX_PLAINTEXTS) this.plaintexts.delete([...this.plaintexts.keys()][0])
      }
      return result
    }
    deps
      .resolve(EventEmitter)
      .on<DidCommMessageProcessedEvent>(DidCommEventTypes.DidCommMessageProcessed, ({ payload }) => {
        // After every other listener of this event has had it
        queueMicrotask(() => this.plaintexts.delete(payload.message.id))
      })
  }

  /** The message `id` as `connection`'s peer sent it to this agent. */
  public get(id: string, connection?: DidCommConnectionRecord): ReceivedMessage | undefined {
    const plaintext = this.plaintexts.get(id)
    if (!plaintext?.from || !connection?.theirDid || !connection.did) return undefined
    // Ids are the senders' choice, so check that the plaintext kept under this one is the same peer's
    if (!areEquivalentDidPeer4Forms(plaintext.from, connection.theirDid)) return undefined
    if (plaintext.to?.length !== 1 || !areEquivalentDidPeer4Forms(plaintext.to[0], connection.did)) return undefined
    return new ReceivedMessage(plaintext)
  }
}
