// Two Credo agents over a WebSocket, certificates for them, and a peer that a test drives message by message.
import {
  Agent,
  DidKey,
  DidsModule,
  Kms,
  KeyDidResolver,
  type Module,
  PeerDidResolver,
  type X509Certificate,
  X509KeyUsage,
} from '@credo-ts/core'
import {
  DidCommMessageHandlerRegistry,
  DidCommModule,
  DidCommOutOfBandApi,
  type DidCommV2PlaintextMessage,
  DidCommWsOutboundTransport,
  parseMessageType,
} from '@credo-ts/didcomm'
import {
  agentDependencies,
  DidCommWsInboundTransport,
  NodeInMemoryKeyManagementStorage,
  NodeKeyManagementService,
} from '@credo-ts/node'
import { generateKeyPairSync, sign } from 'node:crypto'
import type { AddressInfo } from 'node:net'
import type { WebSocketServer } from 'ws'

import {
  attachProof,
  CawgSignoffRequesterModule,
  certificateFingerprint,
  type JsonObject,
  type ProofSigner,
  type ReceivedMessage,
  saveCawgCertificate,
  SignoffInboundMessage,
} from '../src/index.js'
import { MemoryStorageModule } from './memory.js'

export const DAY = 86_400_000

export const makeAgent = (modules: Record<string, Module>, server?: WebSocketServer) =>
  new Agent({
    config: { allowInsecureHttpUrls: true },
    dependencies: agentDependencies,
    modules: {
      storage: new MemoryStorageModule(),
      kms: new Kms.KeyManagementModule({
        backends: [new NodeKeyManagementService(new NodeInMemoryKeyManagementStorage())],
      }),
      dids: new DidsModule({ resolvers: [new PeerDidResolver(), new KeyDidResolver()] }),
      didcomm: new DidCommModule({
        endpoints: server ? [`ws://localhost:${(server.address() as AddressInfo).port}`] : [],
        didcommVersions: ['v2'],
        transports: {
          inbound: server ? [new DidCommWsInboundTransport({ server })] : [],
          outbound: [new DidCommWsOutboundTransport()],
        },
        connections: { autoAcceptConnections: true, autoCreateConnectionOnFirstMessage: true },
        credentials: false,
        proofs: false,
        mediator: false,
        mediationRecipient: false,
      }),
      ...modules,
    },
  }) as unknown as Agent

export const ed25519 = async (agent: Agent): Promise<{ keyId: string; jwk: Kms.PublicJwk }> => {
  const { publicJwk, keyId } = await agent.kms.createKey({ type: { kty: 'OKP', crv: 'Ed25519' } })
  return { keyId, jwk: Kms.PublicJwk.fromPublicJwk({ ...publicJwk, kid: keyId } as Kms.KmsJwkPublicOkp & { kid: string }) }
}

/** A CA with a root of its own. */
export async function makeCa(agent: Agent, commonName = 'Test CAWG Root') {
  const authority = await ed25519(agent)
  const root = await agent.x509.createCertificate({
    authorityKey: authority.jwk,
    issuer: { commonName },
    validity: { notBefore: new Date(Date.now() - 40 * DAY), notAfter: new Date(Date.now() + 90 * DAY) },
    extensions: {
      basicConstraints: { ca: true },
      keyUsage: { usages: [X509KeyUsage.KeyCertSign, X509KeyUsage.CrlSign] },
      subjectKeyIdentifier: { include: true },
    },
  })
  const issue = (
    subjectPublicKey: Kms.PublicJwk,
    email: string,
    { days = 30, usages = ['1.3.6.1.5.5.7.3.36', '1.3.6.1.5.5.7.3.4'] } = {}
  ): Promise<X509Certificate> =>
    agent.x509.createCertificate({
      authorityKey: authority.jwk,
      subjectPublicKey,
      issuer: { commonName },
      subject: { commonName: 'Pat Participant' },
      validity: { notBefore: new Date(Date.now() - 20 * DAY), notAfter: new Date(Date.now() + days * DAY) },
      extensions: {
        keyUsage: { usages: [X509KeyUsage.DigitalSignature] },
        extendedKeyUsage: { usages: usages as never },
        subjectAlternativeName: { name: [{ type: 'email', value: email }] },
        authorityKeyIdentifier: { include: true },
        subjectKeyIdentifier: { include: true },
      },
    })
  const fingerprint = certificateFingerprint(root.rawCertificate)
  /** Gives `wallet` a new certified key. */
  const certify = async (wallet: Agent, email: string) => {
    const key = await ed25519(wallet)
    const leaf = await issue(key.jwk, email)
    const didKey = new DidKey(key.jwk).did
    await saveCawgCertificate(wallet.context, {
      serial: leaf.data.serialNumber,
      chainPem: `${leaf.toString('pem')}\n${root.toString('pem')}`,
      keyId: key.keyId,
      didKey,
      email,
      notAfter: leaf.data.notAfter.toISOString(),
      method: 'enrollment',
      rootFingerprint: fingerprint,
      issuedAt: new Date().toISOString(),
    })
    return { didKey, leaf, chain: [leaf.rawCertificate, root.rawCertificate] }
  }
  return { root, fingerprint, issue, certify }
}

/** A did:web with one key: its document and a signer. */
export function makeDidWeb(did: string) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const kid = `${did}#key-1`
  const signer: ProofSigner = { kid, sign: async (data) => new Uint8Array(sign(null, data, privateKey)) }
  const document: JsonObject = {
    id: did,
    assertionMethod: [
      { id: kid, type: 'JsonWebKey2020', controller: did, publicKeyJwk: publicKey.export({ format: 'jwk' }) },
    ],
  }
  return { did, signer, document, publicKey }
}

/** Has `agent` take messages of these types, for a Peer. */
export function takeTypes(agent: Agent, types: string[]) {
  agent.context.dependencyManager.resolve(DidCommMessageHandlerRegistry).registerMessageHandlers(
    types.map((uri) => {
      class Taken extends SignoffInboundMessage {
        public static readonly type = parseMessageType(uri)
        public readonly type = Taken.type.messageTypeUri
      }
      return { supportedMessages: [Taken], handle: async () => undefined }
    })
  )
}

/** The other side of an exchange, one message at a time. `agent` needs a CawgSignoffRequesterModule. */
export async function makePeer(agent: Agent, goalCode: string) {
  const deps = agent.context.dependencyManager
  const record = await deps.resolve(DidCommOutOfBandApi).createInvitation({
    didCommVersion: 'v2',
    multiUseInvitation: false,
    label: 'Peer',
    goalCode,
  })
  const invitation = record.outOfBandInvitation.v2Invitation ?? record.outOfBandInvitation
  const module = deps.resolve(CawgSignoffRequesterModule)
  const channel = module.open(record.id)
  type Outgoing = Partial<DidCommV2PlaintextMessage> & { type: string }
  return {
    url: invitation.toUrl({ domain: 'https://peer.example' }),
    invitationId: invitation.id,
    /** The wallet's next message whose type ends so; others are skipped. */
    next: async (suffix: string): Promise<ReceivedMessage> => {
      for (;;) {
        const message = await channel.next(5000, () => new Error(`no ${suffix} came`))
        if (message.type.endsWith(suffix)) return message
        if (message.type.endsWith('problem-report')) throw new Error(JSON.stringify(message.body))
      }
    },
    send: (message: Outgoing, proof?: { signer: ProofSigner; type: string; id: string }) =>
      module.send(
        agent.context,
        channel.connection!.id,
        { expires_time: Math.floor(Date.now() / 1000) + 300, ...message },
        proof && ((msg) => attachProof(msg, proof.signer, proof))
      ),
    close: () => module.close(record.id, new Error('closed')),
  }
}

/** Answers what `agent` fetches. */
export const mockFetch = (agent: Agent, answer: (url: string) => Promise<Response>) => {
  const config = agent.context.config as unknown as Record<'fetch', unknown>
  return vi.spyOn(config, 'fetch', 'get').mockReturnValue((url: unknown) => answer(String(url)))
}
