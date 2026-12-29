// The wallet's checks on a CAWG Sign-off `request`, before it shows it to the person, and the delegation credential
// it issues for a `delegate` request. Each refusal carries the problem code the wallet reports.
import { type AgentContext, utils } from '@credo-ts/core'

import { proofsOf } from '../common/dataIntegrity.js'
import { checkStatusAuthority } from '../common/didWeb.js'
import { sameJson } from '../common/jcs.js'
import { isObject, type MessageShape } from '../common/messages.js'
import { makeTrust, type StatusEntry, type Trust } from '../common/trust.js'
import { checkSignerChain } from './chain.js'
import { checkCosign } from './cosign.js'
import { addProof, type DidKeySigner, isEd25519DidKey, privateTermsDigest, verifyProofs } from './credentials.js'
import {
  CONSENT_LABEL,
  DELEGATION_CONTEXTS,
  DELEGATION_EVIDENCE,
  DELEGATION_LABEL,
  DELEGATION_TYPE,
  type Json,
  MAX_DELEGATION_DAYS,
  MAX_THUMBNAIL_BYTES,
  REGISTRY_LABEL,
  registryUrls,
  type Scope,
  type SignoffRequest,
  SignoffProblem,
  STATUS_CONTEXT,
} from './protocol.js'
import { SignoffRefusal } from './refusal.js'
import { checkZcapRequest } from './zcap.js'

const COMMON_BODY = ['mode', 'purpose', 'requester_did', 'challenge', 'x509']
const shape = (more: MessageShape): MessageShape => ({
  ...more,
  body: [...COMMON_BODY, ...more.body],
  attachments: ['requester-proof', ...(more.attachments ?? [])],
})
const CONSENT_ATTACHMENTS = ['consent', 'agreement']
/** What a `request` has in each mode this package takes. */
export const REQUEST_SHAPES: Record<string, MessageShape> = {
  direct: shape({
    body: ['asset', 'assertions'],
    optionalBody: ['role', 'consent', 'signer_key'],
    attachments: ['thumb'],
    optionalAttachments: CONSENT_ATTACHMENTS,
  }),
  delegated: shape({
    body: ['asset', 'assertions', 'delegation'],
    optionalBody: ['role', 'consent'],
    attachments: ['thumb', 'delegation'],
    optionalAttachments: CONSENT_ATTACHMENTS,
  }),
  delegate: shape({ body: ['delegation'] }),
  accept: shape({ body: ['delegation'], attachments: ['delegation', 'principal_x5c'] }),
  identify: shape({ body: [], optionalBody: ['cards', 'signer_key'] }),
  cosign: shape({
    body: ['asset'],
    optionalBody: ['cards', 'signer_key'],
    attachments: ['thumb', 'credential-0'],
    optionalAttachments: (id) => /^(credential|agreement)-(0|[1-9]\d{0,3})$/.test(id) || isBindingEvidence(id),
  }),
}
/** What a `delegate` request for a capability has. */
export const ZCAP_REQUEST_SHAPE = shape({ body: ['delegation'], optionalBody: ['cards', 'signer_key'] })

/** `cosign`: what a requester may send so that a wallet can check the binding itself. This one doesn't. */
const isBindingEvidence = (id: string) => id === 'asset-layout' || id.startsWith('c2pa.hash.')

/** Who the wallet is: its certified key, its certificate's email(s) and the root its chain leads to. */
export interface SignoffIdentity {
  didKey: string
  emails: string[]
  /** base64url(SHA-256(DER)) of the root. */
  rootFingerprint: string
  /** Every root this wallet trusts, for the certificates of others. Default: its own. */
  trustedRoots?: string[]
}

const subjectOf = (vc: Json) => (vc.credentialSubject ?? {}) as Json
const mailto = (email: string) => `mailto:${email}`

/** The same domain and production, and every use asked for is granted. */
export const scopeCovers = (held: Scope, asked: Scope) =>
  held.domain === asked.domain && held.production === asked.production && asked.uses.every((u) => held.uses.includes(u))

/** The uses a consent credential allows: `permittedUses`, plus `aiTraining` and `digitalReplica` when it allows
 *  those. */
export function consentUses(credential: Json): string[] {
  const terms = (subjectOf(credential).consent ?? {}) as Json
  const uses = Array.isArray(terms.permittedUses)
    ? terms.permittedUses.filter((u): u is string => typeof u === 'string')
    : []
  for (const extra of ['aiTraining', 'digitalReplica']) if (terms[extra] === 'allowed') uses.push(extra)
  return uses
}

/** The base64 data's decoded size. */
const base64Bytes = (base64: string) => {
  const clean = base64.replace(/\s+/g, '')
  return Math.floor((clean.length * 3) / 4) - (clean.endsWith('==') ? 2 : clean.endsWith('=') ? 1 : 0)
}

/**
 * Everything the wallet checks before it asks the person: the mode's shape, the request is not expired and belongs
 * to the invitation the wallet accepted, the requester accepts the wallet's root and Ed25519, the consent (if any)
 * and the delegation (if any). Throws a SignoffRefusal.
 */
export async function checkRequest(
  agentContext: AgentContext,
  request: SignoffRequest,
  self: SignoffIdentity,
  options: { invitationId?: string; now?: number; trust?: Trust } = {}
) {
  const now = options.now ?? Date.now()
  const trust = options.trust ?? makeTrust(agentContext)
  if (!Object.hasOwn(REQUEST_SHAPES, request.mode)) {
    throw new SignoffRefusal(SignoffProblem.unsupportedMode, `mode \`${request.mode}\` is not supported`)
  }
  if (request.expiresAt <= now) {
    throw new SignoffRefusal(SignoffProblem.expired, 'the request has expired')
  }
  if (options.invitationId && request.parentThreadId !== options.invitationId) {
    throw new SignoffRefusal(
      SignoffProblem.payloadMismatch,
      'the request is not tied to the invitation this wallet accepted'
    )
  }
  if (!request.x509?.alg?.includes('Ed25519')) {
    throw new SignoffRefusal(SignoffProblem.untrustedCert, 'the requester does not accept Ed25519')
  }
  if (!request.x509.accepted_roots?.includes(self.rootFingerprint)) {
    throw new SignoffRefusal(SignoffProblem.untrustedCert, "the requester does not accept this wallet's CAWG root")
  }
  for (const { content } of request.assertions.filter((a) => a.label === REGISTRY_LABEL)) {
    try {
      registryUrls(content)
    } catch (error) {
      throw new SignoffRefusal(SignoffProblem.payloadMismatch, (error as Error).message)
    }
  }
  if (!/^[\w-]{42}[AEIMQUYcgkosw048]$/.test(request.challenge)) {
    throw new SignoffRefusal(SignoffProblem.invalidChallenge, 'the request’s challenge is not 32 bytes')
  }
  if (request.signerKey && request.signerKey !== self.didKey) {
    throw new SignoffRefusal(SignoffProblem.untrustedCert, 'the request asks for another key than this wallet’s')
  }
  if (['direct', 'delegated', 'cosign'].includes(request.mode)) checkAsset(request)
  if (request.cards && !(Array.isArray(request.cards) && request.cards.every((c) => isObject(c) && isText(c.issuer) && isText(c.type)))) {
    throw new SignoffRefusal(SignoffProblem.payloadMismatch, 'a card needs an issuer and a type')
  }
  if (request.thumbnail && base64Bytes(request.thumbnail.base64) > MAX_THUMBNAIL_BYTES) {
    throw new SignoffRefusal(SignoffProblem.tooLarge, 'the thumbnail is larger than 256 KB')
  }
  if (Boolean(request.consentRef) !== Boolean(request.consent)) {
    throw new SignoffRefusal(SignoffProblem.consentTampered, '`consent` and the consent attachment must come together')
  }
  switch (request.mode) {
    case 'delegate':
      if (request.zcap) {
        await checkZcap(request, self, trust, now)
        break
      }
      checkDelegate(request, now)
      await checkAuthority(trust, request.requesterDid, request.delegationRequest!.status)
      break
    case 'accept':
      await checkAccept(agentContext, request, self, trust, now)
      break
    case 'delegated':
      await checkDelegated(agentContext, request, self, trust, now)
      break
    case 'cosign':
      await checkCosign(agentContext, request, self, now)
      for (const [n, credential] of (request.credentials ?? []).entries()) {
        await checkConsentTerms(request, credential, request.agreements?.[n], trust)
      }
      break
  }
  if (request.consent) await checkConsent(agentContext, request, self, trust)
}

const isText = (value: unknown): value is string => typeof value === 'string' && value.length > 0

/** A `delegate` request for a capability: what it allows is sane, somebody may say that it is revoked, and the agent is
 *  not the person. */
async function checkZcap(request: SignoffRequest, self: SignoffIdentity, trust: Trust, now: number) {
  const invalid = (reason: string) => new SignoffRefusal(SignoffProblem.delegationInvalid, reason)
  checkZcapRequest(request.zcap, now)
  const { agent, status } = request.zcap!
  if (agent === self.didKey) throw invalid('the agent is this wallet’s own key')
  if (request.asset || request.consentRef || request.consent) throw invalid('a delegate request carries no asset or consent')
  if (!isObject(status)) throw invalid('the delegation has no status entry')
  checkStatusEntry(status, invalid)
  await checkAuthority(trust, request.requesterDid, status)
}

const SHA256 = /^[\w-]{42}[AEIMQUYcgkosw048]$/

function checkAsset(request: SignoffRequest) {
  const malformed = (reason: string) => new SignoffRefusal(SignoffProblem.payloadMismatch, reason)
  const { asset } = request
  if (!isObject(asset)) throw malformed(`a ${request.mode} request needs an asset`)
  const known = ['format', 'sha256', 'thumbnail', 'active_manifest', ...(request.mode === 'cosign' ? ['binding'] : [])]
  const extra = Object.keys(asset).find((k) => !known.includes(k))
  if (extra) throw malformed(`the asset has an unexpected field \`${extra}\``)
  if (typeof asset.format !== 'string' || !SHA256.test(String(asset.sha256)) || asset.thumbnail !== '#thumb') {
    throw malformed('the asset needs a format, a SHA-256 and a thumbnail')
  }
  if (!request.thumbnail) throw malformed('the thumbnail is missing')
  if (request.assertions.some((a) => typeof a?.label !== 'string' || typeof a.summary !== 'string')) {
    throw malformed('an announced assertion needs a label and a summary')
  }
}

/** Who may say that a credential is revoked must be settled before the wallet signs it. */
async function checkAuthority(trust: Trust, requesterDid: string, entry: StatusEntry) {
  try {
    await checkStatusAuthority(trust.resolveDid, requesterDid, entry.statusListIssuer)
  } catch (error) {
    throw new SignoffRefusal(SignoffProblem.statusUnavailable, (error as Error).message)
  }
}

/** Requires current evidence that a credential is not revoked. */
export async function requireActive(trust: Trust, entry: StatusEntry, what = 'delegation') {
  const decision = await trust.credentialStatus(entry)
  if (decision === 'revoked') throw new SignoffRefusal(SignoffProblem.delegationRevoked, `the ${what} was revoked`)
  if (decision !== 'active') {
    throw new SignoffRefusal(SignoffProblem.statusUnavailable, `the status of the ${what} is unavailable`)
  }
}

/** `delegate`: a sane scope, a window of at most 31 days that hasn't ended, an Ed25519 agent did:key, a status
 *  entry, and no asset or consent. */
export function checkDelegate(request: SignoffRequest, now = Date.now()) {
  const invalid = (reason: string) => new SignoffRefusal(SignoffProblem.delegationInvalid, reason)
  const d = request.delegationRequest
  if (!d) throw invalid('a delegate request needs `delegation`')
  if (request.asset || request.consentRef || request.consent)
    throw invalid(`a request to ${request.mode} carries no asset or consent`)
  const { domain, production, uses } = d.scope ?? ({} as Scope)
  if (!['identity', 'asset'].includes(domain)) throw invalid('the domain must be `identity` or `asset`')
  if (
    typeof production !== 'string' ||
    production.trim() !== production ||
    !production.includes(':') ||
    production.length > 512
  ) {
    throw invalid('the production must be a URI, e.g. urn:example:production:summer-shoot')
  }
  if (!Array.isArray(uses) || uses.length === 0 || uses.length > 50) throw invalid('the scope needs 1 to 50 uses')
  const seen = new Set<string>()
  for (const use of uses) {
    if (typeof use !== 'string' || !use || use.trim() !== use || use.length > 128 || seen.has(use)) {
      throw invalid(`invalid or repeated use \`${String(use)}\``)
    }
    seen.add(use)
  }
  const from = Date.parse(d.valid_from)
  const until = Date.parse(d.valid_until)
  if (Number.isNaN(from) || Number.isNaN(until)) throw invalid('the validity window cannot be read')
  if (until <= from || until - from > MAX_DELEGATION_DAYS * 86_400_000) {
    throw invalid(`the window must be at most ${MAX_DELEGATION_DAYS} days`)
  }
  if (until <= now) throw invalid('the window has already ended')
  if (!isEd25519DidKey(d.agent ?? '')) throw invalid('the agent must be an Ed25519 did:key')
  if (d.principal !== undefined) throw invalid('a delegate request names no principal: the wallet does')
  checkStatusEntry(d.status, invalid)
}

function checkStatusEntry(status: StatusEntry | undefined, invalid: (reason: string) => SignoffRefusal) {
  const { statusListCredential, statusListIndex, statusListIssuer, ...extra } = status ?? ({} as StatusEntry)
  if (!/^https:\/\//.test(String(statusListCredential)) || !/^\d+$/.test(String(statusListIndex))) {
    throw invalid('the status entry needs an https list URL and a numeric index')
  }
  if (!/^did:web:[^:#/? ]+(:[^:#/? ]+)+$/.test(String(statusListIssuer))) {
    throw invalid('the status entry needs a `statusListIssuer`: a did:web with a path')
  }
  if (Object.keys(extra).length) throw invalid('the status entry has unexpected fields')
}

/** The `credentialStatus` of a credential for a status entry. */
export const credentialStatusOf = (entry: StatusEntry): Json => ({
  id: `${entry.statusListCredential}#${entry.statusListIndex}`,
  type: 'BitstringStatusListEntry',
  statusPurpose: 'revocation',
  statusListCredential: entry.statusListCredential,
  statusListIssuer: entry.statusListIssuer,
  statusListIndex: entry.statusListIndex,
})

/** What `accept` and `delegated` have in common: the credential is a delegation to this agent, from the principal named,
 *  with the window and status entry of the request, no onward delegation, and valid proofs by its issuer and, when `countersigned`,
 *  then by this agent. */
async function checkHeldDelegation(
  agentContext: AgentContext,
  request: SignoffRequest,
  self: SignoffIdentity,
  countersigned: boolean
) {
  const invalid = (reason: string) => new SignoffRefusal(SignoffProblem.delegationInvalid, reason)
  const d = request.delegationRequest
  const vc = request.delegation
  if (!d) throw invalid(`a request to ${request.mode} needs \`delegation\``)
  if (!vc) throw invalid('no delegation credential is attached')
  const subject = subjectOf(vc)
  if (subject.id !== self.didKey || d.agent !== self.didKey) {
    throw invalid('the delegation is not to this agent')
  }
  if (!d.principal || d.principal !== subject.principal) throw invalid('the delegation is from another principal')
  const types = Array.isArray(vc.type) ? vc.type : []
  if (!types.includes(DELEGATION_TYPE) || !sameJson(vc['@context'], DELEGATION_CONTEXTS)) {
    throw invalid('not a CAWG delegation credential of this draft')
  }
  if (typeof vc.id !== 'string' || !/^urn:uuid:[0-9a-f-]{36}$/i.test(vc.id)) throw invalid('the delegation has no id')
  if (subject.onwardDelegation !== false) throw invalid('the delegation allows onward delegation')
  checkStatusEntry(d.status, invalid)
  if (vc.validFrom !== d.valid_from || vc.validUntil !== d.valid_until) {
    throw invalid('the delegation is not for the window in the request')
  }
  if (!sameJson(vc.credentialStatus, credentialStatusOf(d.status))) {
    throw invalid('the delegation does not have the status entry in the request')
  }
  const proofs = await verifyProofs(agentContext, vc)
  const signers = [String(vc.issuer ?? ''), ...(countersigned ? [self.didKey] : [])]
  if (proofs.length !== signers.length || !proofs.every((p, n) => p.valid && p.signer === signers[n])) {
    throw invalid(
      countersigned
        ? 'the delegation must be signed by its issuer, then by this agent'
        : 'the delegation must be signed by its issuer, and by nobody else'
    )
  }
  return { d, vc, subject, held: subject.scope as Scope | undefined, invalid }
}

/** `accept` (the wallet is asked to be the agent): the principal's delegation to this agent is exactly what the request
 *  says, and its issuer is the holder of a good certificate for the principal's email. */
export async function checkAccept(
  agentContext: AgentContext,
  request: SignoffRequest,
  self: SignoffIdentity,
  trust: Trust,
  now = Date.now()
) {
  const { principal, ...asked } = request.delegationRequest ?? ({} as Partial<NonNullable<SignoffRequest['delegationRequest']>>)
  checkDelegate({ ...request, delegationRequest: request.delegationRequest && (asked as typeof request.delegationRequest) }, now)
  const { d, vc, held, invalid } = await checkHeldDelegation(agentContext, request, self, false)
  if (!sameJson(held, d.scope)) throw invalid('the delegation’s scope is not the one in the request')
  const signer = await checkSignerChain(
    agentContext,
    request.principalChain ?? [],
    (root) => (self.trustedRoots ?? [self.rootFingerprint]).includes(root),
    trust
  )
  if (signer.didKey !== vc.issuer) throw invalid('the delegation is not signed with the principal’s certificate')
  if (signer.emails.length !== 1 || mailto(signer.emails[0]).toLowerCase() !== String(principal).toLowerCase()) {
    throw invalid('the principal’s certificate is for another email')
  }
  await checkAuthority(trust, request.requesterDid, d.status)
  await requireActive(trust, d.status)
}

/** `delegated` (the wallet is the agent): the relayed credential is a delegation this agent accepted, from the principal
 *  named, valid now, not revoked, and covers the use asked for. */
export async function checkDelegated(
  agentContext: AgentContext,
  request: SignoffRequest,
  self: SignoffIdentity,
  trust: Trust,
  now = Date.now()
) {
  const { d, vc, held, invalid } = await checkHeldDelegation(agentContext, request, self, true)
  checkWindow(vc, now)
  if (!held || !d.scope || !Array.isArray(d.scope.uses) || !d.scope.uses.length || !scopeCovers(held, d.scope)) {
    throw new SignoffRefusal(
      SignoffProblem.outOfScope,
      `the delegation covers ${held?.production} for ${held?.uses?.join(', ')}, not ${d.scope?.production} for ${d.scope?.uses?.join(', ')}`
    )
  }
  if (!request.assertions.some((a) => a.label === DELEGATION_LABEL)) throw invalid('`cawg.delegation` is not announced')
  await checkAuthority(trust, request.requesterDid, d.status)
  await requireActive(trust, d.status)
}

/** A delegation is valid now, and for at most 31 days. */
export function checkWindow(vc: Json, now = Date.now()) {
  const from = Date.parse(String(vc.validFrom ?? ''))
  const until = Date.parse(String(vc.validUntil ?? ''))
  if (!(from <= now) || !(until > now)) {
    throw new SignoffRefusal(SignoffProblem.delegationInvalid, 'the delegation is not valid now')
  }
  if (until - from > MAX_DELEGATION_DAYS * 86_400_000) {
    throw new SignoffRefusal(SignoffProblem.delegationInvalid, `the delegation is for more than ${MAX_DELEGATION_DAYS} days`)
  }
}

/** The consent credential: a valid issuer proof; `direct`: its subject is `mailto:` this wallet's email; `delegated`:
 *  its subject is the principal, its evidence a delegation to this agent, and its uses within that delegation;
 *  `cawg.consent` is announced; the private agreement matches the digest. */
export async function checkConsent(
  agentContext: AgentContext,
  request: SignoffRequest,
  self: SignoffIdentity,
  trust: Trust
) {
  const tampered = (reason: string) => new SignoffRefusal(SignoffProblem.consentTampered, reason)
  const credential = request.consent as Json
  const issuer = String(credential.issuer ?? '')
  const proofs = await verifyProofs(agentContext, credential)
  if (!proofs.length || !proofs.every((p) => p.valid) || !proofs.some((p) => p.signer === issuer)) {
    throw tampered('the consent credential has no valid issuer proof')
  }
  const subject = String(subjectOf(credential).id ?? '')
  if (request.mode === 'delegated') {
    const principal = request.delegationRequest?.principal ?? ''
    if (subject.toLowerCase() !== principal.toLowerCase()) {
      throw new SignoffRefusal(
        SignoffProblem.emailMismatch,
        `the consent names ${subject}, not the principal ${principal}`
      )
    }
    const evidence = Array.isArray(credential.evidence) ? (credential.evidence as Json[]) : []
    const held = evidence.find((e) => e.type === DELEGATION_EVIDENCE)?.delegationCredential as Json | undefined
    if (!held) throw tampered('the consent does not carry the delegation as evidence')
    if (subjectOf(held).id !== self.didKey) throw tampered("the consent's evidence is not a delegation to this agent")
    if (!sameJson(held, request.delegation)) throw tampered("the consent's evidence is not the delegation in the request")
    const granted = ((subjectOf(held).scope ?? {}) as Scope).uses ?? []
    const uses = consentUses(credential)
    if (!uses.length || !uses.every((u) => granted.includes(u))) {
      throw new SignoffRefusal(
        SignoffProblem.outOfScope,
        `the consent allows ${uses.join(', ')} but the delegation covers ${granted.join(', ')}`
      )
    }
  } else if (!self.emails.some((e) => mailto(e).toLowerCase() === subject.toLowerCase())) {
    throw new SignoffRefusal(
      SignoffProblem.emailMismatch,
      `the consent names ${subject}, not this wallet's certificate (${self.emails.join(', ')})`
    )
  }
  if (!request.assertions.some((a) => a.label === CONSENT_LABEL)) {
    throw tampered('consent is attached but `cawg.consent` is not announced')
  }
  await checkConsentTerms(request, credential, request.agreement, trust)
}

/** What a consent has beside its public terms: the private agreement, which must match its digest, and who can revoke it. */
async function checkConsentTerms(
  request: SignoffRequest,
  credential: Json,
  agreement: SignoffRequest['agreement'],
  trust: Trust
) {
  const tampered = (reason: string) => new SignoffRefusal(SignoffProblem.consentTampered, reason)
  const terms = subjectOf(credential).privateTermsDigest as Json | undefined
  if (Boolean(terms) !== Boolean(agreement)) {
    throw tampered('the private agreement and the credential’s privateTermsDigest must come together')
  }
  if (terms && agreement) {
    let digest: string
    try {
      digest = privateTermsDigest(agreement.salt, agreement.agreement)
    } catch (error) {
      throw tampered((error as Error).message)
    }
    if (terms.alg !== 'sha256' || terms.digest !== digest) {
      throw tampered("the private agreement does not match the credential's privateTermsDigest")
    }
  }
  if (credential.credentialStatus !== undefined) {
    const status = credential.credentialStatus as Json
    const contexts = Array.isArray(credential['@context']) ? credential['@context'] : []
    if (!isObject(status) || status.statusPurpose !== 'revocation' || !contexts.includes(STATUS_CONTEXT)) {
      throw tampered('the consent’s status entry is not one this wallet reads')
    }
    const entry = {
      statusListCredential: status.statusListCredential,
      statusListIndex: status.statusListIndex,
      statusListIssuer: status.statusListIssuer,
    } as StatusEntry
    checkStatusEntry(entry, tampered)
    await checkAuthority(trust, request.requesterDid, entry)
    const decision = await trust.credentialStatus(entry)
    if (decision === 'revoked') throw tampered('the consent was revoked')
    if (decision !== 'active') {
      throw new SignoffRefusal(SignoffProblem.statusUnavailable, 'the status of the consent is unavailable')
    }
  }
}

/** The delegation credential for a `delegate` request, signed by the wallet: exactly what was asked for, with only
 *  the id, the issuer, the principal and the evidence filled in. */
export async function issueDelegation(request: SignoffRequest, signer: DidKeySigner, email: string): Promise<Json> {
  const d = request.delegationRequest
  if (!d) throw new SignoffRefusal(SignoffProblem.delegationInvalid, 'a delegate request needs `delegation`')
  const credential: Json = {
    '@context': DELEGATION_CONTEXTS,
    type: ['VerifiableCredential', DELEGATION_TYPE],
    id: `urn:uuid:${utils.uuid()}`,
    issuer: signer.didKey,
    validFrom: d.valid_from,
    validUntil: d.valid_until,
    credentialSubject: { id: d.agent, principal: mailto(email), scope: d.scope, onwardDelegation: false },
    credentialStatus: credentialStatusOf(d.status),
    evidence: [{ type: 'CawgSignoffRequest', request: request.id, challenge: request.challenge }],
  }
  return addProof(credential, signer)
}

/** The countersigned delegation in a `granted` ack: the credential this wallet issued, unchanged, with one valid proof
 *  by the agent added. */
export async function checkGrantedDelegation(agentContext: AgentContext, credential: Json, issued: Json) {
  const [proofs, mine] = [proofsOf(credential), proofsOf(issued)]
  if (!sameJson({ ...credential, proof: proofs.slice(0, mine.length) }, { ...issued, proof: mine })) {
    throw new Error('the delegation is not the one this wallet signed')
  }
  if (proofs.length !== mine.length + 1) throw new Error('the delegation does not carry one proof by the agent')
  const results = await verifyProofs(agentContext, credential)
  if (!results.every((p) => p.valid)) throw new Error('a proof on the delegation does not verify')
  if (results[results.length - 1].signer !== subjectOf(credential).id) {
    throw new Error('the delegation is not countersigned by its agent')
  }
}
