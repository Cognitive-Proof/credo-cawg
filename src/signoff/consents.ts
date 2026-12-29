// Consent credentials this wallet signed as the one who consents, kept as generic records so the person can see what they
// consented to, and withdraw it.
import { type AgentContext, GenericRecordsApi } from '@credo-ts/core'

import type { Json } from './protocol.js'

export const SIGNOFF_CONSENT_RECORD_TYPE = 'cawg-signoff-consent'

export interface GivenConsent {
  /** The consent credential's id. */
  consentId: string
  /** The `request` it came in, and the connection to the requester. */
  requestId: string
  connectionId: string
  requesterDid: string
  mode: 'direct' | 'delegated' | 'cosign'
  /** What the wallet checked about the asset when it signed. */
  assurance: 'preview'
  /** With this wallet's proof. The private agreement is not in it. */
  credential: Json
  /** The certified key that signed. */
  keyId: string
  didKey: string
  givenAt: string
  /** When the requester confirmed that it revoked the consent. */
  withdrawnAt?: string
}

const records = (agentContext: AgentContext) => agentContext.dependencyManager.resolve(GenericRecordsApi)
const query = (consentId?: string) => ({ type: SIGNOFF_CONSENT_RECORD_TYPE, ...(consentId ? { consentId } : {}) })

/** Keeps a consent; one with the same id is replaced. */
export async function saveConsent(agentContext: AgentContext, consent: GivenConsent) {
  const api = records(agentContext)
  const content = { ...consent } as unknown as Json & Record<string, never>
  const [record] = await api.findAllByQuery(query(consent.consentId))
  if (!record) return void (await api.save({ content, tags: query(consent.consentId) }))
  record.content = content
  await api.update(record)
}

/** Newest first. */
export async function findConsents(agentContext: AgentContext): Promise<GivenConsent[]> {
  const found = await records(agentContext).findAllByQuery(query())
  return found.map((r) => r.content as unknown as GivenConsent).sort((a, b) => b.givenAt.localeCompare(a.givenAt))
}

export async function findConsent(agentContext: AgentContext, consentId: string): Promise<GivenConsent | undefined> {
  const [record] = await records(agentContext).findAllByQuery(query(consentId))
  return record?.content as unknown as GivenConsent | undefined
}
