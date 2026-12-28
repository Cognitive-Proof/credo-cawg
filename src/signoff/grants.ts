// Delegations this wallet granted as the principal (`delegate` mode), kept as generic records so `notice`s and
// revocations from did-com-o-tron, and the wallet's own `revoke`, work after the app restarts.
import { type AgentContext, GenericRecordsApi } from '@credo-ts/core'

import type { StatusDecision } from '../common/trust.js'
import type { Json, Scope } from './protocol.js'

export const SIGNOFF_GRANT_RECORD_TYPE = 'cawg-signoff-grant'

/** An asset signed under a grant. */
export interface GrantNotice {
  manifestLabel: string
  assetSha256: string
  signedAt: string
  agent: string
  /** When the wallet received it (ISO 8601). */
  receivedAt: string
}

export interface SignoffGrant {
  /** The delegation credential's id. */
  grantId: string
  /** The `delegate` request the grant answers. Grants from before draft revision 3 have none. */
  requestId?: string
  /** The connection to the requester the grant was made on. */
  connectionId: string
  requesterDid: string
  agent: string
  scope: Scope
  validFrom: string
  validUntil: string
  /** The credential: the countersigned one from the requester's `ack`, or while `pending` the wallet's own. */
  credential: Json
  /** The certified key that issued it. */
  keyId: string
  didKey: string
  /** `pending`: sent, but the agent has not accepted it yet, so it authorizes nothing. `failed`: it never will. */
  status: 'pending' | 'active' | 'revoked' | 'failed'
  /** `pending`: when the exchange ends without an answer (ISO 8601). */
  pendingUntil?: string
  /** Who revoked it, and why. */
  revokedBy?: 'wallet' | 'requester'
  revokedReason?: string
  revokedAt?: string
  /** `revokedBy: 'requester'`: what the status list said when the wallet was told. */
  revokedStatus?: StatusDecision
  notices: GrantNotice[]
  grantedAt: string
}

const records = (agentContext: AgentContext) => agentContext.dependencyManager.resolve(GenericRecordsApi)

export async function saveGrant(agentContext: AgentContext, grant: SignoffGrant) {
  await records(agentContext).save({
    content: { ...grant } as unknown as Json & Record<string, never>,
    tags: { type: SIGNOFF_GRANT_RECORD_TYPE, grantId: grant.grantId, connectionId: grant.connectionId },
  })
}

export async function findGrants(agentContext: AgentContext): Promise<SignoffGrant[]> {
  const found = await records(agentContext).findAllByQuery({ type: SIGNOFF_GRANT_RECORD_TYPE })
  return found.map((r) => r.content as unknown as SignoffGrant).sort((a, b) => b.grantedAt.localeCompare(a.grantedAt))
}

export async function findGrant(agentContext: AgentContext, grantId: string): Promise<SignoffGrant | undefined> {
  const [record] = await records(agentContext).findAllByQuery({ type: SIGNOFF_GRANT_RECORD_TYPE, grantId })
  return record ? (record.content as unknown as SignoffGrant) : undefined
}

/** Applies `change` to the stored grant; returns the result, or undefined if there is no such grant. */
export async function updateGrant(
  agentContext: AgentContext,
  grantId: string,
  change: (grant: SignoffGrant) => SignoffGrant
): Promise<SignoffGrant | undefined> {
  const api = records(agentContext)
  const [record] = await api.findAllByQuery({ type: SIGNOFF_GRANT_RECORD_TYPE, grantId })
  if (!record) return undefined
  const updated = change(record.content as unknown as SignoffGrant)
  record.content = { ...updated } as unknown as typeof record.content
  await api.update(record)
  return updated
}
