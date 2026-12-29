// Delegations this wallet granted as the principal (`delegate` mode), kept as generic records so `notice`s and
// revocations from did-com-o-tron, and the wallet's own `revoke`, work after the app restarts.
import { type AgentContext, GenericRecordsApi } from '@credo-ts/core'

import type { DidCommV2PlaintextMessage } from '@credo-ts/didcomm'

import type { StatusDecision, StatusEntry } from '../common/trust.js'
import type { Json, Scope } from './protocol.js'
import type { Attribution, ZcapRequest } from './zcap.js'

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

export const SIGNOFF_ZCAP_GRANT_RECORD_TYPE = 'cawg-signoff-zcap-grant'

/** A credential the delegation service issued for a file under a capability. It doesn't say that the file was finished. */
export interface ZcapNotice {
  invocationId: string
  /** The file's hard binding, as the agent gave it. */
  hardBinding: { url: string; hash: string }
  role: string
  signedAt: string
  agent: string
  /** When the wallet received it (ISO 8601). */
  receivedAt: string
}

/** A capability (ZCAP) this wallet granted. `didKey` is the key of the certificate that answered, which also revokes it;
 *  `principalKey` is the one that files name. `pending`: the service has not confirmed it, so it may or may not exist. */
export interface ZcapGrant extends Omit<SignoffGrant, 'scope' | 'validFrom' | 'notices' | 'requestId'> {
  format: 'zcap'
  requestId: string
  delegateType: ZcapRequest['delegate_type']
  delegateName: string
  allowedAction: string[]
  attribution: Attribution
  principalKey: string
  /** For the agent: where it gets the capability. */
  delegationUrl?: string
  /** `pending`: the grant as it was sent, to send again unchanged. */
  message?: DidCommV2PlaintextMessage
  notices: ZcapNotice[]
}

export type AnyGrant = SignoffGrant | ZcapGrant
export const isZcapGrant = (grant: AnyGrant): grant is ZcapGrant => 'format' in grant && grant.format === 'zcap'

/** The status list entry that says whether a grant is revoked. */
export const grantStatusEntry = ({ credential }: AnyGrant): StatusEntry =>
  (credential.credentialStatus ??
    (credential.caveat as Json[] | undefined)?.find((c) => c.type === 'CawgDelegationStatus')) as StatusEntry

const records = (agentContext: AgentContext) => agentContext.dependencyManager.resolve(GenericRecordsApi)

export async function saveGrant(agentContext: AgentContext, grant: AnyGrant) {
  await records(agentContext).save({
    content: { ...grant } as unknown as Json & Record<string, never>,
    tags: {
      type: isZcapGrant(grant) ? SIGNOFF_ZCAP_GRANT_RECORD_TYPE : SIGNOFF_GRANT_RECORD_TYPE,
      grantId: grant.grantId,
      connectionId: grant.connectionId,
    },
  })
}

async function find<T extends AnyGrant>(agentContext: AgentContext, type: string): Promise<T[]> {
  const found = await records(agentContext).findAllByQuery({ type })
  return found.map((r) => r.content as unknown as T).sort((a, b) => b.grantedAt.localeCompare(a.grantedAt))
}

/** The delegation credentials this wallet granted, newest first. */
export const findGrants = (agentContext: AgentContext) => find<SignoffGrant>(agentContext, SIGNOFF_GRANT_RECORD_TYPE)
/** The capabilities this wallet granted, newest first. */
export const findZcapGrants = (agentContext: AgentContext) => find<ZcapGrant>(agentContext, SIGNOFF_ZCAP_GRANT_RECORD_TYPE)

async function findRecord(agentContext: AgentContext, grantId: string) {
  for (const type of [SIGNOFF_GRANT_RECORD_TYPE, SIGNOFF_ZCAP_GRANT_RECORD_TYPE]) {
    const [record] = await records(agentContext).findAllByQuery({ type, grantId })
    if (record) return record
  }
  return undefined
}

/** A grant of either kind. */
export async function findAnyGrant(agentContext: AgentContext, grantId: string): Promise<AnyGrant | undefined> {
  return (await findRecord(agentContext, grantId))?.content as unknown as AnyGrant | undefined
}

export async function findGrant(agentContext: AgentContext, grantId: string): Promise<SignoffGrant | undefined> {
  const [record] = await records(agentContext).findAllByQuery({ type: SIGNOFF_GRANT_RECORD_TYPE, grantId })
  return record ? (record.content as unknown as SignoffGrant) : undefined
}

/** Applies `change` to the stored grant; returns the result, or undefined if there is no such grant. */
export async function updateGrant<T extends AnyGrant = SignoffGrant>(
  agentContext: AgentContext,
  grantId: string,
  change: (grant: T) => T
): Promise<T | undefined> {
  const api = records(agentContext)
  const record = await findRecord(agentContext, grantId)
  if (!record) return undefined
  const updated = change(record.content as unknown as T)
  record.content = { ...updated } as unknown as typeof record.content
  await api.update(record)
  return updated
}
