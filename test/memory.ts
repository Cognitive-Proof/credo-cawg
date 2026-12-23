// Credo's storage in memory, for the tests: enough of a StorageService for the records a DIDComm exchange makes.
import {
  type AgentContext,
  type BaseRecord,
  type BaseRecordConstructor,
  type DependencyManager,
  InjectionSymbols,
  JsonTransformer,
  type Module,
  RecordNotFoundError,
  StorageVersionRecord,
} from '@credo-ts/core'

type Stored = { type: string; id: string; json: string; tags: Record<string, unknown> }
type Query = Record<string, unknown>

function matches(tags: Query, query: Query): boolean {
  return Object.entries(query).every(([name, wanted]) => {
    if (name === '$and') return (wanted as Query[]).every((q) => matches(tags, q))
    if (name === '$or') return (wanted as Query[]).some((q) => matches(tags, q))
    if (name === '$not') return !matches(tags, wanted as Query)
    if (wanted === undefined || wanted === null) return true
    const held = tags[name]
    return Array.isArray(wanted) ? Array.isArray(held) && wanted.every((w) => held.includes(w)) : held === wanted
  })
}

class MemoryStorage {
  public readonly supportsCursorPagination = false
  private readonly records = new Map<string, Stored>()
  private load = (stored: Stored, recordClass: BaseRecordConstructor<BaseRecord>) => {
    const record = JsonTransformer.deserialize(stored.json, recordClass)
    record.replaceTags(structuredClone(stored.tags) as never)
    return record
  }
  public save = async (_: AgentContext, r: BaseRecord) => {
    const tags = JSON.parse(JSON.stringify(r.getTags())) as Query
    this.records.set(`${r.type}:${r.id}`, { type: r.type, id: r.id, json: JsonTransformer.serialize(r), tags })
  }
  public update = this.save
  public delete = async (_: AgentContext, r: BaseRecord) => void this.records.delete(`${r.type}:${r.id}`)
  public deleteById = async (_: AgentContext, c: BaseRecordConstructor<BaseRecord>, id: string) =>
    void this.records.delete(`${c.type}:${id}`)
  public getById = async (_: AgentContext, c: BaseRecordConstructor<BaseRecord>, id: string) => {
    const stored = this.records.get(`${c.type}:${id}`)
    if (!stored) throw new RecordNotFoundError(`no record ${id}`, { recordType: c.type })
    return this.load(stored, c)
  }
  public findByQuery = async (_: AgentContext, c: BaseRecordConstructor<BaseRecord>, query: Query) =>
    [...this.records.values()].filter((r) => r.type === c.type && matches(r.tags, query)).map((r) => this.load(r, c))
  public getAll = (context: AgentContext, c: BaseRecordConstructor<BaseRecord>) => this.findByQuery(context, c, {})
  public deleteByQuery = async (context: AgentContext, c: BaseRecordConstructor<BaseRecord>, query: Query) => {
    const found = await this.findByQuery(context, c, query)
    for (const r of found) await this.delete(context, r)
    return found.length
  }
}

export class MemoryStorageModule implements Module {
  private readonly storage = new MemoryStorage()
  public register(dependencyManager: DependencyManager) {
    dependencyManager.registerInstance(InjectionSymbols.StorageService, this.storage)
  }
  public async onInitializeContext(agentContext: AgentContext) {
    const storageVersion = StorageVersionRecord.frameworkStorageVersion
    await this.storage.save(agentContext, new StorageVersionRecord({ storageVersion }))
  }
}
