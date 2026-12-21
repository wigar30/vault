import { ErrorCode } from '@/gen/vault/v1/error_pb'
import {
  ConflictReason,
  RecordType,
  type EncryptedRecord,
  type SyncMutation,
} from '@/gen/vault/v1/sync_pb'
import { ApiProtoError, type VaultApiClient } from '@/services/api/protoClient'
import {
  DEFAULT_AAD_VERSION,
  decryptRecord,
  encryptRecord,
  normalizeIdentity,
  type ApplicationPayload,
  type ChangeHistoryPayload,
  type HistoryAction,
  type IdentityGroupPayload,
  type PinItem,
  type RecordPayload,
  type RecordTypeName,
} from '@/services/crypto'

export const MAX_HISTORY_ENTRIES = 50

export interface IdentityGroupEntity {
  id: string
  identity: string
  sortOrder: string
  version: bigint
  syncVersion: bigint
  isDeleted: boolean
  updatedAtUnix: bigint
}

export interface ApplicationEntity {
  id: string
  parentId: string
  appName: string
  password: string
  pins: PinItem[]
  sortOrder: string
  version: bigint
  syncVersion: bigint
  isDeleted: boolean
  updatedAtUnix: bigint
}

export interface HistoryEntity {
  id: string
  action: HistoryAction
  title: string
  detail: string
  timestampUnix: number
  destructive: boolean
  version: bigint
  syncVersion: bigint
  isDeleted: boolean
}

export interface SyncConflictEntity {
  id: string
  recordType: RecordTypeName
  reason: ConflictReason
  expectedVersion: bigint
  localMutation: {
    id: string
    recordType: RecordTypeName
    parentId: string
    identityForBlindIndex?: string
    payload: RecordPayload
  }
  serverVersion?: bigint
  serverPayload?: RecordPayload
  serverRecord?: EncryptedRecord
}

export function protoToRecordTypeName(rt: RecordType): RecordTypeName {
  switch (rt) {
    case RecordType.IDENTITY_GROUP:
      return 'IDENTITY_GROUP'
    case RecordType.APPLICATION:
      return 'APPLICATION'
    case RecordType.CHANGE_HISTORY:
      return 'CHANGE_HISTORY'
    default:
      throw new Error(`Unsupported record type: ${rt}`)
  }
}

export function recordTypeNameToProto(name: RecordTypeName): RecordType {
  switch (name) {
    case 'IDENTITY_GROUP':
      return RecordType.IDENTITY_GROUP
    case 'APPLICATION':
      return RecordType.APPLICATION
    case 'CHANGE_HISTORY':
      return RecordType.CHANGE_HISTORY
  }
}

export function makeSortOrder(index: number): string {
  return String(index).padStart(6, '0')
}

export interface DecryptedPullBundle {
  groups: IdentityGroupEntity[]
  applications: ApplicationEntity[]
  histories: HistoryEntity[]
  cursor: bigint
  didReset: boolean
}

export async function decryptEnvelopeRecord(rec: EncryptedRecord, kEnc: Uint8Array): Promise<RecordPayload> {
  return decryptRecord(
    {
      id: rec.id,
      recordType: protoToRecordTypeName(rec.recordType),
      parentId: rec.parentId,
      ciphertext: rec.ciphertext,
      nonce: rec.nonce,
      aadVersion: rec.aadVersion || DEFAULT_AAD_VERSION,
      isDeleted: rec.isDeleted,
    },
    kEnc,
  )
}

export async function pullAllRecords(
  api: VaultApiClient,
  token: string,
  kEnc: Uint8Array,
  sinceSyncVersion: bigint,
  includeHistory = true,
  limit = 200,
): Promise<DecryptedPullBundle> {
  let cursor = sinceSyncVersion
  let didReset = false
  const groups: IdentityGroupEntity[] = []
  const applications: ApplicationEntity[] = []
  const histories: HistoryEntity[] = []

  // Loop with safety reset on SYNC_RESET_REQUIRED
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      let hasMore = true
      while (hasMore) {
        const res = await api.pullDelta(
          {
            sinceSyncVersion: cursor,
            identityBlindIndexes: [],
            includeChangeHistory: includeHistory,
            limit,
          },
          token,
        )

        for (const rec of res.records) {
          const rtName = protoToRecordTypeName(rec.recordType)
          const payload = await decryptEnvelopeRecord(rec, kEnc)
          if (rtName === 'IDENTITY_GROUP') {
            const p = payload as IdentityGroupPayload
            groups.push({
              id: rec.id,
              identity: p.identity,
              sortOrder: p.sort_order,
              version: rec.version,
              syncVersion: rec.syncVersion,
              isDeleted: rec.isDeleted,
              updatedAtUnix: rec.updatedAtUnix,
            })
          } else if (rtName === 'APPLICATION') {
            const p = payload as ApplicationPayload
            applications.push({
              id: rec.id,
              parentId: p.parent_id,
              appName: p.app_name,
              password: p.password ?? '',
              pins: Array.isArray(p.pins) ? p.pins : [],
              sortOrder: p.sort_order,
              version: rec.version,
              syncVersion: rec.syncVersion,
              isDeleted: rec.isDeleted,
              updatedAtUnix: rec.updatedAtUnix,
            })
          } else if (rtName === 'CHANGE_HISTORY') {
            const p = payload as ChangeHistoryPayload
            histories.push({
              id: rec.id,
              action: p.action,
              title: p.title,
              detail: p.detail,
              timestampUnix: p.timestamp_unix,
              destructive: Boolean(p.destructive),
              version: rec.version,
              syncVersion: rec.syncVersion,
              isDeleted: rec.isDeleted,
            })
          }
        }

        cursor = res.pageCursorSyncVersion > cursor ? res.pageCursorSyncVersion : cursor
        hasMore = res.hasMore
      }
      return { groups, applications, histories, cursor, didReset }
    } catch (err) {
      if (err instanceof ApiProtoError && err.code === ErrorCode.SYNC_RESET_REQUIRED && !didReset) {
        didReset = true
        cursor = 0n
        groups.length = 0
        applications.length = 0
        histories.length = 0
        continue
      }
      throw err
    }
  }

  return { groups, applications, histories, cursor, didReset }
}

export interface PendingMutationSpec {
  id: string
  recordType: RecordTypeName
  parentId?: string
  identityForBlindIndex?: string
  payload: RecordPayload
  baseVersion: bigint
}

export interface PushBatchResult {
  appliedMap: Map<string, { newVersion: bigint; newSyncVersion: bigint }>
  conflicts: SyncConflictEntity[]
  latestSyncVersion: bigint
}

export async function pushEncryptedMutations(
  api: VaultApiClient,
  token: string,
  kEnc: Uint8Array,
  kIdx: Uint8Array,
  specs: PendingMutationSpec[],
  atomicBatch = true,
): Promise<PushBatchResult> {
  if (specs.length === 0) {
    return { appliedMap: new Map(), conflicts: [], latestSyncVersion: 0n }
  }

  const specById = new Map<string, PendingMutationSpec>()
  const mutations: Array<Omit<SyncMutation, '$typeName'>> = []

  for (const s of specs) {
    specById.set(s.id, s)
    const enc = await encryptRecord({
      id: s.id,
      recordType: s.recordType,
      parentId: s.parentId,
      identityForBlindIndex: s.identityForBlindIndex,
      payload: s.payload,
      aadVersion: DEFAULT_AAD_VERSION,
      kEnc,
      kIdx,
    })
    mutations.push({
      id: enc.id,
      recordType: recordTypeNameToProto(enc.recordType),
      parentId: enc.parentId,
      identityBlindIndex: enc.identityBlindIndex,
      ciphertext: enc.ciphertext,
      nonce: enc.nonce,
      aadVersion: enc.aadVersion,
      baseVersion: s.baseVersion,
      isDeleted: enc.isDeleted,
    })
  }

  const res = await api.pushMutations({ mutations, atomicBatch }, token)
  const appliedMap = new Map<string, { newVersion: bigint; newSyncVersion: bigint }>()
  for (const a of res.applied) {
    appliedMap.set(a.id, { newVersion: a.newVersion, newSyncVersion: a.newSyncVersion })
  }

  const conflicts: SyncConflictEntity[] = []
  for (const c of res.conflicts) {
    const spec = specById.get(c.id)
    let serverPayload: RecordPayload | undefined
    let serverVersion: bigint | undefined
    if (c.serverRecord) {
      serverVersion = c.serverRecord.version
      try {
        serverPayload = await decryptEnvelopeRecord(c.serverRecord, kEnc)
      } catch {
        serverPayload = undefined
      }
    }
    conflicts.push({
      id: c.id,
      recordType: spec?.recordType ?? (c.serverRecord ? protoToRecordTypeName(c.serverRecord.recordType) : 'APPLICATION'),
      reason: c.reason,
      expectedVersion: c.expectedVersion,
      localMutation: {
        id: c.id,
        recordType: spec?.recordType ?? 'APPLICATION',
        parentId: spec?.parentId ?? '',
        identityForBlindIndex: spec?.identityForBlindIndex,
        payload: spec?.payload ?? { identity: '', sort_order: '000000', is_deleted: false },
      },
      serverVersion,
      serverPayload,
      serverRecord: c.serverRecord,
    })
  }

  return { appliedMap, conflicts, latestSyncVersion: res.latestSyncVersion }
}

export function buildHistoryAppendAndPruneSpecs(
  existingHistories: HistoryEntity[],
  action: HistoryAction,
  title: string,
  detail: string,
  destructive: boolean,
  newId = crypto.randomUUID(),
  nowUnix = Math.floor(Date.now() / 1000),
): { specs: PendingMutationSpec[]; newEntry: HistoryEntity; prunedIds: string[] } {
  const newPayload: ChangeHistoryPayload = {
    action,
    title,
    detail,
    timestamp_unix: nowUnix,
    destructive,
    is_deleted: false,
  }
  const newEntry: HistoryEntity = {
    id: newId,
    action,
    title,
    detail,
    timestampUnix: nowUnix,
    destructive,
    version: 0n,
    syncVersion: 0n,
    isDeleted: false,
  }

  const specs: PendingMutationSpec[] = [
    {
      id: newId,
      recordType: 'CHANGE_HISTORY',
      payload: newPayload,
      baseVersion: 0n,
    },
  ]

  const activeSorted = [...existingHistories]
    .filter((h) => !h.isDeleted)
    .sort((a, b) => b.timestampUnix - a.timestampUnix || Number(b.syncVersion - a.syncVersion))

  const prunedIds: string[] = []
  if (activeSorted.length >= MAX_HISTORY_ENTRIES) {
    const toPrune = activeSorted.slice(MAX_HISTORY_ENTRIES - 1)
    for (const old of toPrune) {
      prunedIds.push(old.id)
      specs.push({
        id: old.id,
        recordType: 'CHANGE_HISTORY',
        payload: {
          action: old.action,
          title: old.title,
          detail: old.detail,
          timestamp_unix: old.timestampUnix,
          destructive: old.destructive,
          is_deleted: true,
        },
        baseVersion: old.version,
      })
    }
  }

  return { specs, newEntry, prunedIds }
}

export function detectDuplicateGroups(groups: IdentityGroupEntity[]): Array<{ normalized: string; groupIds: string[] }> {
  const byNorm = new Map<string, IdentityGroupEntity[]>()
  for (const g of groups) {
    if (g.isDeleted) continue
    const key = normalizeIdentity(g.identity)
    const list = byNorm.get(key) ?? []
    list.push(g)
    byNorm.set(key, list)
  }
  const duplicates: Array<{ normalized: string; groupIds: string[] }> = []
  for (const [normalized, list] of byNorm.entries()) {
    if (list.length > 1) {
      list.sort((a, b) => a.sortOrder.localeCompare(b.sortOrder) || a.id.localeCompare(b.id))
      duplicates.push({ normalized, groupIds: list.map((g) => g.id) })
    }
  }
  return duplicates
}
