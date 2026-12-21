import { ErrorCode } from '@/gen/vault/v1/error_pb'
import { RecordType, type SyncMutation } from '@/gen/vault/v1/sync_pb'
import { ApiProtoError, type VaultApiClient } from '@/services/api/protoClient'
import { DEFAULT_AAD_VERSION, encryptRecord, type EncryptedRecordEnvelope } from '@/services/crypto'
import {
  bytesToHex,
  hexToBytes,
  type OutboxMutationRow,
  type SqliteStorageAdapter,
} from '@/services/storage/sqliteStorage'
import {
  decryptEnvelopeRecord,
  protoToRecordTypeName,
  recordTypeNameToProto,
  type PendingMutationSpec,
  type SyncConflictEntity,
} from './syncEngine'

const BACKOFF_DELAYS_MS = [2000, 4000, 8000, 16000, 30000] as const

export interface OfflineSyncResult {
  flushedCount: number
  pulledCount: number
  conflicts: SyncConflictEntity[]
  didReset: boolean
}

function intToProtoRecordType(val: number): RecordType {
  if (val === 1) return RecordType.IDENTITY_GROUP
  if (val === 2) return RecordType.APPLICATION
  return RecordType.CHANGE_HISTORY
}

export class OfflineSyncWorker {
  private storage: SqliteStorageAdapter
  private retryAttempt = 0
  private retryTimer: ReturnType<typeof setTimeout> | null = null

  constructor(storage: SqliteStorageAdapter) {
    this.storage = storage
  }

  async enqueueLocalMutations(
    specs: PendingMutationSpec[],
    kEnc: Uint8Array,
    kIdx: Uint8Array,
    atomicBatch = true,
  ): Promise<void> {
    if (specs.length === 0) return
    const batchId = atomicBatch ? crypto.randomUUID() : null
    const nowUnix = BigInt(Math.floor(Date.now() / 1000))

    const cacheEnvelopes: EncryptedRecordEnvelope[] = []
    const outboxItems = []

    for (const s of specs) {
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

      cacheEnvelopes.push({
        id: enc.id,
        recordType: enc.recordType,
        parentId: enc.parentId,
        identityBlindIndex: enc.identityBlindIndex,
        ciphertext: enc.ciphertext,
        nonce: enc.nonce,
        aadVersion: enc.aadVersion,
        version: s.baseVersion + 1n,
        syncVersion: 0n,
        isDeleted: enc.isDeleted,
        deletedAtUnix: enc.isDeleted ? nowUnix : 0n,
        createdAtUnix: nowUnix,
        updatedAtUnix: nowUnix,
      })

      outboxItems.push({
        recordId: enc.id,
        recordType: enc.recordType,
        parentId: enc.parentId,
        identityBlindIndex: enc.identityBlindIndex,
        ciphertext: enc.ciphertext,
        nonce: enc.nonce,
        aadVersion: enc.aadVersion,
        baseVersion: s.baseVersion,
        isDeleted: enc.isDeleted,
      })
    }

    await this.storage.saveEncryptedRecords(cacheEnvelopes)
    await this.storage.enqueueOutbox(outboxItems, batchId)
  }

  async syncNow(
    api: VaultApiClient,
    token: string,
    kEnc: Uint8Array,
  ): Promise<OfflineSyncResult> {
    let flushedCount = 0
    const conflicts: SyncConflictEntity[] = []

    // 1. Flush pending outbox grouped by atomic_batch_id
    const pending = await this.storage.getPendingOutbox()
    const batches = this.groupOutbox(pending)

    for (const batch of batches) {
      const mutations: Array<Omit<SyncMutation, '$typeName'>> = batch.rows.map((r) => ({
        id: r.record_id,
        recordType: intToProtoRecordType(r.record_type),
        parentId: r.parent_id ?? '',
        identityBlindIndex: r.identity_blind_index ?? new Uint8Array(0),
        ciphertext: r.ciphertext,
        nonce: r.nonce,
        aadVersion: r.aad_version,
        baseVersion: BigInt(r.base_version),
        isDeleted: r.is_deleted === 1,
      }))

      const res = await api.pushMutations(
        { mutations, atomicBatch: batch.atomic },
        token,
      )

      const appliedIds = new Set(res.applied.map((a) => a.id))
      const doneSeqs = batch.rows
        .filter((r) => appliedIds.has(r.record_id))
        .map((r) => r.seq)
      if (doneSeqs.length > 0) {
        await this.storage.removeOutboxSeqs(doneSeqs)
        flushedCount += doneSeqs.length
      }

      for (const cf of res.conflicts) {
        let serverPayload
        let serverVersion: bigint | undefined
        if (cf.serverRecord) {
          serverVersion = cf.serverRecord.version
          try {
            serverPayload = await decryptEnvelopeRecord(cf.serverRecord, kEnc)
          } catch {
            serverPayload = undefined
          }
        }
        conflicts.push({
          id: cf.id,
          recordType: cf.serverRecord ? protoToRecordTypeName(cf.serverRecord.recordType) : 'APPLICATION',
          reason: cf.reason,
          expectedVersion: cf.expectedVersion,
          localMutation: {
            id: cf.id,
            recordType: cf.serverRecord ? protoToRecordTypeName(cf.serverRecord.recordType) : 'APPLICATION',
            parentId: cf.serverRecord?.parentId ?? '',
            payload: { identity: '', sort_order: '000000', is_deleted: false },
          },
          serverVersion,
          serverPayload,
          serverRecord: cf.serverRecord,
        })
      }
    }

    // 2. Per-email selective pull (respecting disabled blind indexes)
    const disabledHex = await this.storage.getDisabledBlindIndexes()
    let subscribedBlindIndexes: Uint8Array[] = []
    if (disabledHex.size > 0) {
      const localAll = await this.storage.loadEncryptedCache()
      const allowedHex = new Set<string>()
      for (const rec of localAll) {
        if (rec.recordType === 'IDENTITY_GROUP' && !rec.isDeleted && rec.identityBlindIndex.byteLength === 32) {
          const hex = bytesToHex(rec.identityBlindIndex)
          if (!disabledHex.has(hex)) {
            allowedHex.add(hex)
          }
        }
      }
      subscribedBlindIndexes = Array.from(allowedHex).map((h) => hexToBytes(h))
    }

    let cursor = await this.storage.getSyncCursor('global')
    let pulledCount = 0
    let didReset = false

    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const activeIds = new Set<string>()
        let hasMore = true
        while (hasMore) {
          const pullRes = await api.pullDelta(
            {
              sinceSyncVersion: cursor,
              identityBlindIndexes: subscribedBlindIndexes,
              includeChangeHistory: true,
              limit: 200,
            },
            token,
          )
          const envelopes: EncryptedRecordEnvelope[] = pullRes.records.map((r) => ({
            id: r.id,
            recordType: protoToRecordTypeName(r.recordType),
            parentId: r.parentId,
            identityBlindIndex: r.identityBlindIndex,
            ciphertext: r.ciphertext,
            nonce: r.nonce,
            aadVersion: r.aadVersion,
            version: r.version,
            syncVersion: r.syncVersion,
            isDeleted: r.isDeleted,
            deletedAtUnix: r.deletedAtUnix,
            createdAtUnix: r.createdAtUnix,
            updatedAtUnix: r.updatedAtUnix,
          }))
          if (envelopes.length > 0) {
            await this.storage.saveEncryptedRecords(envelopes)
            pulledCount += envelopes.length
            for (const env of envelopes) {
              if (!env.isDeleted) activeIds.add(env.id)
            }
          }
          if (pullRes.pageCursorSyncVersion > cursor) {
            cursor = pullRes.pageCursorSyncVersion
          }
          hasMore = pullRes.hasMore
        }
        await this.storage.setSyncCursor(cursor, 'global')
        if (didReset) {
          await this.storage.pruneOrphansAfterReset(activeIds)
        }
        this.retryAttempt = 0
        break
      } catch (err) {
        if (err instanceof ApiProtoError && err.code === ErrorCode.SYNC_RESET_REQUIRED && !didReset) {
          didReset = true
          cursor = 0n
          await this.storage.setSyncCursor(0n, 'global')
          continue
        }
        throw err
      }
    }

    return { flushedCount, pulledCount, conflicts, didReset }
  }

  scheduleRetry(fn: () => Promise<void>): void {
    this.cancelRetry()
    const delay = BACKOFF_DELAYS_MS[Math.min(this.retryAttempt, BACKOFF_DELAYS_MS.length - 1)]!
    this.retryAttempt++
    this.retryTimer = setTimeout(() => {
      this.retryTimer = null
      void fn()
    }, delay)
  }

  cancelRetry(): void {
    if (this.retryTimer) {
      clearTimeout(this.retryTimer)
      this.retryTimer = null
    }
  }

  private groupOutbox(rows: OutboxMutationRow[]): Array<{ atomic: boolean; rows: OutboxMutationRow[] }> {
    const groups: Array<{ atomic: boolean; rows: OutboxMutationRow[] }> = []
    for (const r of rows) {
      const last = groups[groups.length - 1]
      if (r.atomic_batch_id && last && last.atomic && last.rows[0]?.atomic_batch_id === r.atomic_batch_id) {
        last.rows.push(r)
      } else {
        groups.push({ atomic: Boolean(r.atomic_batch_id), rows: [r] })
      }
    }
    return groups
  }
}

export { recordTypeNameToProto }
