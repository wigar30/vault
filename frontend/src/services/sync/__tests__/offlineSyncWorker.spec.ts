import { create } from '@bufbuild/protobuf'
import { describe, expect, it, vi } from 'vitest'
import { ErrorCode } from '@/gen/vault/v1/error_pb'
import {
  EncryptedRecordSchema,
  PullDeltaResponseSchema,
  PushMutationsResponseSchema,
  RecordType,
} from '@/gen/vault/v1/sync_pb'
import { ApiProtoError, type VaultApiClient } from '@/services/api/protoClient'
import { deriveVaultSubkeys, encryptRecord, randomBytes } from '@/services/crypto'
import { bytesToHex, SqliteStorageAdapter, type SqliteExecutor } from '@/services/storage/sqliteStorage'
import { OfflineSyncWorker } from '../offlineSyncWorker'

function makeExec(): SqliteExecutor {
  const localRecords = new Map<string, Record<string, unknown>>()
  const outbox: Array<Record<string, unknown>> = []
  let seq = 0
  const checkpoints = new Map<string, number>()
  const subs = new Map<string, number>()

  return {
    async execute() {},
    async run(sql, values = []) {
      const s = sql.trim().toUpperCase()
      if (s.startsWith('INSERT INTO LOCAL_RECORDS')) {
        const [
          id, record_type, parent_id, identity_blind_index, ciphertext, nonce,
          aad_version, version, sync_version, is_deleted, deleted_at_unix, updated_at_unix,
        ] = values
        localRecords.set(String(id), {
          id, record_type, parent_id, identity_blind_index, ciphertext, nonce,
          aad_version, version, sync_version, is_deleted, deleted_at_unix, updated_at_unix,
        })
      } else if (s.startsWith('DELETE FROM LOCAL_RECORDS WHERE ID = ?')) {
        localRecords.delete(String(values[0]))
      } else if (s.startsWith('INSERT INTO OUTBOX_MUTATIONS')) {
        seq++
        const [
          atomic_batch_id, record_id, record_type, parent_id, identity_blind_index,
          ciphertext, nonce, aad_version, base_version, is_deleted, created_at_unix,
        ] = values
        outbox.push({
          seq, atomic_batch_id, record_id, record_type, parent_id, identity_blind_index,
          ciphertext, nonce, aad_version, base_version, is_deleted, created_at_unix,
        })
      } else if (s.startsWith('DELETE FROM OUTBOX_MUTATIONS WHERE SEQ = ?')) {
        const i = outbox.findIndex((r) => r.seq === values[0])
        if (i >= 0) outbox.splice(i, 1)
      } else if (s.startsWith('INSERT INTO SYNC_CHECKPOINTS')) {
        checkpoints.set(String(values[0]), Number(values[1]))
      } else if (s.startsWith('INSERT INTO SYNC_SUBSCRIPTIONS')) {
        subs.set(String(values[0]), Number(values[1]))
      }
    },
    async query<T>(sql: string, values: unknown[] = []): Promise<T[]> {
      const s = sql.trim().toUpperCase()
      if (s.startsWith('SELECT * FROM LOCAL_RECORDS')) return Array.from(localRecords.values()) as T[]
      if (s.startsWith('SELECT ID FROM LOCAL_RECORDS')) return Array.from(localRecords.values()).map((r) => ({ id: r.id })) as T[]
      if (s.startsWith('SELECT * FROM OUTBOX_MUTATIONS')) return [...outbox] as T[]
      if (s.startsWith('SELECT COUNT(*) AS CNT')) return [{ cnt: outbox.length }] as T[]
      if (s.startsWith('SELECT LAST_SYNC_VERSION')) {
        const v = checkpoints.get(String(values[0]))
        return v !== undefined ? ([{ last_sync_version: v }] as T[]) : []
      }
      if (s.startsWith('SELECT IDENTITY_BLIND_INDEX_HEX')) {
        return Array.from(subs.entries())
          .filter(([, en]) => en === 0)
          .map(([h]) => ({ identity_blind_index_hex: h })) as T[]
      }
      return []
    },
    async close() {},
  }
}

describe('OfflineSyncWorker', () => {
  it('flushes atomic outbox, filters disabled blind indexes on pull, and resets cleanly on SYNC_RESET_REQUIRED', async () => {
    const storage = new SqliteStorageAdapter(makeExec())
    await storage.initSchema()
    const worker = new OfflineSyncWorker(storage)

    const mk = randomBytes(32)
    const vaultId = '01950f3c-4e1a-7b88-9c10-2a44f1234567'
    const g1 = '01950f3c-4e1a-7b88-9c10-000000000001'
    const g2 = '01950f3c-4e1a-7b88-9c10-000000000002'
    const { kEnc, kIdx } = await deriveVaultSubkeys(mk, vaultId)

    await worker.enqueueLocalMutations(
      [
        {
          id: g1,
          recordType: 'IDENTITY_GROUP',
          identityForBlindIndex: 'keep@mail.com',
          payload: { identity: 'keep@mail.com', sort_order: '000000', is_deleted: false },
          baseVersion: 0n,
        },
        {
          id: g2,
          recordType: 'IDENTITY_GROUP',
          identityForBlindIndex: 'localonly@mail.com',
          payload: { identity: 'localonly@mail.com', sort_order: '000001', is_deleted: false },
          baseVersion: 0n,
        },
      ],
      kEnc,
      kIdx,
      true,
    )

    // Mark g2 local-only
    const localCached = await storage.loadEncryptedCache()
    const g2Rec = localCached.find((r) => r.id === g2)!
    await storage.setGroupSyncEnabled(bytesToHex(g2Rec.identityBlindIndex), false)
    await storage.setSyncCursor(5n, 'global')

    const serverEnc = await encryptRecord({
      id: g1,
      recordType: 'IDENTITY_GROUP',
      identityForBlindIndex: 'keep@mail.com',
      payload: { identity: 'keep@mail.com', sort_order: '000000', is_deleted: false },
      kEnc,
      kIdx,
    })

    const pushMutations = vi.fn().mockResolvedValueOnce(
      create(PushMutationsResponseSchema, {
        applied: [
          { id: g1, newVersion: 1n, newSyncVersion: 6n },
          { id: g2, newVersion: 1n, newSyncVersion: 7n },
        ],
        conflicts: [],
        latestSyncVersion: 7n,
      }),
    )

    const pullDelta = vi
      .fn()
      .mockRejectedValueOnce(new ApiProtoError(409, ErrorCode.SYNC_RESET_REQUIRED, 'reset'))
      .mockResolvedValueOnce(
        create(PullDeltaResponseSchema, {
          records: [
            create(EncryptedRecordSchema, {
              id: g1,
              recordType: RecordType.IDENTITY_GROUP,
              identityBlindIndex: serverEnc.identityBlindIndex,
              ciphertext: serverEnc.ciphertext,
              nonce: serverEnc.nonce,
              aadVersion: 1,
              version: 1n,
              syncVersion: 6n,
              isDeleted: false,
            }),
          ],
          pageCursorSyncVersion: 6n,
          latestSyncVersion: 7n,
          hasMore: false,
        }),
      )

    const mockApi: VaultApiClient = {
      getMeta: vi.fn(),
      bootstrap: vi.fn(),
      createSession: vi.fn(),
      enrollPasskey: vi.fn(),
      createPrfSession: vi.fn(),
      logout: vi.fn(),
      pullDelta,
      pushMutations,
    }

    const res = await worker.syncNow(mockApi, 'tok', kEnc)
    expect(res.flushedCount).toBe(2)
    expect(res.didReset).toBe(true)
    expect(await storage.getPendingOutboxCount()).toBe(0)
    expect(await storage.getSyncCursor('global')).toBe(6n)

    // Verify selective pull excluded disabled group g2 blind index
    const pulledBlindIndexes = pullDelta.mock.calls[0]?.[0].identityBlindIndexes as Uint8Array[]
    expect(pulledBlindIndexes).toHaveLength(1)
    expect(bytesToHex(pulledBlindIndexes[0]!)).not.toBe(bytesToHex(g2Rec.identityBlindIndex))
  })
})
