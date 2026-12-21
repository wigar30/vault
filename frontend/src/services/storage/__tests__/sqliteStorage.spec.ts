import { describe, expect, it } from 'vitest'
import { bytesToHex, SqliteStorageAdapter, type SqliteExecutor } from '../sqliteStorage'
import type { EncryptedRecordEnvelope } from '@/services/crypto/types'

function createInMemorySqliteExecutor(): SqliteExecutor {
  const localRecords = new Map<string, Record<string, unknown>>()
  const outbox: Array<Record<string, unknown>> = []
  let outboxSeq = 0
  const checkpoints = new Map<string, Record<string, unknown>>()
  const subscriptions = new Map<string, number>()

  return {
    async execute() {},
    async run(sql: string, values: unknown[] = []) {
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
      } else if (s.startsWith('DELETE FROM LOCAL_RECORDS')) {
        localRecords.clear()
      } else if (s.startsWith('INSERT INTO OUTBOX_MUTATIONS')) {
        outboxSeq++
        const [
          atomic_batch_id, record_id, record_type, parent_id, identity_blind_index,
          ciphertext, nonce, aad_version, base_version, is_deleted, created_at_unix,
        ] = values
        outbox.push({
          seq: outboxSeq, atomic_batch_id, record_id, record_type, parent_id,
          identity_blind_index, ciphertext, nonce, aad_version, base_version,
          is_deleted, created_at_unix,
        })
      } else if (s.startsWith('DELETE FROM OUTBOX_MUTATIONS WHERE SEQ = ?')) {
        const idx = outbox.findIndex((r) => r.seq === values[0])
        if (idx >= 0) outbox.splice(idx, 1)
      } else if (s.startsWith('DELETE FROM OUTBOX_MUTATIONS')) {
        outbox.length = 0
      } else if (s.startsWith('INSERT INTO SYNC_CHECKPOINTS')) {
        checkpoints.set(String(values[0]), {
          scope_key: values[0],
          last_sync_version: values[1],
          updated_at_unix: values[2],
        })
      } else if (s.startsWith('DELETE FROM SYNC_CHECKPOINTS')) {
        checkpoints.clear()
      } else if (s.startsWith('INSERT INTO SYNC_SUBSCRIPTIONS')) {
        subscriptions.set(String(values[0]), Number(values[1]))
      } else if (s.startsWith('DELETE FROM SYNC_SUBSCRIPTIONS')) {
        subscriptions.clear()
      }
    },
    async query<T>(sql: string, values: unknown[] = []): Promise<T[]> {
      const s = sql.trim().toUpperCase()
      if (s.startsWith('SELECT * FROM LOCAL_RECORDS WHERE IDENTITY_BLIND_INDEX')) {
        const hex = String(values[0])
        return Array.from(localRecords.values()).filter(
          (r) => r.identity_blind_index === hex || Number(r.record_type) === 1,
        ) as T[]
      }
      if (s.startsWith('SELECT * FROM LOCAL_RECORDS')) {
        return Array.from(localRecords.values()) as T[]
      }
      if (s.startsWith('SELECT ID FROM LOCAL_RECORDS')) {
        return Array.from(localRecords.values()).map((r) => ({ id: r.id })) as T[]
      }
      if (s.startsWith('SELECT * FROM OUTBOX_MUTATIONS')) {
        return [...outbox] as T[]
      }
      if (s.startsWith('SELECT COUNT(*) AS CNT FROM OUTBOX_MUTATIONS')) {
        return [{ cnt: outbox.length }] as T[]
      }
      if (s.startsWith('SELECT LAST_SYNC_VERSION FROM SYNC_CHECKPOINTS')) {
        const row = checkpoints.get(String(values[0]))
        return row ? ([{ last_sync_version: row.last_sync_version }] as T[]) : []
      }
      if (s.startsWith('SELECT IDENTITY_BLIND_INDEX_HEX FROM SYNC_SUBSCRIPTIONS')) {
        return Array.from(subscriptions.entries())
          .filter(([, en]) => en === 0)
          .map(([hex]) => ({ identity_blind_index_hex: hex })) as T[]
      }
      return []
    },
    async close() {},
  }
}

describe('SqliteStorageAdapter', () => {
  it('stores encrypted records, filters per email blind index + group headers, and manages outbox/checkpoints', async () => {
    const adapter = new SqliteStorageAdapter(createInMemorySqliteExecutor())
    await adapter.initSchema()

    const idxA = new Uint8Array(32).fill(0xaa)
    const idxB = new Uint8Array(32).fill(0xbb)
    const envGroupA: EncryptedRecordEnvelope = {
      id: 'g-a',
      recordType: 'IDENTITY_GROUP',
      parentId: '',
      identityBlindIndex: idxA,
      ciphertext: new Uint8Array([1, 2, 3, 4]),
      nonce: new Uint8Array(12).fill(9),
      aadVersion: 1,
      version: 1n,
      syncVersion: 1n,
      isDeleted: false,
      deletedAtUnix: 0n,
      createdAtUnix: 100n,
      updatedAtUnix: 100n,
    }
    const envGroupB: EncryptedRecordEnvelope = { ...envGroupA, id: 'g-b', identityBlindIndex: idxB, syncVersion: 2n }
    const envAppA: EncryptedRecordEnvelope = { ...envGroupA, id: 'a-1', recordType: 'APPLICATION', parentId: 'g-a', syncVersion: 3n }
    const envAppB: EncryptedRecordEnvelope = { ...envGroupB, id: 'a-2', recordType: 'APPLICATION', parentId: 'g-b', syncVersion: 4n }

    await adapter.saveEncryptedRecords([envGroupA, envGroupB, envAppA, envAppB])

    const selective = await adapter.loadEncryptedCache(idxA)
    expect(selective.map((r) => r.id).sort()).toEqual(['a-1', 'g-a', 'g-b'])

    // Subscriptions
    await adapter.setGroupSyncEnabled(bytesToHex(idxB), false)
    const disabled = await adapter.getDisabledBlindIndexes()
    expect(disabled.has(bytesToHex(idxB))).toBe(true)

    // Checkpoint
    await adapter.setSyncCursor(42n, 'global')
    expect(await adapter.getSyncCursor('global')).toBe(42n)

    // Outbox & orphan pruning protects pending outbox records
    await adapter.enqueueOutbox([
      {
        recordId: 'a-1',
        recordType: 'APPLICATION',
        parentId: 'g-a',
        identityBlindIndex: idxA,
        ciphertext: new Uint8Array([5, 6, 7]),
        nonce: new Uint8Array(12).fill(1),
        aadVersion: 1,
        baseVersion: 1n,
        isDeleted: false,
      },
    ], 'batch-1')
    expect(await adapter.getPendingOutboxCount()).toBe(1)

    await adapter.pruneOrphansAfterReset(new Set(['g-a']))
    const remaining = (await adapter.loadEncryptedCache()).map((r) => r.id).sort()
    expect(remaining).toEqual(['a-1', 'g-a']) // a-1 preserved due to pending outbox!

    const pending = await adapter.getPendingOutbox()
    await adapter.removeOutboxSeqs(pending.map((p) => p.seq))
    expect(await adapter.getPendingOutboxCount()).toBe(0)
  })
})
