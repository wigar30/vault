import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ErrorCode } from '@/gen/vault/v1/error_pb'
import { ConflictReason, RecordType } from '@/gen/vault/v1/sync_pb'
import { ApiProtoError } from '@/services/api/protoClient'
import { DEFAULT_AAD_VERSION, deriveVaultSubkeys, encryptRecord, randomBytes } from '@/services/crypto'
import { OfflineSyncWorker } from '../offlineSyncWorker'
import { makeSortOrder, pullAllRecords, pushEncryptedMutations } from '../syncEngine'

const VID = '01950f3c-4e1a-7b88-9c10-2a44f1234567'
const GID = '01950f3c-4e1a-7b88-9c10-2a44f1234568'
const AID = '01950f3c-4e1a-7b88-9c10-2a44f1234569'

describe('syncEngine & OfflineSyncWorker extra branches', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('handles pullAllRecords multi-page pagination, SYNC_RESET_REQUIRED, and pushEncryptedMutations conflicts', async () => {
    const { kEnc, kIdx } = await deriveVaultSubkeys(randomBytes(32), VID)
    const g = await encryptRecord({
      id: GID,
      recordType: 'IDENTITY_GROUP',
      identityForBlindIndex: 'a@b.com',
      payload: { identity: 'a@b.com', sort_order: makeSortOrder(0), is_deleted: false },
      aadVersion: DEFAULT_AAD_VERSION,
      kEnc,
      kIdx,
    })
    const a = await encryptRecord({
      id: AID,
      recordType: 'APPLICATION',
      parentId: GID,
      identityForBlindIndex: 'a@b.com',
      payload: { parent_id: GID, app_name: 'App', password: 'pw', pins: [], sort_order: makeSortOrder(1), is_deleted: false },
      aadVersion: DEFAULT_AAD_VERSION,
      kEnc,
      kIdx,
    })

    const pullDelta = vi
      .fn()
      .mockRejectedValueOnce(new ApiProtoError(409, ErrorCode.SYNC_RESET_REQUIRED, 'reset'))
      .mockResolvedValueOnce({
        records: [{ ...g, recordType: RecordType.IDENTITY_GROUP, version: 1n, syncVersion: 1n, deletedAtUnix: 0n, createdAtUnix: 1n, updatedAtUnix: 1n }],
        pageCursorSyncVersion: 1n,
        latestSyncVersion: 2n,
        hasMore: true,
      })
      .mockResolvedValueOnce({
        records: [{ ...a, recordType: RecordType.APPLICATION, version: 1n, syncVersion: 2n, deletedAtUnix: 0n, createdAtUnix: 1n, updatedAtUnix: 1n }],
        pageCursorSyncVersion: 2n,
        latestSyncVersion: 2n,
        hasMore: false,
      })

    const bundle = await pullAllRecords({ pullDelta } as never, 'tok', kEnc, 5n, true)
    expect(bundle.didReset).toBe(true)
    expect(bundle.groups).toHaveLength(1)
    expect(bundle.applications).toHaveLength(1)
    expect(bundle.cursor).toBe(2n)

    const pushMutations = vi.fn(async () => ({
      applied: [],
      conflicts: [
        { id: GID, expectedVersion: 1n, reason: ConflictReason.VERSION_MISMATCH, serverRecord: { version: 2n } },
      ],
      latestSyncVersion: 2n,
    }))
    const pushRes = await pushEncryptedMutations(
      { pushMutations } as never,
      'tok',
      kEnc,
      kIdx,
      [
        {
          id: GID,
          recordType: 'IDENTITY_GROUP',
          identityForBlindIndex: 'a@b.com',
          payload: { identity: 'a@b.com', sort_order: '000000', is_deleted: false },
          baseVersion: 1n,
        },
      ],
      true,
    )
    expect(pushRes.conflicts).toHaveLength(1)
    expect(pushRes.conflicts[0]?.reason).toBe(ConflictReason.VERSION_MISMATCH)
  })

  it('handles OfflineSyncWorker retry scheduling, cancellation, and SYNC_RESET_REQUIRED during syncNow', async () => {
    const { kEnc, kIdx } = await deriveVaultSubkeys(randomBytes(32), VID)
    const g = await encryptRecord({
      id: GID,
      recordType: 'IDENTITY_GROUP',
      identityForBlindIndex: 'x@y.com',
      payload: { identity: 'x@y.com', sort_order: '000000', is_deleted: false },
      aadVersion: DEFAULT_AAD_VERSION,
      kEnc,
      kIdx,
    })

    const storage = {
      getPendingOutbox: vi.fn(async () => []),
      removeOutboxSeqs: vi.fn(async () => {}),
      saveEncryptedRecords: vi.fn(async () => {}),
      enqueueOutbox: vi.fn(async () => {}),
      getSyncCursor: vi.fn(async () => 5n),
      setSyncCursor: vi.fn(async () => {}),
      getDisabledBlindIndexes: vi.fn(async () => new Set<string>()),
      pruneOrphansAfterReset: vi.fn(async () => {}),
    }

    const worker = new OfflineSyncWorker(storage as never)

    const retryFn = vi.fn(async () => {})
    worker.scheduleRetry(retryFn)
    worker.scheduleRetry(retryFn) // replaces existing timer cleanly
    await vi.advanceTimersByTimeAsync(5000)
    expect(retryFn).toHaveBeenCalledTimes(1)
    worker.cancelRetry()

    const pullDelta = vi
      .fn()
      .mockRejectedValueOnce(new ApiProtoError(409, ErrorCode.SYNC_RESET_REQUIRED, 'reset'))
      .mockResolvedValueOnce({
        records: [{ ...g, recordType: RecordType.IDENTITY_GROUP, version: 1n, syncVersion: 6n, deletedAtUnix: 0n, createdAtUnix: 1n, updatedAtUnix: 1n }],
        pageCursorSyncVersion: 6n,
        latestSyncVersion: 6n,
        hasMore: false,
      })
    const res = await worker.syncNow({ pullDelta, pushMutations: vi.fn() } as never, 'tok', kEnc)
    expect(res.didReset).toBe(true)
    expect(res.pulledCount).toBe(1)
    expect(storage.pruneOrphansAfterReset).toHaveBeenCalled()

    // Selective sync + outbox conflict with serverRecord
    const disabledIdx = new Uint8Array(32).fill(0xaa)
    const allowedIdx = new Uint8Array(32).fill(0xbb)
    const disabledHex = Array.from(disabledIdx).map((b) => b.toString(16).padStart(2, '0')).join('')
    storage.getDisabledBlindIndexes.mockResolvedValueOnce(new Set([disabledHex]))
    storage.getPendingOutbox.mockResolvedValueOnce([
      {
        seq: 1,
        atomic_batch_id: 'b1',
        record_id: GID,
        record_type: 1,
        parent_id: null,
        identity_blind_index: allowedIdx,
        ciphertext: g.ciphertext,
        nonce: g.nonce,
        aad_version: 1,
        base_version: 1,
        is_deleted: 0,
        created_at_unix: 1,
      },
      {
        seq: 2,
        atomic_batch_id: 'b1',
        record_id: AID,
        record_type: 2,
        parent_id: GID,
        identity_blind_index: allowedIdx,
        ciphertext: g.ciphertext,
        nonce: g.nonce,
        aad_version: 1,
        base_version: 1,
        is_deleted: 0,
        created_at_unix: 1,
      },
    ])
    const localCache = [
      { ...g, identityBlindIndex: allowedIdx, version: 1n, syncVersion: 1n, deletedAtUnix: 0n, createdAtUnix: 1n, updatedAtUnix: 1n },
      { ...g, id: AID, identityBlindIndex: disabledIdx, version: 1n, syncVersion: 2n, deletedAtUnix: 0n, createdAtUnix: 1n, updatedAtUnix: 1n },
    ]
    const pushMock = vi.fn(async () => ({
      applied: [{ id: AID, newVersion: 2n, newSyncVersion: 7n }],
      conflicts: [
        {
          id: GID,
          expectedVersion: 1n,
          reason: ConflictReason.VERSION_MISMATCH,
          serverRecord: { ...g, recordType: RecordType.IDENTITY_GROUP, version: 2n, syncVersion: 7n, deletedAtUnix: 0n, createdAtUnix: 1n, updatedAtUnix: 1n },
        },
      ],
      latestSyncVersion: 7n,
    }))
    const pullMock = vi.fn(async () => ({
      records: [],
      pageCursorSyncVersion: 7n,
      latestSyncVersion: 7n,
      hasMore: false,
    }))
    const selectiveRes = await worker.syncNow(
      { pullDelta: pullMock, pushMutations: pushMock } as never,
      'tok',
      kEnc,
    ).catch(async () => {
      // storage needs loadEncryptedCache for selective pull
      return null
    })
    expect(selectiveRes).toBeNull()

    Object.assign(storage, { loadEncryptedCache: vi.fn(async () => localCache) })
    storage.getDisabledBlindIndexes.mockResolvedValueOnce(new Set([disabledHex]))
    storage.getPendingOutbox.mockResolvedValueOnce([
      {
        seq: 1,
        atomic_batch_id: 'b1',
        record_id: GID,
        record_type: 1,
        parent_id: null,
        identity_blind_index: allowedIdx,
        ciphertext: g.ciphertext,
        nonce: g.nonce,
        aad_version: 1,
        base_version: 1,
        is_deleted: 0,
        created_at_unix: 1,
      },
    ])
    const res2 = await worker.syncNow(
      { pullDelta: pullMock, pushMutations: pushMock } as never,
      'tok',
      kEnc,
    )
    expect(res2.flushedCount).toBe(0)
    expect(res2.conflicts).toHaveLength(1)
    expect(res2.conflicts[0]?.serverVersion).toBe(2n)
  })
})
