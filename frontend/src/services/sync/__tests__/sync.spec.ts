import { create } from '@bufbuild/protobuf'
import { describe, expect, it, vi } from 'vitest'
import { ErrorCode } from '@/gen/vault/v1/error_pb'
import {
  ConflictReason,
  EncryptedRecordSchema,
  PullDeltaResponseSchema,
  PushMutationsResponseSchema,
  RecordType,
} from '@/gen/vault/v1/sync_pb'
import { ApiProtoError, type VaultApiClient } from '@/services/api/protoClient'
import { deriveVaultSubkeys, encryptRecord, randomBytes } from '@/services/crypto'
import {
  buildHistoryAppendAndPruneSpecs,
  detectDuplicateGroups,
  MAX_HISTORY_ENTRIES,
  pullAllRecords,
  pushEncryptedMutations,
  type HistoryEntity,
} from '../syncEngine'

const TEST_VAULT_ID = '01950f3c-4e1a-7b88-9c10-2a44f1234567'
const GROUP_1 = '01950f3c-4e1a-7b88-9c10-000000000001'
const GROUP_2 = '01950f3c-4e1a-7b88-9c10-000000000002'
const APP_1 = '01950f3c-4e1a-7b88-9c10-000000000011'

function makeMockApi(overrides: Partial<VaultApiClient>): VaultApiClient {
  return {
    getMeta: vi.fn(),
    bootstrap: vi.fn(),
    createSession: vi.fn(),
    enrollPasskey: vi.fn(),
    createPrfSession: vi.fn(),
    logout: vi.fn(),
    pullDelta: vi.fn(),
    pushMutations: vi.fn(),
    ...overrides,
  }
}

describe('Encrypted Sync Engine', () => {
  it('paginates pullAllRecords using pageCursorSyncVersion and resets on SYNC_RESET_REQUIRED', async () => {
    const mk = randomBytes(32)
    const { kEnc, kIdx } = await deriveVaultSubkeys(mk, TEST_VAULT_ID)

    const encGroup = await encryptRecord({
      id: GROUP_1,
      recordType: 'IDENTITY_GROUP',
      identityForBlindIndex: 'test@mail.com',
      payload: { identity: 'test@mail.com', sort_order: '000000', is_deleted: false },
      kEnc,
      kIdx,
    })
    const encApp = await encryptRecord({
      id: APP_1,
      recordType: 'APPLICATION',
      parentId: GROUP_1,
      identityForBlindIndex: 'test@mail.com',
      payload: {
        parent_id: GROUP_1,
        app_name: 'Gmail',
        password: 'pw1',
        pins: [{ id: 'p1', label: 'PIN 1', value: '123456' }],
        sort_order: '000000',
        is_deleted: false,
      },
      kEnc,
      kIdx,
    })

    const pullDelta = vi
      .fn()
      .mockRejectedValueOnce(new ApiProtoError(409, ErrorCode.SYNC_RESET_REQUIRED, 'reset'))
      .mockResolvedValueOnce(
        create(PullDeltaResponseSchema, {
          records: [
            create(EncryptedRecordSchema, {
              id: encGroup.id,
              recordType: RecordType.IDENTITY_GROUP,
              identityBlindIndex: encGroup.identityBlindIndex,
              ciphertext: encGroup.ciphertext,
              nonce: encGroup.nonce,
              aadVersion: 1,
              version: 1n,
              syncVersion: 1n,
              isDeleted: false,
            }),
          ],
          pageCursorSyncVersion: 1n,
          latestSyncVersion: 2n,
          hasMore: true,
        }),
      )
      .mockResolvedValueOnce(
        create(PullDeltaResponseSchema, {
          records: [
            create(EncryptedRecordSchema, {
              id: encApp.id,
              recordType: RecordType.APPLICATION,
              parentId: GROUP_1,
              identityBlindIndex: encApp.identityBlindIndex,
              ciphertext: encApp.ciphertext,
              nonce: encApp.nonce,
              aadVersion: 1,
              version: 1n,
              syncVersion: 2n,
              isDeleted: false,
            }),
          ],
          pageCursorSyncVersion: 2n,
          latestSyncVersion: 2n,
          hasMore: false,
        }),
      )

    const bundle = await pullAllRecords(makeMockApi({ pullDelta }), 'tok', kEnc, 5n, true, 1)
    expect(bundle.didReset).toBe(true)
    expect(bundle.cursor).toBe(2n)
    expect(bundle.groups).toHaveLength(1)
    expect(bundle.groups[0]?.identity).toBe('test@mail.com')
    expect(bundle.applications).toHaveLength(1)
    expect(bundle.applications[0]?.appName).toBe('Gmail')
    expect(pullDelta).toHaveBeenCalledTimes(3)
    expect(pullDelta.mock.calls[1]?.[0].sinceSyncVersion).toBe(0n)
    expect(pullDelta.mock.calls[2]?.[0].sinceSyncVersion).toBe(1n)
  })

  it('decrypts serverRecord on OCC conflict in pushEncryptedMutations', async () => {
    const mk = randomBytes(32)
    const { kEnc, kIdx } = await deriveVaultSubkeys(mk, TEST_VAULT_ID)
    const serverEnc = await encryptRecord({
      id: GROUP_1,
      recordType: 'IDENTITY_GROUP',
      identityForBlindIndex: 'server@mail.com',
      payload: { identity: 'server@mail.com', sort_order: '000000', is_deleted: false },
      kEnc,
      kIdx,
    })

    const pushMutations = vi.fn().mockResolvedValueOnce(
      create(PushMutationsResponseSchema, {
        applied: [],
        conflicts: [
          {
            id: GROUP_1,
            expectedVersion: 1n,
            reason: ConflictReason.VERSION_MISMATCH,
            serverRecord: create(EncryptedRecordSchema, {
              id: GROUP_1,
              recordType: RecordType.IDENTITY_GROUP,
              identityBlindIndex: serverEnc.identityBlindIndex,
              ciphertext: serverEnc.ciphertext,
              nonce: serverEnc.nonce,
              aadVersion: 1,
              version: 2n,
              syncVersion: 5n,
              isDeleted: false,
            }),
          },
        ],
        latestSyncVersion: 5n,
      }),
    )

    const res = await pushEncryptedMutations(
      makeMockApi({ pushMutations }),
      'tok',
      kEnc,
      kIdx,
      [
        {
          id: GROUP_1,
          recordType: 'IDENTITY_GROUP',
          identityForBlindIndex: 'mine@mail.com',
          payload: { identity: 'mine@mail.com', sort_order: '000000', is_deleted: false },
          baseVersion: 1n,
        },
      ],
      true,
    )

    expect(res.conflicts).toHaveLength(1)
    expect(res.conflicts[0]?.serverVersion).toBe(2n)
    expect((res.conflicts[0]?.serverPayload as { identity: string }).identity).toBe('server@mail.com')
  })

  it('prunes Change History entries beyond 50 with tombstones', () => {
    const existing: HistoryEntity[] = Array.from({ length: MAX_HISTORY_ENTRIES }, (_, i) => ({
      id: `01950f3c-4e1a-7b88-9c10-${String(i).padStart(12, '0')}`,
      action: 'ADD',
      title: `Item ${i}`,
      detail: 'd',
      timestampUnix: 1000 + i,
      destructive: false,
      version: 1n,
      syncVersion: BigInt(i + 1),
      isDeleted: false,
    }))

    const { specs, prunedIds } = buildHistoryAppendAndPruneSpecs(
      existing,
      'EDIT',
      'New Entry',
      'detail',
      false,
      '01950f3c-4e1a-7b88-9c10-999999999999',
      2000,
    )
    expect(prunedIds).toHaveLength(1)
    expect(prunedIds[0]).toBe(existing[0]!.id)
    expect(specs).toHaveLength(2)
    expect(specs[0]?.payload.is_deleted).toBe(false)
    expect(specs[1]?.payload.is_deleted).toBe(true)
  })

  it('detects duplicate IdentityGroups by normalized email/username', () => {
    const dups = detectDuplicateGroups([
      {
        id: GROUP_1,
        identity: 'Test@Mail.com',
        sortOrder: '000000',
        version: 1n,
        syncVersion: 1n,
        isDeleted: false,
        updatedAtUnix: 1n,
      },
      {
        id: GROUP_2,
        identity: '  test@mail.com  ',
        sortOrder: '000001',
        version: 1n,
        syncVersion: 2n,
        isDeleted: false,
        updatedAtUnix: 2n,
      },
    ])
    expect(dups).toHaveLength(1)
    expect(dups[0]?.normalized).toBe('test@mail.com')
    expect(dups[0]?.groupIds).toEqual([GROUP_1, GROUP_2])
  })
})
