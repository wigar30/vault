import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ErrorCode } from '@/gen/vault/v1/error_pb'
import { RecordType } from '@/gen/vault/v1/sync_pb'
import { ApiProtoError } from '@/services/api/protoClient'
import { DEFAULT_AAD_VERSION, deriveVaultSubkeys, encryptRecord, randomBytes } from '@/services/crypto'
import { useSessionStore } from '@/stores/session'
import { useThemeStore } from '@/stores/theme'
import { useToastStore } from '@/stores/toast'
import { useVaultStore } from '@/stores/vault'

const GROUP_ID = '01950f3c-4e1a-7b88-9c10-2a44f1234568'
const GROUP_2_ID = '01950f3c-4e1a-7b88-9c10-2a44f1234570'
const APP_ID = '01950f3c-4e1a-7b88-9c10-2a44f1234569'
const VAULT_ID = '01950f3c-4e1a-7b88-9c10-2a44f1234567'

describe('useThemeStore & useToastStore', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    setActivePinia(createPinia())
    window.localStorage.clear()
    document.documentElement.classList.remove('dark')
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  it('initializes theme from saved pref or matchMedia and toggles cleanly', () => {
    const theme = useThemeStore()
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      value: vi.fn(() => ({ matches: true })),
    })
    theme.init()
    expect(theme.isDark).toBe(true)
    expect(document.documentElement.classList.contains('dark')).toBe(true)

    theme.toggle()
    expect(theme.isDark).toBe(false)
    expect(window.localStorage.getItem('vault_theme')).toBe('light')

    theme.init()
    expect(theme.isDark).toBe(false)
  })

  it('shows, resets timer, auto-dismisses, and hides toast', () => {
    const toast = useToastStore()
    toast.show('First', 1000)
    expect(toast.visible).toBe(true)
    expect(toast.message).toBe('First')

    vi.advanceTimersByTime(600)
    toast.show('Second', 1000)
    vi.advanceTimersByTime(600)
    expect(toast.visible).toBe(true)
    expect(toast.message).toBe('Second')

    vi.advanceTimersByTime(500)
    expect(toast.visible).toBe(false)

    toast.show('Manual', 2000)
    toast.hide()
    expect(toast.visible).toBe(false)
  })
})

describe('useVaultStore full web and offline paths', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
  })

  it('handles CRUD, search, rename, reorder, delete, history, conflict resolution, and duplicate merge', async () => {
    const session = useSessionStore()
    const vault = useVaultStore()
    const mk = randomBytes(32)
    const { kEnc, kIdx } = await deriveVaultSubkeys(mk, VAULT_ID)

    const encGroup1 = await encryptRecord({
      id: GROUP_ID,
      recordType: 'IDENTITY_GROUP',
      identityForBlindIndex: 'user@mail.com',
      payload: { identity: 'user@mail.com', sort_order: '000000', is_deleted: false },
      aadVersion: DEFAULT_AAD_VERSION,
      kEnc,
      kIdx,
    })
    const encGroup2 = await encryptRecord({
      id: GROUP_2_ID,
      recordType: 'IDENTITY_GROUP',
      identityForBlindIndex: 'USER@mail.com',
      payload: { identity: 'USER@mail.com', sort_order: '000001', is_deleted: false },
      aadVersion: DEFAULT_AAD_VERSION,
      kEnc,
      kIdx,
    })
    const encApp = await encryptRecord({
      id: APP_ID,
      recordType: 'APPLICATION',
      parentId: GROUP_2_ID,
      identityForBlindIndex: 'USER@mail.com',
      payload: {
        parent_id: GROUP_2_ID,
        app_name: 'GitHub',
        password: 'pw-secret',
        pins: [{ id: 'p1', label: '2FA', value: '654321' }],
        sort_order: '000000',
        is_deleted: false,
      },
      aadVersion: DEFAULT_AAD_VERSION,
      kEnc,
      kIdx,
    })
    const encHist = await encryptRecord({
      id: '01950f3c-4e1a-7b88-9c10-2a44f1234575',
      recordType: 'CHANGE_HISTORY',
      payload: { action: 'ADD', title: 'Added', detail: 'GitHub', timestamp_unix: 100, destructive: false, is_deleted: false },
      aadVersion: DEFAULT_AAD_VERSION,
      kEnc,
      kIdx,
    })

    const pullDelta = vi.fn(async () => ({
      records: [
        { ...encGroup1, recordType: RecordType.IDENTITY_GROUP, version: 1n, syncVersion: 1n, deletedAtUnix: 0n, createdAtUnix: 1n, updatedAtUnix: 1n },
        { ...encGroup2, recordType: RecordType.IDENTITY_GROUP, version: 1n, syncVersion: 2n, deletedAtUnix: 0n, createdAtUnix: 1n, updatedAtUnix: 1n },
        { ...encApp, recordType: RecordType.APPLICATION, version: 1n, syncVersion: 3n, deletedAtUnix: 0n, createdAtUnix: 1n, updatedAtUnix: 1n },
        { ...encHist, recordType: RecordType.CHANGE_HISTORY, version: 1n, syncVersion: 4n, deletedAtUnix: 0n, createdAtUnix: 1n, updatedAtUnix: 1n },
      ],
      pageCursorSyncVersion: 4n,
      latestSyncVersion: 4n,
      hasMore: false,
    }))
    const pushMutations = vi.fn(async () => ({
      applied: [],
      conflicts: [],
      latestSyncVersion: 5n,
    }))

    vi.spyOn(session, 'getCryptoSession').mockReturnValue({ vaultId: VAULT_ID, sessionToken: 'tok', kEnc, kIdx })
    vi.spyOn(session, 'getApiClient').mockReturnValue({ pullDelta, pushMutations } as never)
    vi.spyOn(session, 'getSqliteAdapter').mockReturnValue(null)
    vi.spyOn(session, 'getOfflineWorker').mockReturnValue(null)
    const hardLogoutSpy = vi.spyOn(session, 'hardLogoutAndWipe').mockResolvedValue(undefined)

    await vault.fullSync()
    expect(vault.hydratedGroups).toHaveLength(2)
    expect(vault.duplicateGroupSets).toHaveLength(1)
    expect(vault.activeHistories).toHaveLength(1)

    // Search filtering (by identity, app name, password, pin, and miss)
    vault.searchQuery = 'github'
    expect(vault.filteredGroups).toHaveLength(1)
    expect(vault.matchStats).toEqual({ matchingGroups: 1, matchingApps: 1 })
    vault.searchQuery = 'pw-secret'
    expect(vault.filteredGroups).toHaveLength(1)
    vault.searchQuery = '654321'
    expect(vault.filteredGroups).toHaveLength(1)
    vault.searchQuery = 'user@mail.com'
    expect(vault.filteredGroups).toHaveLength(2)
    vault.searchQuery = 'nonexistent-xyz'
    expect(vault.filteredGroups).toHaveLength(0)
    vault.searchQuery = ''

    // Save credential (new group, edit existing, blank ignored)
    expect(await vault.saveCredential({ identity: '', appName: 'X', password: '', pins: [] })).toBe(false)
    expect(await vault.saveCredential({ identity: 'new@mail.com', appName: 'Gmail', password: 'abc', pins: [{ id: '', label: 'PIN', value: '1234' }] })).toBe(true)
    expect(await vault.saveCredential({ editingAppId: APP_ID, identity: 'user@mail.com', appName: 'GitHub Pro', password: 'xyz', pins: [] })).toBe(true)

    // Rename, reorder, delete app, delete group, clearHistory, logPinChange, mergeDuplicateGroups
    expect(await vault.renameGroup(GROUP_2_ID, ' ')).toBe(false)
    expect(await vault.renameGroup('missing', 'x')).toBe(false)
    expect(await vault.renameGroup(GROUP_2_ID, 'renamed@mail.com')).toBe(true)
    expect(await vault.reorderGroups([GROUP_2_ID, GROUP_ID])).toBe(true)
    expect(await vault.deleteApplication('missing')).toBe(false)
    expect(await vault.deleteApplication(APP_ID)).toBe(true)
    expect(await vault.deleteGroup('missing')).toBe(false)
    expect(await vault.deleteGroup(GROUP_2_ID)).toBe(true)
    expect(await vault.clearHistory()).toBe(true)
    await vault.logPinChange()
    expect(await vault.mergeDuplicateGroups()).toBe(true)

    // Conflict resolution (server & mine)
    vault.conflicts = [
      {
        id: 'cf-1',
        reason: 'VERSION_MISMATCH',
        expectedVersion: 1n,
        serverVersion: 2n,
        localMutation: {
          id: GROUP_ID,
          recordType: 'IDENTITY_GROUP',
          identityForBlindIndex: 'user@mail.com',
          payload: { identity: 'user@mail.com', sort_order: '000000', is_deleted: false },
          baseVersion: 1n,
        },
      },
      {
        id: 'cf-2',
        reason: 'VERSION_MISMATCH',
        expectedVersion: 1n,
        serverVersion: 2n,
        localMutation: {
          id: GROUP_2_ID,
          recordType: 'IDENTITY_GROUP',
          identityForBlindIndex: 'user@mail.com',
          payload: { identity: 'user@mail.com', sort_order: '000001', is_deleted: false },
          baseVersion: 1n,
        },
      },
    ]
    expect(await vault.resolveConflict('missing', 'server')).toBe(false)
    expect(await vault.resolveConflict('cf-1', 'server')).toBe(true)
    expect(await vault.resolveConflict('cf-2', 'mine')).toBe(true)

    // Push conflict returned from server
    pushMutations.mockResolvedValueOnce({
      applied: [],
      conflicts: [{ id: GROUP_ID, expectedVersion: 1n, reason: 1 }],
      latestSyncVersion: 5n,
    } as never)
    expect(await vault.renameGroup(GROUP_ID, 'conflict@mail.com')).toBe(false)

    // 401 triggers hardLogoutAndWipe
    pullDelta.mockRejectedValueOnce(new ApiProtoError(401, ErrorCode.UNAUTHORIZED, 'expired'))
    await vault.fullSync()
    expect(hardLogoutSpy).toHaveBeenCalled()

    // Non-401 sets syncError
    pullDelta.mockRejectedValueOnce(new Error('network down'))
    await vault.fullSync()
    expect(vault.syncError).toBe('network down')

    pushMutations.mockRejectedValueOnce(new ApiProtoError(401, ErrorCode.UNAUTHORIZED, 'expired'))
    expect(await vault.clearHistory()).toBe(false)

    pushMutations.mockRejectedValueOnce(new Error('save failed'))
    expect(await vault.clearHistory()).toBe(false)
    expect(vault.syncError).toBe('save failed')
  })

  it('hydrates from local SQLite, toggles selective sync, and enqueues offline mutations', async () => {
    const session = useSessionStore()
    const vault = useVaultStore()
    const mk = randomBytes(32)
    const { kEnc, kIdx } = await deriveVaultSubkeys(mk, VAULT_ID)

    const encGroup = await encryptRecord({
      id: GROUP_ID,
      recordType: 'IDENTITY_GROUP',
      identityForBlindIndex: 'offline@mail.com',
      payload: { identity: 'offline@mail.com', sort_order: '000000', is_deleted: false },
      aadVersion: DEFAULT_AAD_VERSION,
      kEnc,
      kIdx,
    })
    const encApp = await encryptRecord({
      id: APP_ID,
      recordType: 'APPLICATION',
      parentId: GROUP_ID,
      identityForBlindIndex: 'offline@mail.com',
      payload: { parent_id: GROUP_ID, app_name: 'Bank', password: 'p', pins: [], sort_order: '000000', is_deleted: false },
      aadVersion: DEFAULT_AAD_VERSION,
      kEnc,
      kIdx,
    })
    const encHist = await encryptRecord({
      id: '01950f3c-4e1a-7b88-9c10-2a44f1234576',
      recordType: 'CHANGE_HISTORY',
      payload: { action: 'ADD', title: 'Offline add', detail: 'Bank', timestamp_unix: 1, destructive: false, is_deleted: false },
      aadVersion: DEFAULT_AAD_VERSION,
      kEnc,
      kIdx,
    })

    const fakeSqlite = {
      loadEncryptedCache: vi.fn(async () => [
        { ...encGroup, version: 1n, syncVersion: 1n, deletedAtUnix: 0n, createdAtUnix: 1n, updatedAtUnix: 1n },
        { ...encApp, version: 1n, syncVersion: 2n, deletedAtUnix: 0n, createdAtUnix: 1n, updatedAtUnix: 1n },
        { ...encHist, version: 1n, syncVersion: 3n, deletedAtUnix: 0n, createdAtUnix: 1n, updatedAtUnix: 1n },
      ]),
      getDisabledBlindIndexes: vi.fn(async () => new Set<string>()),
      getPendingOutboxCount: vi.fn(async () => 2),
      setGroupSyncEnabled: vi.fn(async () => {}),
    }
    const fakeWorker = {
      enqueueLocalMutations: vi.fn(async () => {}),
      syncNow: vi.fn(async () => ({ flushedCount: 1, pulledCount: 0, conflicts: [], didReset: false })),
      scheduleRetry: vi.fn(),
    }

    vi.spyOn(session, 'getCryptoSession').mockReturnValue({ vaultId: VAULT_ID, sessionToken: 'tok', kEnc, kIdx })
    vi.spyOn(session, 'getSqliteAdapter').mockReturnValue(fakeSqlite as never)
    vi.spyOn(session, 'getOfflineWorker').mockReturnValue(fakeWorker as never)
    session.isOnline = true

    await vault.fullSync()
    expect(vault.hydratedGroups).toHaveLength(1)
    expect(vault.pendingOutboxCount).toBe(2)

    await vault.toggleGroupSync(GROUP_ID)
    expect(vault.disabledSyncGroupIds).toEqual([GROUP_ID])
    await vault.toggleGroupSync(GROUP_ID)
    expect(vault.disabledSyncGroupIds).toEqual([])

    fakeWorker.syncNow.mockRejectedValueOnce(new Error('offline'))
    expect(await vault.clearHistory()).toBe(true)
    expect(fakeWorker.scheduleRetry).toHaveBeenCalled()
  })
})
