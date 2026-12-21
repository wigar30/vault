import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import { ApiProtoError } from '@/services/api/protoClient'
import {
  computeIdentityBlindIndex,
  decryptRecord,
  normalizeIdentity,
  type ApplicationPayload,
  type ChangeHistoryPayload,
  type HistoryAction,
  type IdentityGroupPayload,
  type PinItem,
} from '@/services/crypto'
import { bytesToHex } from '@/services/storage/sqliteStorage'
import {
  buildHistoryAppendAndPruneSpecs,
  detectDuplicateGroups,
  makeSortOrder,
  MAX_HISTORY_ENTRIES,
  pullAllRecords,
  pushEncryptedMutations,
  type ApplicationEntity,
  type HistoryEntity,
  type IdentityGroupEntity,
  type PendingMutationSpec,
  type SyncConflictEntity,
} from '@/services/sync/syncEngine'
import { useSessionStore } from './session'

export interface HydratedGroup extends IdentityGroupEntity {
  apps: ApplicationEntity[]
}

export const useVaultStore = defineStore('vault', () => {
  const groups = ref<IdentityGroupEntity[]>([])
  const applications = ref<ApplicationEntity[]>([])
  const histories = ref<HistoryEntity[]>([])
  const syncCursor = ref<bigint>(0n)
  const searchQuery = ref('')
  const conflicts = ref<SyncConflictEntity[]>([])
  const syncing = ref(false)
  const syncError = ref('')
  const pendingOutboxCount = ref(0)
  const disabledSyncGroupIds = ref<string[]>([])

  const activeGroupsSorted = computed<IdentityGroupEntity[]>(() =>
    [...groups.value]
      .filter((g) => !g.isDeleted)
      .sort((a, b) => a.sortOrder.localeCompare(b.sortOrder) || a.identity.localeCompare(b.identity)),
  )

  const hydratedGroups = computed<HydratedGroup[]>(() => {
    const appsByParent = new Map<string, ApplicationEntity[]>()
    for (const app of applications.value) {
      if (app.isDeleted) continue
      const list = appsByParent.get(app.parentId) ?? []
      list.push(app)
      appsByParent.set(app.parentId, list)
    }
    return activeGroupsSorted.value.map((g) => {
      const apps = [...(appsByParent.get(g.id) ?? [])].sort(
        (a, b) => a.sortOrder.localeCompare(b.sortOrder) || a.appName.localeCompare(b.appName),
      )
      return { ...g, apps }
    })
  })

  const filteredGroups = computed<HydratedGroup[]>(() => {
    const q = searchQuery.value.trim().toLowerCase()
    if (!q) return hydratedGroups.value

    const result: HydratedGroup[] = []
    for (const g of hydratedGroups.value) {
      const groupMatch = g.identity.toLowerCase().includes(q)
      if (groupMatch) {
        result.push(g)
        continue
      }
      const matchingApps = g.apps.filter((app) => {
        if (app.appName.toLowerCase().includes(q)) return true
        if (app.password.toLowerCase().includes(q)) return true
        return app.pins.some((p) => p.label.toLowerCase().includes(q) || p.value.toLowerCase().includes(q))
      })
      if (matchingApps.length > 0) {
        result.push({ ...g, apps: matchingApps })
      }
    }
    return result
  })

  const matchStats = computed(() => {
    const groupsCount = filteredGroups.value.length
    const appsCount = filteredGroups.value.reduce((acc, g) => acc + g.apps.length, 0)
    return { matchingGroups: groupsCount, matchingApps: appsCount }
  })

  const activeHistories = computed<HistoryEntity[]>(() =>
    [...histories.value]
      .filter((h) => !h.isDeleted)
      .sort((a, b) => b.timestampUnix - a.timestampUnix || Number(b.syncVersion - a.syncVersion))
      .slice(0, MAX_HISTORY_ENTRIES),
  )

  const duplicateGroupSets = computed(() => detectDuplicateGroups(groups.value))

  function clearPlaintextState(): void {
    groups.value = []
    applications.value = []
    histories.value = []
    searchQuery.value = ''
    conflicts.value = []
    syncError.value = ''
  }

  function clearAll(): void {
    clearPlaintextState()
    syncCursor.value = 0n
  }

  function applyBundle(bundle: Awaited<ReturnType<typeof pullAllRecords>>, fullReset: boolean): void {
    if (fullReset || bundle.didReset) {
      groups.value = bundle.groups.filter((g) => !g.isDeleted)
      applications.value = bundle.applications.filter((a) => !a.isDeleted)
      histories.value = bundle.histories.filter((h) => !h.isDeleted)
      syncCursor.value = bundle.cursor
      return
    }

    const gMap = new Map(groups.value.map((g) => [g.id, g]))
    for (const g of bundle.groups) {
      if (g.isDeleted) gMap.delete(g.id)
      else gMap.set(g.id, g)
    }
    groups.value = Array.from(gMap.values())

    const aMap = new Map(applications.value.map((a) => [a.id, a]))
    for (const a of bundle.applications) {
      if (a.isDeleted) aMap.delete(a.id)
      else aMap.set(a.id, a)
    }
    applications.value = Array.from(aMap.values())

    const hMap = new Map(histories.value.map((h) => [h.id, h]))
    for (const h of bundle.histories) {
      if (h.isDeleted) hMap.delete(h.id)
      else hMap.set(h.id, h)
    }
    histories.value = Array.from(hMap.values())
    syncCursor.value = bundle.cursor
  }

  async function loadFromLocalSqlite(): Promise<void> {
    const session = useSessionStore()
    const sqlite = session.getSqliteAdapter()
    const cs = session.getCryptoSession()
    if (!sqlite || !cs) return

    const [cached, disabledHex, pendingCount] = await Promise.all([
      sqlite.loadEncryptedCache(),
      sqlite.getDisabledBlindIndexes(),
      sqlite.getPendingOutboxCount(),
    ])
    pendingOutboxCount.value = pendingCount

    const nextGroups: IdentityGroupEntity[] = []
    const nextApps: ApplicationEntity[] = []
    const nextHist: HistoryEntity[] = []
    const disabledIds: string[] = []

    for (const rec of cached) {
      if (rec.isDeleted) continue
      const payload = await decryptRecord(rec, cs.kEnc)
      if (rec.recordType === 'IDENTITY_GROUP') {
        const p = payload as IdentityGroupPayload
        nextGroups.push({
          id: rec.id,
          identity: p.identity,
          sortOrder: p.sort_order,
          version: rec.version,
          syncVersion: rec.syncVersion,
          isDeleted: false,
          updatedAtUnix: rec.updatedAtUnix,
        })
        if (rec.identityBlindIndex.byteLength === 32 && disabledHex.has(bytesToHex(rec.identityBlindIndex))) {
          disabledIds.push(rec.id)
        }
      } else if (rec.recordType === 'APPLICATION') {
        const p = payload as ApplicationPayload
        nextApps.push({
          id: rec.id,
          parentId: p.parent_id,
          appName: p.app_name,
          password: p.password ?? '',
          pins: Array.isArray(p.pins) ? p.pins : [],
          sortOrder: p.sort_order,
          version: rec.version,
          syncVersion: rec.syncVersion,
          isDeleted: false,
          updatedAtUnix: rec.updatedAtUnix,
        })
      } else if (rec.recordType === 'CHANGE_HISTORY') {
        const p = payload as ChangeHistoryPayload
        nextHist.push({
          id: rec.id,
          action: p.action,
          title: p.title,
          detail: p.detail,
          timestampUnix: p.timestamp_unix,
          destructive: Boolean(p.destructive),
          version: rec.version,
          syncVersion: rec.syncVersion,
          isDeleted: false,
        })
      }
    }

    groups.value = nextGroups
    applications.value = nextApps
    histories.value = nextHist
    disabledSyncGroupIds.value = disabledIds
  }

  async function toggleGroupSync(groupId: string): Promise<void> {
    const session = useSessionStore()
    const sqlite = session.getSqliteAdapter()
    const cs = session.getCryptoSession()
    const group = groups.value.find((g) => g.id === groupId && !g.isDeleted)
    if (!sqlite || !cs || !group) return

    const blindHex = bytesToHex(await computeIdentityBlindIndex(cs.kIdx, group.identity))
    const currentlyDisabled = disabledSyncGroupIds.value.includes(groupId)
    await sqlite.setGroupSyncEnabled(blindHex, currentlyDisabled)
    disabledSyncGroupIds.value = currentlyDisabled
      ? disabledSyncGroupIds.value.filter((id) => id !== groupId)
      : [...disabledSyncGroupIds.value, groupId]
  }

  async function fullSync(): Promise<void> {
    const session = useSessionStore()
    const cs = session.getCryptoSession()
    if (!cs) return
    syncing.value = true
    syncError.value = ''
    try {
      const worker = session.getOfflineWorker()
      const sqlite = session.getSqliteAdapter()
      if (worker && sqlite) {
        // Hydrate immediately from local encrypted SQLite cache (works 100% offline!).
        await loadFromLocalSqlite()
        if (session.isOnline && cs.sessionToken) {
          const res = await worker.syncNow(session.getApiClient(), cs.sessionToken, cs.kEnc)
          if (res.conflicts.length > 0) {
            conflicts.value = res.conflicts
          }
          await loadFromLocalSqlite()
        }
        return
      }
      const bundle = await pullAllRecords(session.getApiClient(), cs.sessionToken, cs.kEnc, 0n, true)
      applyBundle(bundle, true)
    } catch (err) {
      if (err instanceof ApiProtoError && err.status === 401) {
        await session.hardLogoutAndWipe(false)
        return
      }
      syncError.value = err instanceof Error ? err.message : 'Failed to sync vault.'
      const worker = session.getOfflineWorker()
      if (worker) {
        worker.scheduleRetry(() => fullSync())
      }
    } finally {
      syncing.value = false
    }
  }

  async function pushWithHistory(
    specs: PendingMutationSpec[],
    historyAction?: { action: HistoryAction; title: string; detail: string; destructive: boolean },
    atomicBatch = true,
  ): Promise<boolean> {
    const session = useSessionStore()
    const cs = session.getCryptoSession()
    if (!cs) return false

    syncing.value = true
    syncError.value = ''
    try {
      const allSpecs = [...specs]
      if (historyAction) {
        const hist = buildHistoryAppendAndPruneSpecs(
          histories.value,
          historyAction.action,
          historyAction.title,
          historyAction.detail,
          historyAction.destructive,
        )
        allSpecs.push(...hist.specs)
      }

      const worker = session.getOfflineWorker()
      const sqlite = session.getSqliteAdapter()
      if (worker && sqlite) {
        await worker.enqueueLocalMutations(allSpecs, cs.kEnc, cs.kIdx, atomicBatch)
        await loadFromLocalSqlite()
        if (session.isOnline && cs.sessionToken) {
          try {
            const syncRes = await worker.syncNow(session.getApiClient(), cs.sessionToken, cs.kEnc)
            if (syncRes.conflicts.length > 0) {
              conflicts.value = syncRes.conflicts
            }
            await loadFromLocalSqlite()
          } catch {
            // Stay saved locally in SQLite outbox until back online.
            worker.scheduleRetry(() => fullSync())
          }
        }
        return true
      }

      const res = await pushEncryptedMutations(session.getApiClient(), cs.sessionToken, cs.kEnc, cs.kIdx, allSpecs, atomicBatch)
      if (res.conflicts.length > 0) {
        conflicts.value = res.conflicts
        return false
      }
      // Re-pull delta to keep local versions/cursors authoritative with server.
      await fullSync()
      return true
    } catch (err) {
      if (err instanceof ApiProtoError && err.status === 401) {
        await session.hardLogoutAndWipe(false)
        return false
      }
      syncError.value = err instanceof Error ? err.message : 'Failed to save changes.'
      return false
    } finally {
      syncing.value = false
    }
  }

  async function saveCredential(input: {
    editingAppId?: string
    identity: string
    appName: string
    password: string
    pins: PinItem[]
  }): Promise<boolean> {
    const trimmedIdentity = input.identity.trim()
    const trimmedApp = input.appName.trim()
    if (!trimmedIdentity || !trimmedApp) return false

    const norm = normalizeIdentity(trimmedIdentity)
    const cleanPins = input.pins
      .map((p) => ({ id: p.id || crypto.randomUUID(), label: p.label.trim(), value: p.value.trim() }))
      .filter((p) => p.label !== '' || p.value !== '')

    const specs: PendingMutationSpec[] = []
    let targetGroup = activeGroupsSorted.value.find((g) => normalizeIdentity(g.identity) === norm)

    if (!targetGroup) {
      const newGroupId = crypto.randomUUID()
      const newSortOrder = makeSortOrder(activeGroupsSorted.value.length)
      const groupPayload: IdentityGroupPayload = {
        identity: trimmedIdentity,
        sort_order: newSortOrder,
        is_deleted: false,
      }
      targetGroup = {
        id: newGroupId,
        identity: trimmedIdentity,
        sortOrder: newSortOrder,
        version: 0n,
        syncVersion: 0n,
        isDeleted: false,
        updatedAtUnix: BigInt(Math.floor(Date.now() / 1000)),
      }
      specs.push({
        id: newGroupId,
        recordType: 'IDENTITY_GROUP',
        identityForBlindIndex: trimmedIdentity,
        payload: groupPayload,
        baseVersion: 0n,
      })
    }

    const existingApp = input.editingAppId
      ? applications.value.find((a) => a.id === input.editingAppId)
      : undefined

    const appId = existingApp ? existingApp.id : crypto.randomUUID()
    const appSortOrder = existingApp
      ? existingApp.sortOrder
      : makeSortOrder(applications.value.filter((a) => !a.isDeleted && a.parentId === targetGroup!.id).length)

    const appPayload: ApplicationPayload = {
      parent_id: targetGroup.id,
      app_name: trimmedApp,
      password: input.password,
      pins: cleanPins,
      sort_order: appSortOrder,
      is_deleted: false,
    }

    specs.push({
      id: appId,
      recordType: 'APPLICATION',
      parentId: targetGroup.id,
      identityForBlindIndex: targetGroup.identity,
      payload: appPayload,
      baseVersion: existingApp ? existingApp.version : 0n,
    })

    return pushWithHistory(specs, {
      action: existingApp ? 'EDIT' : 'ADD',
      title: existingApp ? `Updated ${trimmedApp}` : `Added ${trimmedApp}`,
      detail: targetGroup.identity,
      destructive: false,
    })
  }

  async function renameGroup(groupId: string, newIdentity: string): Promise<boolean> {
    const trimmed = newIdentity.trim()
    if (!trimmed) return false
    const group = groups.value.find((g) => g.id === groupId && !g.isDeleted)
    if (!group) return false

    const specs: PendingMutationSpec[] = [
      {
        id: group.id,
        recordType: 'IDENTITY_GROUP',
        identityForBlindIndex: trimmed,
        payload: {
          identity: trimmed,
          sort_order: group.sortOrder,
          is_deleted: false,
        },
        baseVersion: group.version,
      },
    ]

    // Atomic re-encryption of ALL child applications with fresh nonces & updated blind index.
    const children = applications.value.filter((a) => !a.isDeleted && a.parentId === group.id)
    for (const app of children) {
      specs.push({
        id: app.id,
        recordType: 'APPLICATION',
        parentId: group.id,
        identityForBlindIndex: trimmed,
        payload: {
          parent_id: app.parentId,
          app_name: app.appName,
          password: app.password,
          pins: app.pins,
          sort_order: app.sortOrder,
          is_deleted: false,
        },
        baseVersion: app.version,
      })
    }

    return pushWithHistory(specs, {
      action: 'EDIT',
      title: `Renamed ${group.identity}`,
      detail: `to ${trimmed}`,
      destructive: false,
    })
  }

  async function deleteApplication(appId: string): Promise<boolean> {
    const app = applications.value.find((a) => a.id === appId && !a.isDeleted)
    if (!app) return false
    const parent = groups.value.find((g) => g.id === app.parentId)

    const spec: PendingMutationSpec = {
      id: app.id,
      recordType: 'APPLICATION',
      parentId: app.parentId,
      identityForBlindIndex: parent?.identity ?? 'deleted',
      payload: {
        parent_id: app.parentId,
        app_name: app.appName,
        password: app.password,
        pins: app.pins,
        sort_order: app.sortOrder,
        is_deleted: true,
      },
      baseVersion: app.version,
    }

    return pushWithHistory([spec], {
      action: 'DELETE',
      title: `Deleted ${app.appName}`,
      detail: parent?.identity ?? '',
      destructive: true,
    })
  }

  async function deleteGroup(groupId: string): Promise<boolean> {
    const group = groups.value.find((g) => g.id === groupId && !g.isDeleted)
    if (!group) return false

    const specs: PendingMutationSpec[] = [
      {
        id: group.id,
        recordType: 'IDENTITY_GROUP',
        identityForBlindIndex: group.identity,
        payload: {
          identity: group.identity,
          sort_order: group.sortOrder,
          is_deleted: true,
        },
        baseVersion: group.version,
      },
    ]

    // Cascading atomic tombstones for all child applications.
    const children = applications.value.filter((a) => !a.isDeleted && a.parentId === group.id)
    for (const app of children) {
      specs.push({
        id: app.id,
        recordType: 'APPLICATION',
        parentId: group.id,
        identityForBlindIndex: group.identity,
        payload: {
          parent_id: app.parentId,
          app_name: app.appName,
          password: app.password,
          pins: app.pins,
          sort_order: app.sortOrder,
          is_deleted: true,
        },
        baseVersion: app.version,
      })
    }

    return pushWithHistory(specs, {
      action: 'DELETE',
      title: `Deleted ${group.identity}`,
      detail: `${children.length} ${children.length === 1 ? 'app' : 'apps'} removed`,
      destructive: true,
    })
  }

  async function reorderGroups(orderedIds: string[]): Promise<boolean> {
    const specs: PendingMutationSpec[] = []
    orderedIds.forEach((id, idx) => {
      const g = groups.value.find((item) => item.id === id && !item.isDeleted)
      if (!g) return
      const nextSort = makeSortOrder(idx)
      if (g.sortOrder !== nextSort) {
        specs.push({
          id: g.id,
          recordType: 'IDENTITY_GROUP',
          identityForBlindIndex: g.identity,
          payload: {
            identity: g.identity,
            sort_order: nextSort,
            is_deleted: false,
          },
          baseVersion: g.version,
        })
      }
    })
    if (specs.length === 0) return true

    return pushWithHistory(specs, {
      action: 'REORDER',
      title: 'Reordered groups',
      detail: `${orderedIds.length} identity groups`,
      destructive: false,
    })
  }

  async function clearHistory(): Promise<boolean> {
    const active = histories.value.filter((h) => !h.isDeleted)
    if (active.length === 0) return true

    const specs: PendingMutationSpec[] = active.map((h) => ({
      id: h.id,
      recordType: 'CHANGE_HISTORY',
      payload: {
        action: h.action,
        title: h.title,
        detail: h.detail,
        timestamp_unix: h.timestampUnix,
        destructive: h.destructive,
        is_deleted: true,
      },
      baseVersion: h.version,
    }))
    return pushWithHistory(specs, undefined, true)
  }

  async function logPinChange(): Promise<void> {
    await pushWithHistory([], {
      action: 'PIN_CHANGE',
      title: 'Session PIN updated',
      detail: '5-minute inactivity auto-lock unchanged',
      destructive: false,
    })
  }

  async function resolveConflict(conflictId: string, choice: 'mine' | 'server'): Promise<boolean> {
    const target = conflicts.value.find((c) => c.id === conflictId)
    if (!target) return false

    if (choice === 'server') {
      conflicts.value = conflicts.value.filter((c) => c.id !== conflictId)
      await fullSync()
      return true
    }

    const nextBaseVersion = target.serverVersion ?? 0n
    const spec: PendingMutationSpec = {
      id: target.localMutation.id,
      recordType: target.localMutation.recordType,
      parentId: target.localMutation.parentId || undefined,
      identityForBlindIndex: target.localMutation.identityForBlindIndex,
      payload: target.localMutation.payload,
      baseVersion: nextBaseVersion,
    }
    conflicts.value = conflicts.value.filter((c) => c.id !== conflictId)
    return pushWithHistory([spec], undefined, true)
  }

  async function mergeDuplicateGroups(): Promise<boolean> {
    const sets = duplicateGroupSets.value
    if (sets.length === 0) return true

    const specs: PendingMutationSpec[] = []
    for (const set of sets) {
      const [canonicalId, ...dupIds] = set.groupIds
      const canonical = groups.value.find((g) => g.id === canonicalId && !g.isDeleted)
      if (!canonical) continue

      for (const dupId of dupIds) {
        const dup = groups.value.find((g) => g.id === dupId && !g.isDeleted)
        if (!dup) continue
        const dupApps = applications.value.filter((a) => !a.isDeleted && a.parentId === dupId)
        for (const app of dupApps) {
          specs.push({
            id: app.id,
            recordType: 'APPLICATION',
            parentId: canonical.id,
            identityForBlindIndex: canonical.identity,
            payload: {
              parent_id: canonical.id,
              app_name: app.appName,
              password: app.password,
              pins: app.pins,
              sort_order: app.sortOrder,
              is_deleted: false,
            },
            baseVersion: app.version,
          })
        }
        specs.push({
          id: dup.id,
          recordType: 'IDENTITY_GROUP',
          identityForBlindIndex: dup.identity,
          payload: {
            identity: dup.identity,
            sort_order: dup.sortOrder,
            is_deleted: true,
          },
          baseVersion: dup.version,
        })
      }
    }

    return pushWithHistory(specs, {
      action: 'EDIT',
      title: 'Merged duplicate groups',
      detail: `${sets.length} group(s)`,
      destructive: false,
    })
  }

  return {
    groups,
    applications,
    histories,
    syncCursor,
    searchQuery,
    conflicts,
    syncing,
    syncError,
    pendingOutboxCount,
    disabledSyncGroupIds,
    activeGroupsSorted,
    hydratedGroups,
    filteredGroups,
    matchStats,
    activeHistories,
    duplicateGroupSets,
    clearPlaintextState,
    clearAll,
    fullSync,
    toggleGroupSync,
    saveCredential,
    renameGroup,
    deleteApplication,
    deleteGroup,
    reorderGroups,
    clearHistory,
    logPinChange,
    resolveConflict,
    mergeDuplicateGroups,
  }
})
