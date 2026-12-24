import { beforeEach, describe, expect, it, vi } from 'vitest'

const sqliteMock = vi.hoisted(() => ({
  open: vi.fn(async () => {}),
  execute: vi.fn(async () => {}),
  run: vi.fn(async () => {}),
  query: vi.fn(async () => ({ values: [] })),
  close: vi.fn(async () => {}),
  consistent: true,
  isConn: false,
  retrieveConnection: vi.fn(),
  createConnection: vi.fn(),
}))

vi.mock('@capacitor-community/sqlite', () => ({
  CapacitorSQLite: {},
  SQLiteConnection: class {
    async checkConnectionsConsistency() {
      return { result: sqliteMock.consistent }
    }
    async isConnection() {
      return { result: sqliteMock.isConn }
    }
    async retrieveConnection() {
      return sqliteMock.retrieveConnection()
    }
    async createConnection() {
      return sqliteMock.createConnection()
    }
  },
}))

import { bytesToHex, createCapacitorSqliteExecutor, hexToBytes, SqliteStorageAdapter } from '../sqliteStorage'
import { WebRamStorageAdapter } from '../webRamStorage'

describe('WebRamStorageAdapter', () => {
  beforeEach(() => {
    window.localStorage.clear()
  })

  it('persists theme preference, handles invalid values, storage errors, and clearAllLocal', async () => {
    const adapter = new WebRamStorageAdapter()
    expect(adapter.mode).toBe('web-ram')
    expect(adapter.getThemePreference()).toBeNull()

    adapter.setThemePreference('dark')
    expect(adapter.getThemePreference()).toBe('dark')
    window.localStorage.setItem('vault_theme', 'invalid')
    expect(adapter.getThemePreference()).toBeNull()
    await adapter.clearAllLocal()

    const origGet = Storage.prototype.getItem
    const origSet = Storage.prototype.setItem
    Storage.prototype.getItem = () => {
      throw new Error('blocked')
    }
    Storage.prototype.setItem = () => {
      throw new Error('blocked')
    }
    try {
      expect(adapter.getThemePreference()).toBeNull()
      expect(() => adapter.setThemePreference('light')).not.toThrow()
    } finally {
      Storage.prototype.getItem = origGet
      Storage.prototype.setItem = origSet
    }
  })
})

describe('SqliteStorageAdapter extra branches', () => {
  it('covers hex helpers, theme preference, blind index query, and executor creation', async () => {
    expect(hexToBytes('')).toEqual(new Uint8Array(0))
    const raw = new Uint8Array([0, 15, 255])
    expect(hexToBytes(bytesToHex(raw))).toEqual(raw)

    const fakeDb = {
      open: sqliteMock.open,
      execute: sqliteMock.execute,
      run: sqliteMock.run,
      query: sqliteMock.query,
      close: sqliteMock.close,
    }
    sqliteMock.createConnection.mockResolvedValue(fakeDb)
    sqliteMock.retrieveConnection.mockResolvedValue(fakeDb)

    sqliteMock.consistent = false
    sqliteMock.isConn = false
    const exec1 = await createCapacitorSqliteExecutor('vault_test')
    await exec1.execute('SELECT 1')
    await exec1.run('INSERT 1', [1])
    expect(await exec1.query('SELECT 1')).toEqual([])
    await exec1.close()

    sqliteMock.consistent = true
    sqliteMock.isConn = true
    await createCapacitorSqliteExecutor('vault_test')
    expect(sqliteMock.retrieveConnection).toHaveBeenCalledTimes(1)

    const adapter = new SqliteStorageAdapter(exec1)
    window.localStorage.clear()
    adapter.setThemePreference('light')
    expect(adapter.getThemePreference()).toBe('light')
    expect(await adapter.getPendingOutboxCount()).toBe(0)
    await adapter.loadEncryptedCache(new Uint8Array(32).fill(1))
    expect(sqliteMock.query).toHaveBeenCalled()
    await adapter.clearAllLocal()
    expect(sqliteMock.run).toHaveBeenCalled()

    const origGet = Storage.prototype.getItem
    const origSet = Storage.prototype.setItem
    Storage.prototype.getItem = () => {
      throw new Error('blocked')
    }
    Storage.prototype.setItem = () => {
      throw new Error('blocked')
    }
    try {
      expect(adapter.getThemePreference()).toBeNull()
      expect(() => adapter.setThemePreference('dark')).not.toThrow()
    } finally {
      Storage.prototype.getItem = origGet
      Storage.prototype.setItem = origSet
    }
  })
})
