import { CapacitorSQLite, SQLiteConnection, type SQLiteDBConnection } from '@capacitor-community/sqlite'
import type { EncryptedRecordEnvelope, RecordTypeName, StorageAdapter } from '@/services/crypto/types'

const THEME_STORAGE_KEY = 'vault_theme'

export interface SqliteExecutor {
  execute(sql: string): Promise<void>
  run(sql: string, values?: unknown[]): Promise<void>
  query<T = Record<string, unknown>>(sql: string, values?: unknown[]): Promise<T[]>
  close(): Promise<void>
}

export interface OutboxMutationRow {
  seq: number
  atomic_batch_id: string | null
  record_id: string
  record_type: number
  parent_id: string | null
  identity_blind_index: Uint8Array | null
  ciphertext: Uint8Array
  nonce: Uint8Array
  aad_version: number
  base_version: number
  is_deleted: number
  created_at_unix: number
}

export interface EnqueueOutboxItem {
  recordId: string
  recordType: RecordTypeName
  parentId: string
  identityBlindIndex: Uint8Array
  ciphertext: Uint8Array
  nonce: Uint8Array
  aadVersion: number
  baseVersion: bigint
  isDeleted: boolean
}

function recordTypeToInt(rt: RecordTypeName): number {
  if (rt === 'IDENTITY_GROUP') return 1
  if (rt === 'APPLICATION') return 2
  return 3
}

function intToRecordType(val: number): RecordTypeName {
  if (val === 1) return 'IDENTITY_GROUP'
  if (val === 2) return 'APPLICATION'
  return 'CHANGE_HISTORY'
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = ''
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0')
  }
  return out
}

export function hexToBytes(hex: string): Uint8Array {
  if (!hex) return new Uint8Array(0)
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!)
  }
  return btoa(binary)
}

function base64ToBytes(raw: unknown): Uint8Array {
  if (!raw) return new Uint8Array(0)
  if (raw instanceof Uint8Array) return raw
  if (typeof raw === 'string') {
    const binary = atob(raw)
    const out = new Uint8Array(binary.length)
    for (let i = 0; i < binary.length; i++) {
      out[i] = binary.charCodeAt(i)
    }
    return out
  }
  return new Uint8Array(0)
}

export async function createCapacitorSqliteExecutor(dbName = 'vault_local'): Promise<SqliteExecutor> {
  const sqlite = new SQLiteConnection(CapacitorSQLite)
  let db: SQLiteDBConnection
  const ret = await sqlite.checkConnectionsConsistency()
  const isConn = (await sqlite.isConnection(dbName, false)).result
  if (ret.result && isConn) {
    db = await sqlite.retrieveConnection(dbName, false)
  } else {
    db = await sqlite.createConnection(dbName, false, 'no-encryption', 1, false)
  }
  await db.open()

  return {
    async execute(sql: string) {
      await db.execute(sql)
    },
    async run(sql: string, values: unknown[] = []) {
      await db.run(sql, values)
    },
    async query<T = Record<string, unknown>>(sql: string, values: unknown[] = []) {
      const res = await db.query(sql, values)
      return (res.values ?? []) as T[]
    },
    async close() {
      await db.close()
    },
  }
}

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS local_records (
  id                   TEXT PRIMARY KEY,
  record_type          INTEGER NOT NULL,
  parent_id            TEXT NULL,
  identity_blind_index TEXT NULL,
  ciphertext           TEXT NOT NULL,
  nonce                TEXT NOT NULL,
  aad_version          INTEGER NOT NULL,
  version              INTEGER NOT NULL,
  sync_version         INTEGER NOT NULL,
  is_deleted           INTEGER NOT NULL DEFAULT 0,
  deleted_at_unix      INTEGER NULL,
  updated_at_unix      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS outbox_mutations (
  seq                  INTEGER PRIMARY KEY AUTOINCREMENT,
  atomic_batch_id      TEXT NULL,
  record_id            TEXT NOT NULL,
  record_type          INTEGER NOT NULL,
  parent_id            TEXT NULL,
  identity_blind_index TEXT NULL,
  ciphertext           TEXT NOT NULL,
  nonce                TEXT NOT NULL,
  aad_version          INTEGER NOT NULL,
  base_version         INTEGER NOT NULL,
  is_deleted           INTEGER NOT NULL,
  created_at_unix      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_checkpoints (
  scope_key            TEXT PRIMARY KEY,
  last_sync_version    INTEGER NOT NULL DEFAULT 0,
  updated_at_unix      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_subscriptions (
  identity_blind_index_hex TEXT PRIMARY KEY,
  enabled                  INTEGER NOT NULL DEFAULT 1
);
`

export class SqliteStorageAdapter implements StorageAdapter {
  readonly mode = 'capacitor-sqlite' as const
  private executor: SqliteExecutor

  constructor(executor: SqliteExecutor) {
    this.executor = executor
  }

  getThemePreference(): 'light' | 'dark' | null {
    try {
      const value = window.localStorage.getItem(THEME_STORAGE_KEY)
      return value === 'light' || value === 'dark' ? value : null
    } catch {
      return null
    }
  }

  setThemePreference(theme: 'light' | 'dark'): void {
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme)
    } catch {
      // Ignore storage errors.
    }
  }

  async initSchema(): Promise<void> {
    await this.executor.execute(SCHEMA_SQL)
  }

  async loadEncryptedCache(identityBlindIndex?: Uint8Array): Promise<EncryptedRecordEnvelope[]> {
    let rows: Array<Record<string, unknown>>
    if (identityBlindIndex && identityBlindIndex.byteLength === 32) {
      const idxHex = bytesToHex(identityBlindIndex)
      rows = await this.executor.query(
        `SELECT * FROM local_records WHERE identity_blind_index = ? OR record_type = 1 ORDER BY sync_version ASC`,
        [idxHex],
      )
    } else {
      rows = await this.executor.query(`SELECT * FROM local_records ORDER BY sync_version ASC`)
    }

    return rows.map((r) => ({
      id: String(r.id),
      recordType: intToRecordType(Number(r.record_type)),
      parentId: r.parent_id ? String(r.parent_id) : '',
      identityBlindIndex: r.identity_blind_index ? hexToBytes(String(r.identity_blind_index)) : new Uint8Array(0),
      ciphertext: base64ToBytes(r.ciphertext),
      nonce: base64ToBytes(r.nonce),
      aadVersion: Number(r.aad_version || 1),
      version: BigInt(Number(r.version || 0)),
      syncVersion: BigInt(Number(r.sync_version || 0)),
      isDeleted: Number(r.is_deleted) === 1,
      deletedAtUnix: BigInt(Number(r.deleted_at_unix || 0)),
      createdAtUnix: BigInt(Number(r.updated_at_unix || 0)),
      updatedAtUnix: BigInt(Number(r.updated_at_unix || 0)),
    }))
  }

  async saveEncryptedRecords(records: EncryptedRecordEnvelope[]): Promise<void> {
    for (const r of records) {
      await this.executor.run(
        `INSERT INTO local_records (
          id, record_type, parent_id, identity_blind_index, ciphertext, nonce,
          aad_version, version, sync_version, is_deleted, deleted_at_unix, updated_at_unix
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          record_type = excluded.record_type,
          parent_id = excluded.parent_id,
          identity_blind_index = excluded.identity_blind_index,
          ciphertext = excluded.ciphertext,
          nonce = excluded.nonce,
          aad_version = excluded.aad_version,
          version = excluded.version,
          sync_version = excluded.sync_version,
          is_deleted = excluded.is_deleted,
          deleted_at_unix = excluded.deleted_at_unix,
          updated_at_unix = excluded.updated_at_unix`,
        [
          r.id,
          recordTypeToInt(r.recordType),
          r.parentId || null,
          r.identityBlindIndex.byteLength === 32 ? bytesToHex(r.identityBlindIndex) : null,
          bytesToBase64(r.ciphertext),
          bytesToBase64(r.nonce),
          r.aadVersion,
          Number(r.version),
          Number(r.syncVersion),
          r.isDeleted ? 1 : 0,
          r.isDeleted ? Number(r.deletedAtUnix || BigInt(Math.floor(Date.now() / 1000))) : null,
          Number(r.updatedAtUnix || BigInt(Math.floor(Date.now() / 1000))),
        ],
      )
    }
  }

  async enqueueOutbox(items: EnqueueOutboxItem[], atomicBatchId: string | null = null): Promise<void> {
    const nowUnix = Math.floor(Date.now() / 1000)
    for (const item of items) {
      await this.executor.run(
        `INSERT INTO outbox_mutations (
          atomic_batch_id, record_id, record_type, parent_id, identity_blind_index,
          ciphertext, nonce, aad_version, base_version, is_deleted, created_at_unix
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          atomicBatchId,
          item.recordId,
          recordTypeToInt(item.recordType),
          item.parentId || null,
          item.identityBlindIndex.byteLength === 32 ? bytesToHex(item.identityBlindIndex) : null,
          bytesToBase64(item.ciphertext),
          bytesToBase64(item.nonce),
          item.aadVersion,
          Number(item.baseVersion),
          item.isDeleted ? 1 : 0,
          nowUnix,
        ],
      )
    }
  }

  async getPendingOutbox(): Promise<OutboxMutationRow[]> {
    const rows = await this.executor.query<Record<string, unknown>>(
      `SELECT * FROM outbox_mutations ORDER BY seq ASC`,
    )
    return rows.map((r) => ({
      seq: Number(r.seq),
      atomic_batch_id: r.atomic_batch_id ? String(r.atomic_batch_id) : null,
      record_id: String(r.record_id),
      record_type: Number(r.record_type),
      parent_id: r.parent_id ? String(r.parent_id) : null,
      identity_blind_index: r.identity_blind_index ? hexToBytes(String(r.identity_blind_index)) : null,
      ciphertext: base64ToBytes(r.ciphertext),
      nonce: base64ToBytes(r.nonce),
      aad_version: Number(r.aad_version || 1),
      base_version: Number(r.base_version || 0),
      is_deleted: Number(r.is_deleted),
      created_at_unix: Number(r.created_at_unix || 0),
    }))
  }

  async getPendingOutboxCount(): Promise<number> {
    const rows = await this.executor.query<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM outbox_mutations`)
    return Number(rows[0]?.cnt ?? 0)
  }

  async removeOutboxSeqs(seqs: number[]): Promise<void> {
    for (const seq of seqs) {
      await this.executor.run(`DELETE FROM outbox_mutations WHERE seq = ?`, [seq])
    }
  }

  async getSyncCursor(scopeKey = 'global'): Promise<bigint> {
    const rows = await this.executor.query<{ last_sync_version: number }>(
      `SELECT last_sync_version FROM sync_checkpoints WHERE scope_key = ?`,
      [scopeKey],
    )
    return BigInt(Number(rows[0]?.last_sync_version ?? 0))
  }

  async setSyncCursor(syncVersion: bigint, scopeKey = 'global'): Promise<void> {
    const nowUnix = Math.floor(Date.now() / 1000)
    await this.executor.run(
      `INSERT INTO sync_checkpoints (scope_key, last_sync_version, updated_at_unix)
       VALUES (?, ?, ?)
       ON CONFLICT(scope_key) DO UPDATE SET
         last_sync_version = excluded.last_sync_version,
         updated_at_unix = excluded.updated_at_unix`,
      [scopeKey, Number(syncVersion), nowUnix],
    )
  }

  async getDisabledBlindIndexes(): Promise<Set<string>> {
    const rows = await this.executor.query<{ identity_blind_index_hex: string }>(
      `SELECT identity_blind_index_hex FROM sync_subscriptions WHERE enabled = 0`,
    )
    return new Set(rows.map((r) => r.identity_blind_index_hex))
  }

  async setGroupSyncEnabled(blindIndexHex: string, enabled: boolean): Promise<void> {
    await this.executor.run(
      `INSERT INTO sync_subscriptions (identity_blind_index_hex, enabled)
       VALUES (?, ?)
       ON CONFLICT(identity_blind_index_hex) DO UPDATE SET enabled = excluded.enabled`,
      [blindIndexHex, enabled ? 1 : 0],
    )
  }

  async pruneOrphansAfterReset(serverActiveIds: Set<string>): Promise<void> {
    const pending = await this.getPendingOutbox()
    const protectedIds = new Set(pending.map((p) => p.record_id))
    const allLocal = await this.executor.query<{ id: string }>(`SELECT id FROM local_records`)
    for (const row of allLocal) {
      if (!serverActiveIds.has(row.id) && !protectedIds.has(row.id)) {
        await this.executor.run(`DELETE FROM local_records WHERE id = ?`, [row.id])
      }
    }
  }

  async clearAllLocal(): Promise<void> {
    await this.executor.run(`DELETE FROM local_records`)
    await this.executor.run(`DELETE FROM outbox_mutations`)
    await this.executor.run(`DELETE FROM sync_checkpoints`)
    await this.executor.run(`DELETE FROM sync_subscriptions`)
  }
}
