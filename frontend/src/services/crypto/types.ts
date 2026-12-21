export type RecordTypeName = 'IDENTITY_GROUP' | 'APPLICATION' | 'CHANGE_HISTORY'

export interface KdfParamsConfig {
  algorithm: 'argon2id'
  memoryKiB: number
  iterations: number
  parallelism: number
}

export const RECOVERY_KDF_PARAMS: KdfParamsConfig = {
  algorithm: 'argon2id',
  memoryKiB: 65536,
  iterations: 3,
  parallelism: 1,
}

export const RAM_PIN_KDF_PARAMS: KdfParamsConfig = {
  algorithm: 'argon2id',
  memoryKiB: 16384,
  iterations: 2,
  parallelism: 1,
}

export const DEFAULT_AAD_VERSION = 1

export interface PasskeyHintItem {
  credentialId: Uint8Array
  prfSalt: Uint8Array
}

export interface PasskeyEnrollPayload {
  credentialId: Uint8Array
  prfSalt: Uint8Array
  wrappedMkPrf: Uint8Array
  prfAuthKey: Uint8Array
  label: string
}

export interface IdentityGroupPayload {
  identity: string
  sort_order: string
  is_deleted: boolean
}

export interface PinItem {
  id: string
  label: string
  value: string
}

export interface ApplicationPayload {
  parent_id: string
  app_name: string
  password: string
  pins: PinItem[]
  sort_order: string
  is_deleted: boolean
}

export type HistoryAction = 'ADD' | 'EDIT' | 'DELETE' | 'REORDER' | 'PIN_CHANGE'

export interface ChangeHistoryPayload {
  action: HistoryAction
  title: string
  detail: string
  timestamp_unix: number
  destructive: boolean
  is_deleted: boolean
}

export type RecordPayload = IdentityGroupPayload | ApplicationPayload | ChangeHistoryPayload

export interface EncryptedRecordEnvelope {
  id: string
  recordType: RecordTypeName
  parentId: string
  identityBlindIndex: Uint8Array
  ciphertext: Uint8Array
  nonce: Uint8Array
  aadVersion: number
  version: bigint
  syncVersion: bigint
  isDeleted: boolean
  deletedAtUnix: bigint
  createdAtUnix: bigint
  updatedAtUnix: bigint
}

export interface CryptoKeyProvider {
  deriveRecoveryKeyKEK(recoveryKey: string, salt: Uint8Array, params?: KdfParamsConfig): Promise<Uint8Array>
  deriveAuthKey(kek: Uint8Array, salt: Uint8Array): Promise<Uint8Array>
  wrapMasterKeyWithRecoveryKey(mk: Uint8Array, kek: Uint8Array, vaultId: string): Promise<Uint8Array>
  unwrapMasterKeyWithRecoveryKey(wrappedMk: Uint8Array, kek: Uint8Array, vaultId: string): Promise<Uint8Array>
  isWebAuthnPrfSupported(): Promise<boolean>
  enrollPasskeyPrf(mk: Uint8Array, vaultId: string, label?: string): Promise<PasskeyEnrollPayload>
  unlockWithPasskeyPrf(
    passkeyHints: PasskeyHintItem[],
    vaultId: string,
    exchangeFn: (credentialId: Uint8Array, prfAuthKey: Uint8Array) => Promise<{ wrappedMkPrf: Uint8Array; sessionToken: string }>,
  ): Promise<{ mk: Uint8Array; sessionToken: string }>
  lockSessionWithPin(pin: string, mk: Uint8Array, vaultId: string): Promise<void>
  unlockSessionWithPin(pin: string, vaultId: string): Promise<Uint8Array>
  hasActivePinWrapper(): boolean
  wipeAll(): void
}

export interface StorageAdapter {
  readonly mode: 'web-ram' | 'capacitor-sqlite'
  getThemePreference(): 'light' | 'dark' | null
  setThemePreference(theme: 'light' | 'dark'): void
  loadEncryptedCache?(identityBlindIndex?: Uint8Array): Promise<EncryptedRecordEnvelope[]>
  saveEncryptedRecords?(records: EncryptedRecordEnvelope[]): Promise<void>
  getSyncCursor?(): Promise<bigint>
  setSyncCursor?(syncVersion: bigint): Promise<void>
  clearAllLocal(): Promise<void>
}

export class CryptoIntegrityError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'CryptoIntegrityError'
  }
}
