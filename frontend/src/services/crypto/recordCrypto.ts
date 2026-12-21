import { normalizeIdentity, utf8Decode, utf8Encode, uuidToRawBytes } from './encoding'
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  buildRecordAad,
  HKDF_INFO_BLIND_INDEX,
  HKDF_INFO_RECORD_ENC,
  hkdfSha256,
  hmacSha256,
} from './primitives'
import {
  CryptoIntegrityError,
  DEFAULT_AAD_VERSION,
  type ApplicationPayload,
  type EncryptedRecordEnvelope,
  type RecordPayload,
  type RecordTypeName,
} from './types'

export interface VaultSubkeys {
  kEnc: Uint8Array
  kIdx: Uint8Array
}

export async function deriveVaultSubkeys(mk: Uint8Array, vaultId: string): Promise<VaultSubkeys> {
  if (mk.byteLength !== 32) {
    throw new CryptoIntegrityError(`Master key must be 32 bytes, got ${mk.byteLength}`)
  }
  const salt = uuidToRawBytes(vaultId)
  const [kEnc, kIdx] = await Promise.all([
    hkdfSha256(mk, salt, HKDF_INFO_RECORD_ENC, 32),
    hkdfSha256(mk, salt, HKDF_INFO_BLIND_INDEX, 32),
  ])
  return { kEnc, kIdx }
}

export async function computeIdentityBlindIndex(kIdx: Uint8Array, identity: string): Promise<Uint8Array> {
  if (kIdx.byteLength !== 32) {
    throw new CryptoIntegrityError(`Blind index key must be 32 bytes, got ${kIdx.byteLength}`)
  }
  const normalized = normalizeIdentity(identity)
  if (!normalized) {
    throw new CryptoIntegrityError('Identity cannot be empty when computing blind index')
  }
  return hmacSha256(kIdx, utf8Encode(normalized))
}

export interface EncryptRecordInput {
  id: string
  recordType: RecordTypeName
  parentId?: string
  identityForBlindIndex?: string
  payload: RecordPayload
  aadVersion?: number
  kEnc: Uint8Array
  kIdx?: Uint8Array
}

export interface EncryptedRecordOutput {
  id: string
  recordType: RecordTypeName
  parentId: string
  identityBlindIndex: Uint8Array
  ciphertext: Uint8Array
  nonce: Uint8Array
  aadVersion: number
  isDeleted: boolean
}

export async function encryptRecord(input: EncryptRecordInput): Promise<EncryptedRecordOutput> {
  const aadVersion = input.aadVersion ?? DEFAULT_AAD_VERSION
  const parentId = input.parentId ?? ''
  const isDeleted = Boolean(input.payload.is_deleted)

  if (input.recordType === 'APPLICATION') {
    const appPayload = input.payload as ApplicationPayload
    if (appPayload.parent_id !== parentId) {
      throw new CryptoIntegrityError('Application payload parent_id does not match envelope parentId')
    }
  }

  let identityBlindIndex: Uint8Array = new Uint8Array(0)
  if (input.recordType === 'IDENTITY_GROUP' || input.recordType === 'APPLICATION') {
    if (!input.kIdx || !input.identityForBlindIndex) {
      throw new CryptoIntegrityError(`${input.recordType} requires kIdx and identityForBlindIndex`)
    }
    identityBlindIndex = await computeIdentityBlindIndex(input.kIdx, input.identityForBlindIndex)
  }

  const aad = buildRecordAad(input.recordType, input.id, aadVersion, isDeleted)
  const plaintext = utf8Encode(JSON.stringify(input.payload))
  const { nonce, ciphertext } = await aesGcmEncrypt(input.kEnc, plaintext, aad)

  return {
    id: input.id,
    recordType: input.recordType,
    parentId,
    identityBlindIndex,
    ciphertext,
    nonce,
    aadVersion,
    isDeleted,
  }
}

export async function decryptRecord<T extends RecordPayload = RecordPayload>(
  envelope: Pick<EncryptedRecordEnvelope, 'id' | 'recordType' | 'parentId' | 'ciphertext' | 'nonce' | 'aadVersion' | 'isDeleted'>,
  kEnc: Uint8Array,
): Promise<T> {
  const aad = buildRecordAad(envelope.recordType, envelope.id, envelope.aadVersion, envelope.isDeleted)
  const plaintext = await aesGcmDecrypt(kEnc, envelope.nonce, envelope.ciphertext, aad)

  let parsed: RecordPayload
  try {
    parsed = JSON.parse(utf8Decode(plaintext)) as RecordPayload
  } catch {
    throw new CryptoIntegrityError('Decrypted record payload is not valid UTF-8 JSON')
  }

  if (Boolean(parsed.is_deleted) !== envelope.isDeleted) {
    throw new CryptoIntegrityError('Decrypted payload is_deleted flag does not match record envelope')
  }

  if (envelope.recordType === 'APPLICATION') {
    const appPayload = parsed as ApplicationPayload
    if ((appPayload.parent_id ?? '') !== (envelope.parentId ?? '')) {
      throw new CryptoIntegrityError('Decrypted APPLICATION parent_id does not match record envelope')
    }
  }

  return parsed as T
}
