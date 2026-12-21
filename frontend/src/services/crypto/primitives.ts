import { argon2id } from 'hash-wasm'
import { bytesToBase64Url, randomBytes, toArrayBuffer, utf8Encode } from './encoding'
import { CryptoIntegrityError, type RecordTypeName } from './types'

export const HKDF_INFO_SERVER_AUTH = 'vault-server-auth-v1'
export const HKDF_INFO_RECORD_ENC = 'vault-record-aes256gcm-v1'
export const HKDF_INFO_BLIND_INDEX = 'vault-blind-index-hmac-v1'
export const HKDF_INFO_PRF_KEK = 'vault-webauthn-prf-kek-v1'
export const HKDF_INFO_PRF_AUTH = 'vault-webauthn-prf-auth-v1'
export const HKDF_INFO_PIN_AUTH = 'vault-pin-auth-v1'

export interface Argon2Params {
  memoryKiB: number
  iterations: number
  parallelism: number
  hashLength?: number
}

export async function argon2idDerive(
  secret: Uint8Array | string,
  salt: Uint8Array,
  params: Argon2Params,
): Promise<Uint8Array> {
  const result = await argon2id({
    password: secret,
    salt,
    parallelism: params.parallelism,
    iterations: params.iterations,
    memorySize: params.memoryKiB,
    hashLength: params.hashLength ?? 32,
    outputType: 'binary',
  })
  return new Uint8Array(result)
}

export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: string,
  lengthBytes = 32,
): Promise<Uint8Array> {
  const baseKey = await crypto.subtle.importKey('raw', toArrayBuffer(ikm), 'HKDF', false, ['deriveBits'])
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toArrayBuffer(salt),
      info: toArrayBuffer(utf8Encode(info)),
    },
    baseKey,
    lengthBytes * 8,
  )
  return new Uint8Array(bits)
}

export async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(key),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, toArrayBuffer(data))
  return new Uint8Array(sig)
}

export async function aesGcmEncrypt(
  key: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<{ nonce: Uint8Array; ciphertext: Uint8Array }> {
  if (key.byteLength !== 32) {
    throw new CryptoIntegrityError(`AES-256-GCM requires 32-byte key, got ${key.byteLength}`)
  }
  const nonce = randomBytes(12)
  const cryptoKey = await crypto.subtle.importKey('raw', toArrayBuffer(key), 'AES-GCM', false, ['encrypt'])
  const encrypted = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(nonce),
      additionalData: toArrayBuffer(aad),
      tagLength: 128,
    },
    cryptoKey,
    toArrayBuffer(plaintext),
  )
  return { nonce, ciphertext: new Uint8Array(encrypted) }
}

export async function aesGcmDecrypt(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  if (key.byteLength !== 32) {
    throw new CryptoIntegrityError(`AES-256-GCM requires 32-byte key, got ${key.byteLength}`)
  }
  if (nonce.byteLength !== 12) {
    throw new CryptoIntegrityError(`AES-256-GCM requires 12-byte nonce, got ${nonce.byteLength}`)
  }
  const cryptoKey = await crypto.subtle.importKey('raw', toArrayBuffer(key), 'AES-GCM', false, ['decrypt'])
  try {
    const decrypted = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(nonce),
        additionalData: toArrayBuffer(aad),
        tagLength: 128,
      },
      cryptoKey,
      toArrayBuffer(ciphertext),
    )
    return new Uint8Array(decrypted)
  } catch {
    throw new CryptoIntegrityError('AES-256-GCM authentication failed (wrong key or tampered data/AAD)')
  }
}

export function packWrappedKey(nonce: Uint8Array, ciphertext: Uint8Array): Uint8Array {
  if (nonce.byteLength !== 12) {
    throw new CryptoIntegrityError(`Wrapped key nonce must be 12 bytes, got ${nonce.byteLength}`)
  }
  const packed = new Uint8Array(12 + ciphertext.byteLength)
  packed.set(nonce, 0)
  packed.set(ciphertext, 12)
  return packed
}

export function unpackWrappedKey(packed: Uint8Array): { nonce: Uint8Array; ciphertext: Uint8Array } {
  if (packed.byteLength < 28) {
    throw new CryptoIntegrityError(`Wrapped key must be at least 28 bytes (nonce + tag), got ${packed.byteLength}`)
  }
  return {
    nonce: packed.slice(0, 12),
    ciphertext: packed.slice(12),
  }
}

export function buildMetaRecoveryAad(vaultId: string): Uint8Array {
  return utf8Encode(`v1:meta:${vaultId}:mk_recovery`)
}

export function buildPrfAad(vaultId: string, credentialId: Uint8Array): Uint8Array {
  return utf8Encode(`v1:prf:${vaultId}:${bytesToBase64Url(credentialId)}`)
}

export function buildRamPinAad(vaultId: string): Uint8Array {
  return utf8Encode(`v1:ram_pin:${vaultId}`)
}

export function buildServerPinAad(vaultId: string): Uint8Array {
  return utf8Encode(`v1:pin:${vaultId}`)
}

export function buildRecordAad(
  recordType: RecordTypeName,
  id: string,
  aadVersion: number,
  isDeleted: boolean,
): Uint8Array {
  const status = isDeleted ? 'deleted' : 'active'
  return utf8Encode(`v1:${recordType}:${id}:${aadVersion}:${status}`)
}
