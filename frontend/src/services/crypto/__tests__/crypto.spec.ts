import { describe, expect, it } from 'vitest'
import {
  bytesToBase64Url,
  generateRecoveryKey,
  normalizeIdentity,
  parseRecoveryKey,
  randomBytes,
  uuidToRawBytes,
  zeroBytes,
} from '../encoding'
import {
  argon2idDerive,
  HKDF_INFO_BLIND_INDEX,
  HKDF_INFO_PRF_AUTH,
  HKDF_INFO_PRF_KEK,
  HKDF_INFO_RECORD_ENC,
  HKDF_INFO_SERVER_AUTH,
  hkdfSha256,
  packWrappedKey,
  unpackWrappedKey,
} from '../primitives'
import { computeIdentityBlindIndex, decryptRecord, deriveVaultSubkeys, encryptRecord } from '../recordCrypto'
import { CryptoIntegrityError, type ApplicationPayload, type IdentityGroupPayload } from '../types'
import {
  createWebRamCryptoProvider,
  derivePrfSubkeys,
  deriveServerPinKeys,
  unwrapMasterKeyFromServerPin,
  unwrapMasterKeyWithPrf,
  wrapMasterKeyForServerPin,
  wrapMasterKeyWithPrf,
} from '../webRamProvider'

const TEST_VAULT_ID = '01950f3c-4e1a-7b88-9c10-2a44f1234567'
const TEST_GROUP_ID = '01950f3c-4e1a-7b88-9c10-2a44f1234568'
const TEST_APP_ID = '01950f3c-4e1a-7b88-9c10-2a44f1234569'

function hex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

describe('Vault Client Crypto Engine (Model A)', () => {
  it('generates and parses 256-bit RFC 4648 Base32 Recovery Key', () => {
    const { raw, formatted } = generateRecoveryKey()
    expect(raw.byteLength).toBe(32)
    expect(formatted.replace(/-/g, '').length).toBe(52)

    // Case-insensitive and whitespace-tolerant round-trip
    const parsed = parseRecoveryKey(` ${formatted.toLowerCase()} `)
    expect(hex(parsed)).toBe(hex(raw))

    expect(() => parseRecoveryKey('TOO-SHORT')).toThrow(CryptoIntegrityError)
    expect(() => parseRecoveryKey('A'.repeat(51) + '1')).toThrow(CryptoIntegrityError)
  })

  it('converts canonical UUID to exact 16 raw bytes and rejects malformed input', () => {
    const raw = uuidToRawBytes(TEST_VAULT_ID)
    expect(raw.byteLength).toBe(16)
    expect(hex(raw)).toBe('01950f3c4e1a7b889c102a44f1234567')
    expect(() => uuidToRawBytes('not-a-uuid')).toThrow(CryptoIntegrityError)
  })

  it('produces deterministic Argon2id output and domain-separated HKDF subkeys', async () => {
    const salt = randomBytes(16)
    const params = { memoryKiB: 16384, iterations: 2, parallelism: 1, hashLength: 32 }
    const d1 = await argon2idDerive('vault-secret-vector', salt, params)
    const d2 = await argon2idDerive('vault-secret-vector', salt, params)
    const d3 = await argon2idDerive('vault-secret-other', salt, params)

    expect(d1.byteLength).toBe(32)
    expect(hex(d1)).toBe(hex(d2))
    expect(hex(d1)).not.toBe(hex(d3))

    const mk = randomBytes(32)
    const rawVaultSalt = uuidToRawBytes(TEST_VAULT_ID)
    const [kEnc, kIdx, authKey, kekPrf, prfAuth] = await Promise.all([
      hkdfSha256(mk, rawVaultSalt, HKDF_INFO_RECORD_ENC, 32),
      hkdfSha256(mk, rawVaultSalt, HKDF_INFO_BLIND_INDEX, 32),
      hkdfSha256(mk, rawVaultSalt, HKDF_INFO_SERVER_AUTH, 32),
      hkdfSha256(mk, rawVaultSalt, HKDF_INFO_PRF_KEK, 32),
      hkdfSha256(mk, rawVaultSalt, HKDF_INFO_PRF_AUTH, 32),
    ])

    const unique = new Set([kEnc, kIdx, authKey, kekPrf, prfAuth].map(hex))
    expect(unique.size).toBe(5)
  })

  it('normalizes identity identically before computing HMAC-SHA256 blind index', async () => {
    const mk = randomBytes(32)
    const { kIdx } = await deriveVaultSubkeys(mk, TEST_VAULT_ID)

    expect(normalizeIdentity('  Test@Mail.COM ')).toBe('test@mail.com')
    const b1 = await computeIdentityBlindIndex(kIdx, '  Test@Mail.COM ')
    const b2 = await computeIdentityBlindIndex(kIdx, 'test@mail.com')
    const b3 = await computeIdentityBlindIndex(kIdx, 'other@mail.com')

    expect(b1.byteLength).toBe(32)
    expect(hex(b1)).toBe(hex(b2))
    expect(hex(b1)).not.toBe(hex(b3))
  })

  it('encrypts/decrypts records, enforces canonical AAD & parent_id, and generates unique nonces', async () => {
    const mk = randomBytes(32)
    const { kEnc, kIdx } = await deriveVaultSubkeys(mk, TEST_VAULT_ID)

    const groupPayload: IdentityGroupPayload = {
      identity: 'test@mail.com',
      sort_order: 'a0',
      is_deleted: false,
    }
    const encGroup = await encryptRecord({
      id: TEST_GROUP_ID,
      recordType: 'IDENTITY_GROUP',
      identityForBlindIndex: groupPayload.identity,
      payload: groupPayload,
      kEnc,
      kIdx,
    })

    const decGroup = await decryptRecord<IdentityGroupPayload>(encGroup, kEnc)
    expect(decGroup).toEqual(groupPayload)
    expect(encGroup.identityBlindIndex.byteLength).toBe(32)

    const appPayload: ApplicationPayload = {
      parent_id: TEST_GROUP_ID,
      app_name: 'Gmail',
      password: 'k9!mP#4vQz2x',
      pins: [{ id: 'pin-1', label: 'PIN Gmail', value: '123456' }],
      sort_order: 'a0',
      is_deleted: false,
    }
    const encApp = await encryptRecord({
      id: TEST_APP_ID,
      recordType: 'APPLICATION',
      parentId: TEST_GROUP_ID,
      identityForBlindIndex: 'test@mail.com',
      payload: appPayload,
      kEnc,
      kIdx,
    })

    const decApp = await decryptRecord<ApplicationPayload>(encApp, kEnc)
    expect(decApp).toEqual(appPayload)

    // Tamper AAD: flip is_deleted flag
    await expect(decryptRecord({ ...encApp, isDeleted: true }, kEnc)).rejects.toThrow(CryptoIntegrityError)
    // Tamper AAD: alter recordType
    await expect(decryptRecord({ ...encApp, recordType: 'IDENTITY_GROUP' }, kEnc)).rejects.toThrow(CryptoIntegrityError)
    // Tamper AAD: alter id
    await expect(decryptRecord({ ...encApp, id: TEST_GROUP_ID }, kEnc)).rejects.toThrow(CryptoIntegrityError)
    // Tamper AAD: alter aadVersion
    await expect(decryptRecord({ ...encApp, aadVersion: 2 }, kEnc)).rejects.toThrow(CryptoIntegrityError)
    // Tamper envelope parent_id mismatch
    await expect(decryptRecord({ ...encApp, parentId: TEST_VAULT_ID }, kEnc)).rejects.toThrow(CryptoIntegrityError)

    // 100-iteration nonce uniqueness
    const nonces = new Set<string>()
    for (let i = 0; i < 100; i++) {
      const out = await encryptRecord({
        id: TEST_APP_ID,
        recordType: 'APPLICATION',
        parentId: TEST_GROUP_ID,
        identityForBlindIndex: 'test@mail.com',
        payload: appPayload,
        kEnc,
        kIdx,
      })
      nonces.add(hex(out.nonce))
    }
    expect(nonces.size).toBe(100)
  })

  it('wraps and unwraps MK with WebAuthn PRF subkeys and enforces credential AAD', async () => {
    const mk = randomBytes(32)
    const prfOutput = randomBytes(32)
    const prfSalt = randomBytes(32)
    const credId = randomBytes(24)
    const otherCredId = randomBytes(24)

    const { kekPrf, prfAuthKey } = await derivePrfSubkeys(prfOutput, prfSalt)
    expect(hex(kekPrf)).not.toBe(hex(prfAuthKey))

    const wrapped = await wrapMasterKeyWithPrf(mk, kekPrf, TEST_VAULT_ID, credId)
    expect(wrapped.byteLength).toBe(12 + 32 + 16)

    const unwrapped = await unwrapMasterKeyWithPrf(wrapped, kekPrf, TEST_VAULT_ID, credId)
    expect(hex(unwrapped)).toBe(hex(mk))

    // Wrong credential ID AAD must fail
    await expect(unwrapMasterKeyWithPrf(wrapped, kekPrf, TEST_VAULT_ID, otherCredId)).rejects.toThrow(
      CryptoIntegrityError,
    )

    // Pack/unpack helper sanity
    const { nonce, ciphertext } = unpackWrappedKey(wrapped)
    expect(hex(packWrappedKey(nonce, ciphertext))).toBe(hex(wrapped))
    expect(bytesToBase64Url(credId).length).toBeGreaterThan(0)
  })

  it('manages recovery key and RAM-only 6-digit PIN wrapper and wipes on wipeAll()', async () => {
    const provider = createWebRamCryptoProvider()
    const { formatted } = generateRecoveryKey()
    const salt = randomBytes(16)
    const mk = randomBytes(32)

    const kek = await provider.deriveRecoveryKeyKEK(formatted, salt, {
      algorithm: 'argon2id',
      memoryKiB: 16384,
      iterations: 2,
      parallelism: 1,
    })
    const authKey = await provider.deriveAuthKey(kek, salt)
    expect(authKey.byteLength).toBe(32)

    const wrappedMk = await provider.wrapMasterKeyWithRecoveryKey(mk, kek, TEST_VAULT_ID)
    const unwrappedMk = await provider.unwrapMasterKeyWithRecoveryKey(wrappedMk, kek, TEST_VAULT_ID)
    expect(hex(unwrappedMk)).toBe(hex(mk))

    // RAM-only PIN wrap/unlock
    expect(provider.hasActivePinWrapper()).toBe(false)
    await provider.lockSessionWithPin('123456', mk, TEST_VAULT_ID)
    expect(provider.hasActivePinWrapper()).toBe(true)

    const pinUnlocked = await provider.unlockSessionWithPin('123456', TEST_VAULT_ID)
    expect(hex(pinUnlocked)).toBe(hex(mk))

    await expect(provider.unlockSessionWithPin('654321', TEST_VAULT_ID)).rejects.toThrow(CryptoIntegrityError)

    provider.wipeAll()
    expect(provider.hasActivePinWrapper()).toBe(false)
    await expect(provider.unlockSessionWithPin('123456', TEST_VAULT_ID)).rejects.toThrow(CryptoIntegrityError)

    // Confirm zeroBytes clears Uint8Array buffers in place
    zeroBytes(kek, authKey, unwrappedMk, pinUnlocked)
    expect(kek.every((b) => b === 0)).toBe(true)
    expect(authKey.every((b) => b === 0)).toBe(true)
  })

  it('derives server-enforced PIN keys and wraps/unwraps MK with canonical AAD', async () => {
    const mk = randomBytes(32)
    const pinSalt = randomBytes(16)
    const params = { algorithm: 'argon2id' as const, memoryKiB: 16384, iterations: 2, parallelism: 1 }

    const { kekPin, pinAuthKey } = await deriveServerPinKeys('654321', pinSalt, params)
    expect(kekPin.byteLength).toBe(32)
    expect(pinAuthKey.byteLength).toBe(32)
    expect(hex(kekPin)).not.toBe(hex(pinAuthKey))

    const wrapped = await wrapMasterKeyForServerPin(mk, kekPin, TEST_VAULT_ID)
    const unwrapped = await unwrapMasterKeyFromServerPin(wrapped, kekPin, TEST_VAULT_ID)
    expect(hex(unwrapped)).toBe(hex(mk))

    // Wrong vaultId AAD must reject
    await expect(unwrapMasterKeyFromServerPin(wrapped, kekPin, TEST_GROUP_ID)).rejects.toThrow(CryptoIntegrityError)

    zeroBytes(kekPin, pinAuthKey, unwrapped)
  })
})
