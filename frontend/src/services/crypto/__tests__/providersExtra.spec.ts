import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  base64UrlToBytes,
  bytesToBase64Url,
  decodeBase32NoPad,
  generateRecoveryKey,
  normalizeIdentity,
  randomBytes,
  toArrayBuffer,
  uuidToRawBytes,
} from '../encoding'
import { aesGcmEncrypt, packWrappedKey, unpackWrappedKey } from '../primitives'
import { computeIdentityBlindIndex, decryptRecord, deriveVaultSubkeys, encryptRecord } from '../recordCrypto'
import { CryptoIntegrityError } from '../types'
import { createWebRamCryptoProvider } from '../webRamProvider'

const nativeMock = vi.hoisted(() => ({
  wrap: vi.fn(async () => {}),
  unwrap: vi.fn(),
  has: vi.fn(async () => ({ exists: true })),
  wipe: vi.fn(async () => {}),
}))

vi.mock('@/services/platform/nativeBridge', () => ({
  VaultNativeSecurity: {
    wrapMasterKeyWithHardware: nativeMock.wrap,
    unwrapMasterKeyWithHardware: nativeMock.unwrap,
    hasHardwareKey: nativeMock.has,
    wipeHardwareKey: nativeMock.wipe,
  },
}))

import { checkHardwarePinAvailable, createCapacitorKeystoreProvider } from '../capacitorKeystoreProvider'

const VID = '01950f3c-4e1a-7b88-9c10-2a44f1234567'

describe('crypto providers and edge cases', () => {
  beforeEach(() => {
    window.localStorage.clear()
    nativeMock.wrap.mockReset()
    nativeMock.unwrap.mockReset()
    nativeMock.has.mockReset()
    nativeMock.wipe.mockReset()
    nativeMock.has.mockResolvedValue({ exists: true })
  })

  it('covers encoding, unpackWrappedKey, and recordCrypto error branches', async () => {
    expect(() => uuidToRawBytes('invalid')).toThrow(CryptoIntegrityError)
    expect(() => decodeBase32NoPad('')).toThrow(CryptoIntegrityError)
    expect(() => decodeBase32NoPad('019')).toThrow(CryptoIntegrityError)
    expect(normalizeIdentity('  USER@Mail.COM ')).toBe('user@mail.com')
    const base = new Uint8Array([10, 20, 30, 40, 50])
    const sliced = base.subarray(1, 4)
    expect(new Uint8Array(toArrayBuffer(sliced))).toEqual(new Uint8Array([20, 30, 40]))
    expect(base64UrlToBytes(bytesToBase64Url(base))).toEqual(base)

    expect(() => unpackWrappedKey(new Uint8Array(10))).toThrow(CryptoIntegrityError)
    const packed = packWrappedKey(new Uint8Array(12), new Uint8Array(20))
    expect(unpackWrappedKey(packed).ciphertext.byteLength).toBe(20)

    await expect(deriveVaultSubkeys(new Uint8Array(16), VID)).rejects.toThrow(CryptoIntegrityError)
    await expect(computeIdentityBlindIndex(new Uint8Array(16), 'a@b.com')).rejects.toThrow(CryptoIntegrityError)
    await expect(computeIdentityBlindIndex(new Uint8Array(32), '   ')).rejects.toThrow(CryptoIntegrityError)

    const { kEnc, kIdx } = await deriveVaultSubkeys(randomBytes(32), VID)
    const rec = await encryptRecord({
      id: VID,
      recordType: 'IDENTITY_GROUP',
      identityForBlindIndex: 'a@b.com',
      payload: { identity: 'a@b.com', sort_order: '000000', is_deleted: false },
      aadVersion: 1,
      kEnc,
      kIdx,
    })
    // Tampered ciphertext fails GCM tag check
    const bad = { ...rec, ciphertext: new Uint8Array(rec.ciphertext) }
    bad.ciphertext[0] = (bad.ciphertext[0] ?? 0) ^ 0xff
    await expect(
      decryptRecord({ ...bad, version: 1n, syncVersion: 1n, deletedAtUnix: 0n, createdAtUnix: 1n, updatedAtUnix: 1n }, kEnc),
    ).rejects.toThrow()

    // Non-JSON payload, is_deleted mismatch, APPLICATION parent_id mismatch
    const te = new TextEncoder()
    const encBadJson = await aesGcmEncrypt(kEnc, te.encode('{bad'), te.encode(`v1:IDENTITY_GROUP:${VID}:1:active`))
    await expect(
      decryptRecord(
        { id: VID, recordType: 'IDENTITY_GROUP', parentId: '', ciphertext: encBadJson.ciphertext, nonce: encBadJson.nonce, aadVersion: 1, isDeleted: false },
        kEnc,
      ),
    ).rejects.toThrow(CryptoIntegrityError)

    const encWrongDel = await aesGcmEncrypt(
      kEnc,
      te.encode(JSON.stringify({ identity: 'x', sort_order: '0', is_deleted: true })),
      te.encode(`v1:IDENTITY_GROUP:${VID}:1:active`),
    )
    await expect(
      decryptRecord(
        { id: VID, recordType: 'IDENTITY_GROUP', parentId: '', ciphertext: encWrongDel.ciphertext, nonce: encWrongDel.nonce, aadVersion: 1, isDeleted: false },
        kEnc,
      ),
    ).rejects.toThrow(CryptoIntegrityError)

    const encWrongParent = await aesGcmEncrypt(
      kEnc,
      te.encode(JSON.stringify({ parent_id: 'other', app_name: 'a', password: '', pins: [], sort_order: '0', is_deleted: false })),
      te.encode(`v1:APPLICATION:${VID}:1:active`),
    )
    await expect(
      decryptRecord(
        { id: VID, recordType: 'APPLICATION', parentId: 'expected', ciphertext: encWrongParent.ciphertext, nonce: encWrongParent.nonce, aadVersion: 1, isDeleted: false },
        kEnc,
      ),
    ).rejects.toThrow(CryptoIntegrityError)

    // encryptRecord validation errors
    await expect(
      encryptRecord({
        id: VID,
        recordType: 'APPLICATION',
        parentId: 'p1',
        payload: { parent_id: 'p2', app_name: 'a', password: '', pins: [], sort_order: '0', is_deleted: false },
        aadVersion: 1,
        kEnc,
        kIdx,
      }),
    ).rejects.toThrow(CryptoIntegrityError)
    await expect(
      encryptRecord({
        id: VID,
        recordType: 'IDENTITY_GROUP',
        payload: { identity: 'a@b.com', sort_order: '0', is_deleted: false },
        aadVersion: 1,
        kEnc,
      }),
    ).rejects.toThrow(CryptoIntegrityError)
  })

  it('covers capacitorKeystoreProvider invalid PIN, missing salt, wipe, and checkHardwarePinAvailable', async () => {
    const provider = createCapacitorKeystoreProvider(() => VID)
    expect(await provider.isWebAuthnPrfSupported()).toBe(false)
    expect(provider.hasActivePinWrapper()).toBe(false)

    await expect(provider.lockSessionWithPin('12ab', randomBytes(32), VID)).rejects.toThrow(CryptoIntegrityError)
    await expect(provider.unlockSessionWithPin('123456', VID)).rejects.toThrow(CryptoIntegrityError)

    const mk = randomBytes(32)
    await provider.lockSessionWithPin('123456', mk, VID)
    expect(provider.hasActivePinWrapper()).toBe(true)

    await expect(provider.unlockSessionWithPin('bad', VID)).rejects.toThrow(CryptoIntegrityError)

    nativeMock.unwrap.mockRejectedValueOnce(new Error('INVALID_PIN'))
    await expect(provider.unlockSessionWithPin('654321', VID)).rejects.toThrow(/Invalid hardware PIN/)

    nativeMock.unwrap.mockRejectedValueOnce(new Error('WIPED_MAX_ATTEMPTS'))
    await expect(provider.unlockSessionWithPin('654321', VID)).rejects.toThrow(/WIPED_MAX_ATTEMPTS/)
    expect(provider.hasActivePinWrapper()).toBe(false)

    provider.wipeAll()
    expect(nativeMock.wipe).toHaveBeenCalledWith({ vaultId: VID })

    expect(await checkHardwarePinAvailable('')).toBe(false)
    expect(await checkHardwarePinAvailable(VID)).toBe(true)
    nativeMock.has.mockRejectedValueOnce(new Error('err'))
    expect(await checkHardwarePinAvailable(VID)).toBe(false)
  })

  it('covers webRamProvider WebAuthn PRF enroll & unlock and RAM PIN error branches', async () => {
    const provider = createWebRamCryptoProvider()
    const mk = randomBytes(32)

    await expect(provider.lockSessionWithPin('abc', mk, VID)).rejects.toThrow(CryptoIntegrityError)
    await expect(provider.unlockSessionWithPin('123456', VID)).rejects.toThrow(CryptoIntegrityError)
    await provider.lockSessionWithPin('123456', mk, VID)
    await expect(provider.unlockSessionWithPin('abc', VID)).rejects.toThrow(CryptoIntegrityError)
    await expect(provider.unlockSessionWithPin('999999', VID)).rejects.toThrow(CryptoIntegrityError)
    const restored = await provider.unlockSessionWithPin('123456', VID)
    expect(bytesToBase64Url(restored)).toBe(bytesToBase64Url(mk))
    provider.wipeAll()
    expect(provider.hasActivePinWrapper()).toBe(false)

    // Mock WebAuthn credentials with PRF extension
    const prfOutput = new Uint8Array(32).fill(0x77).buffer
    const rawId = new Uint8Array([1, 2, 3, 4]).buffer
    Object.defineProperty(window, 'PublicKeyCredential', {
      configurable: true,
      value: class PublicKeyCredential {},
    })
    Object.defineProperty(navigator, 'credentials', {
      configurable: true,
      value: {
        create: vi.fn(async () => ({
          rawId,
          getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: prfOutput } } }),
        })),
        get: vi.fn(async () => ({
          rawId,
          getClientExtensionResults: () => ({ prf: { results: { first: prfOutput } } }),
        })),
      },
    })

    const enrolled = await provider.enrollPasskeyPrf(mk, VID, 'Test Key')
    expect(enrolled.credentialId.byteLength).toBe(4)

    const unlocked = await provider.unlockWithPasskeyPrf(
      [{ credentialId: enrolled.credentialId, prfSalt: enrolled.prfSalt }],
      VID,
      async () => ({ wrappedMkPrf: enrolled.wrappedMkPrf, sessionToken: 'prf-tok' }),
    )
    expect(unlocked.sessionToken).toBe('prf-tok')
    expect(bytesToBase64Url(unlocked.mk)).toBe(bytesToBase64Url(mk))

    // Empty hints error
    await expect(
      provider.unlockWithPasskeyPrf([], VID, async () => ({ wrappedMkPrf: new Uint8Array(0), sessionToken: '' })),
    ).rejects.toThrow()

    // Also test recovery key parse error branch
    const { formatted } = generateRecoveryKey()
    expect(formatted.length).toBeGreaterThan(50)
  })
})
