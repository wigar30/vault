import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ErrorCode } from '@/gen/vault/v1/error_pb'
import { ApiProtoError } from '@/services/api/protoClient'
import {
  createWebRamCryptoProvider,
  deriveServerPinKeys,
  generateRecoveryKey,
  randomBytes,
  RECOVERY_KDF_PARAMS,
  wrapMasterKeyForServerPin,
} from '@/services/crypto'

const apiMocks = vi.hoisted(() => ({
  getMeta: vi.fn(),
  bootstrap: vi.fn(),
  createSession: vi.fn(),
  enrollPasskey: vi.fn(),
  createPrfSession: vi.fn(),
  setPin: vi.fn(),
  createPinSession: vi.fn(),
  logout: vi.fn(async () => ({ revoked: true })),
  pullDelta: vi.fn(async () => ({ records: [], pageCursorSyncVersion: 0n, latestSyncVersion: 0n, hasMore: false })),
  pushMutations: vi.fn(async () => ({ applied: [], conflicts: [], latestSyncVersion: 0n })),
}))

vi.mock('@/services/platform/nativeBridge', () => ({
  isCapacitorNative: () => false,
  triggerLightHaptic: vi.fn(async () => {}),
  getApiBaseUrl: () => '',
  setApiBaseUrl: vi.fn(),
  VaultNativeSecurity: {},
}))

vi.mock('@/services/api/protoClient', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/services/api/protoClient')>()
  return {
    ...actual,
    createProtoClient: () => apiMocks,
  }
})

import { useSessionStore } from '@/stores/session'

const FAST_KDF = { memoryKib: 1024, iterations: 1, parallelism: 1 }

describe('useSessionStore web flows', () => {
  beforeEach(() => {
    Object.values(apiMocks).forEach((fn) => fn.mockReset())
    apiMocks.logout.mockResolvedValue({ revoked: true })
    apiMocks.pullDelta.mockResolvedValue({ records: [], pageCursorSyncVersion: 0n, latestSyncVersion: 0n, hasMore: false })
    apiMocks.pushMutations.mockResolvedValue({ applied: [], conflicts: [], latestSyncVersion: 0n })
    window.localStorage.clear()
    setActivePinia(createPinia())
  })

  it('handles init states (unbootstrapped, bootstrapped w/ & w/o PIN, network error)', async () => {
    const session = useSessionStore()

    apiMocks.getMeta.mockResolvedValueOnce({
      isBootstrapped: false,
      vaultId: '',
      recoverySalt: new Uint8Array(0),
      passkeyHints: [],
      hasPin: false,
      pinSalt: new Uint8Array(0),
      pinMaxAttempts: 5,
      pinRemainingAttempts: 0,
    })
    await session.init()
    expect(session.phase).toBe('bootstrap')

    apiMocks.getMeta.mockResolvedValueOnce({
      isBootstrapped: true,
      vaultId: '01950f3c-4e1a-7b88-9c10-2a44f1234567',
      recoverySalt: new Uint8Array(16).fill(1),
      kdfParams: FAST_KDF,
      passkeyHints: [{ credentialId: new Uint8Array([1]), prfSalt: new Uint8Array(32) }],
      hasPin: true,
      pinSalt: new Uint8Array(16).fill(2),
      pinMaxAttempts: 5,
      pinRemainingAttempts: 4,
    })
    await session.init()
    expect(session.phase).toBe('pin-lock')
    expect(session.pinRemainingAttempts).toBe(4)

    apiMocks.getMeta.mockRejectedValueOnce(new Error('offline'))
    await session.init()
    expect(session.phase).toBe('recovery-unlock')
    expect(session.errorMessage).toBe('offline')
  })

  it(
    'covers bootstrapVault errors, happy path, passkey skip, recovery unlock, PIN set/verify/change/wipe, and logout',
    async () => {
      const session = useSessionStore()
      const { formatted: recoveryKey } = generateRecoveryKey()

      // Bootstrap errors
      apiMocks.bootstrap.mockRejectedValueOnce(
        new ApiProtoError(409, ErrorCode.ALREADY_BOOTSTRAPPED, 'already'),
      )
      expect(await session.bootstrapVault(recoveryKey, 'tok')).toBe(false)
      expect(session.errorMessage).toMatch(/already initialized/i)

      apiMocks.bootstrap.mockRejectedValueOnce(
        new ApiProtoError(401, ErrorCode.UNAUTHORIZED, 'bad'),
      )
      expect(await session.bootstrapVault(recoveryKey, 'tok')).toBe(false)
      expect(session.errorMessage).toMatch(/Invalid bootstrap token/i)

      apiMocks.bootstrap.mockRejectedValueOnce(new Error('server boom'))
      expect(await session.bootstrapVault(recoveryKey, 'tok')).toBe(false)
      expect(session.errorMessage).toBe('server boom')

      // Bootstrap success
      apiMocks.bootstrap.mockResolvedValueOnce({ sessionToken: 'sess-1' })
      expect(await session.bootstrapVault(recoveryKey, 'good-tok')).toBe(true)
      expect(session.phase).toBe('pin-setup')

      // Skip passkey offer
      session.phase = 'passkey-offer'
      session.skipPasskeyOffer()
      expect(session.phase).toBe('pin-setup')

      // Set PIN
      apiMocks.setPin.mockResolvedValueOnce({ configured: true })
      expect(await session.setupSessionPin('123456')).toBe(true)
      expect(session.phase).toBe('unlocked')
      expect(session.hasPin).toBe(true)

      // Verify current PIN (ok, wrong, wiped)
      apiMocks.createPinSession.mockResolvedValueOnce({ sessionToken: 'sess-2' })
      expect(await session.verifyCurrentPin('123456')).toBe(true)

      apiMocks.createPinSession.mockRejectedValueOnce(
        new ApiProtoError(401, ErrorCode.UNAUTHORIZED, '3 attempts remaining'),
      )
      expect(await session.verifyCurrentPin('000000')).toBe(false)
      expect(session.pinRemainingAttempts).toBe(3)

      // Change PIN
      session.pinLockoutUntil = 0
      apiMocks.setPin.mockResolvedValueOnce({ configured: true })
      expect(await session.changeSessionPin('654321')).toBe(true)

      // Lock & switch helpers
      await session.lockSession()
      expect(session.phase).toBe('pin-lock')
      session.switchToRecoveryUnlock()
      expect(session.phase).toBe('recovery-unlock')
      session.switchToPinLock()
      expect(session.phase).toBe('pin-lock')

      // Server PIN unlock (wrong -> backoff -> ok -> wiped)
      const provider = createWebRamCryptoProvider()
      const mk = randomBytes(32)
      const pinSalt = randomBytes(16)
      const { kekPin } = await deriveServerPinKeys('654321', pinSalt, {
        algorithm: 'argon2id',
        memoryKiB: RECOVERY_KDF_PARAMS.memoryKiB,
        iterations: RECOVERY_KDF_PARAMS.iterations,
        parallelism: RECOVERY_KDF_PARAMS.parallelism,
      })
      const wrappedPin = await wrapMasterKeyForServerPin(mk, kekPin, session.vaultId)
      session.pinSalt = pinSalt
      session.kdfParams = { ...RECOVERY_KDF_PARAMS }

      apiMocks.createPinSession.mockRejectedValueOnce(
        new ApiProtoError(401, ErrorCode.UNAUTHORIZED, '2 attempts remaining'),
      )
      expect(await session.unlockSessionWithPin('000000')).toBe('wrong')
      expect(await session.unlockSessionWithPin('654321')).toBe('backoff')

      session.pinLockoutUntil = 0
      apiMocks.createPinSession.mockResolvedValueOnce({ sessionToken: 'sess-3', wrappedMkPin: wrappedPin })
      expect(await session.unlockSessionWithPin('654321')).toBe('ok')
      expect(session.phase).toBe('unlocked')

      // Wiped path
      await session.lockSession()
      apiMocks.createPinSession.mockRejectedValueOnce(
        new ApiProtoError(401, ErrorCode.PIN_WIPED, 'wiped'),
      )
      expect(await session.unlockSessionWithPin('000000')).toBe('wiped')
      expect(session.hasPin).toBe(false)
      expect(session.phase).toBe('recovery-unlock')

      // Recovery unlock on web
      const salt = randomBytes(16)
      const kek = await provider.deriveRecoveryKeyKEK(recoveryKey, salt, {
        algorithm: 'argon2id',
        memoryKiB: 1024,
        iterations: 1,
        parallelism: 1,
      })
      const wrappedMk = await provider.wrapMasterKeyWithRecoveryKey(mk, kek, session.vaultId)
      session.recoverySalt = salt
      session.kdfParams = { algorithm: 'argon2id', memoryKiB: 1024, iterations: 1, parallelism: 1 }

      apiMocks.createSession.mockResolvedValueOnce({ sessionToken: 'sess-rec', wrappedMkRecovery: wrappedMk })
      expect(await session.unlockWithRecoveryKey(recoveryKey)).toBe(true)
      expect(session.phase).toBe('pin-setup')

      // Invalid recovery key
      apiMocks.createSession.mockRejectedValueOnce(new Error('bad'))
      expect(await session.unlockWithRecoveryKey('BAD')).toBe(false)

      // Hard logout
      await session.hardLogoutAndWipe(false)
      expect(session.phase).toBe('recovery-unlock')
      expect(apiMocks.logout).toHaveBeenCalled()

      // Lock without PIN triggers hardLogoutAndWipe
      session.hasPin = false
      session.phase = 'unlocked'
      await session.lockSession()
      expect(session.phase).toBe('recovery-unlock')

      // verifyCurrentPin PIN_WIPED branch
      session.hasPin = true
      session.pinSalt = randomBytes(16)
      session.pinLockoutUntil = 0
      apiMocks.createPinSession.mockRejectedValueOnce(
        new ApiProtoError(401, ErrorCode.PIN_WIPED, 'wiped'),
      )
      expect(await session.verifyCurrentPin('123456')).toBe(false)
      expect(session.hasPin).toBe(false)

      // enrollPasskey requires unlocked vault
      expect(await session.enrollPasskey('My Key')).toBe(false)
    },
    30_000,
  )

  it('covers WebAuthn PRF passkey enrollment, unlock, and error handling', async () => {
    const session = useSessionStore()
    const prfOutput = new Uint8Array(32).fill(0x55).buffer
    const rawId = new Uint8Array([9, 8, 7, 6]).buffer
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

    const { formatted: recoveryKey } = generateRecoveryKey()
    apiMocks.bootstrap.mockResolvedValueOnce({ sessionToken: 'sess-prf-boot' })
    expect(await session.bootstrapVault(recoveryKey, 'tok')).toBe(true)

    let enrolledPayload: { credentialId: Uint8Array; wrappedMkPrf: Uint8Array } | null = null
    apiMocks.enrollPasskey.mockImplementationOnce(async (req: { credentialId: Uint8Array; wrappedMkPrf: Uint8Array }) => {
      enrolledPayload = req
      return { enrolled: true }
    })
    expect(await session.enrollPasskey('Mac Touch ID')).toBe(true)
    expect(session.passkeyHints).toHaveLength(1)

    // Unlock with passkey -> goes straight to Home
    apiMocks.createPrfSession.mockResolvedValueOnce({
      sessionToken: 'sess-prf-unlock',
      wrappedMkPrf: enrolledPayload!.wrappedMkPrf,
    })
    expect(await session.unlockWithPasskey()).toBe(true)
    expect(session.phase).toBe('unlocked')

    // Passkey unlock failure (zeros active keys)
    apiMocks.createPrfSession.mockRejectedValueOnce(new Error('denied'))
    expect(await session.unlockWithPasskey()).toBe(false)
    expect(session.errorMessage).toBe('Passkey unlock failed')

    // Re-unlock with passkey, then test enrollPasskey & setupSessionPin errors
    apiMocks.createPrfSession.mockResolvedValueOnce({
      sessionToken: 'sess-prf-unlock-2',
      wrappedMkPrf: enrolledPayload!.wrappedMkPrf,
    })
    expect(await session.unlockWithPasskey()).toBe(true)

    // enrollPasskey API error
    apiMocks.enrollPasskey.mockRejectedValueOnce(new Error('enroll failed'))
    expect(await session.enrollPasskey('Fail Key')).toBe(false)
    expect(session.errorMessage).toBe('enroll failed')

    // setupSessionPin failure keeps error message
    apiMocks.setPin.mockRejectedValueOnce(new Error('pin set fail'))
    expect(await session.setupSessionPin('112233')).toBe(false)
    expect(session.errorMessage).toBe('pin set fail')

    // unlockWithRecoveryKey when unbootstrapped
    session.vaultId = ''
    session.recoverySalt = new Uint8Array(0)
    apiMocks.getMeta.mockResolvedValueOnce({
      isBootstrapped: false,
      vaultId: '',
      recoverySalt: new Uint8Array(0),
      passkeyHints: [],
      hasPin: false,
      pinSalt: new Uint8Array(0),
      pinMaxAttempts: 5,
      pinRemainingAttempts: 0,
    })
    expect(await session.unlockWithRecoveryKey(recoveryKey)).toBe(false)
  }, 20_000)
})
