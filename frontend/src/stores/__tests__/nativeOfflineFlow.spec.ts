import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { generateRecoveryKey } from '@/services/crypto'

// In-memory state simulating AndroidKeyStore + native bridge + server meta API.
const mockState = vi.hoisted(() => ({
  hwStore: new Map<string, { mkBase64: string; pinKekBase64: string; fails: number }>(),
  bioStore: new Map<string, string>(),
  bioAvailable: true,
  bioNextError: '' as '' | 'BIOMETRIC_CANCELLED' | 'BIOMETRIC_INVALIDATED',
  storedApiBaseUrl: '',
  mockGetMeta: vi.fn(),
  mockSetPin: vi.fn(),
}))

vi.mock('@capacitor/network', () => ({
  Network: {
    getStatus: vi.fn(async () => ({ connected: true, connectionType: 'wifi' })),
    addListener: vi.fn(async () => ({ remove: vi.fn(async () => {}) })),
  },
}))

vi.mock('@/services/platform/nativeBridge', () => ({
  isCapacitorNative: () => true,
  triggerLightHaptic: vi.fn(async () => {}),
  getApiBaseUrl: () => mockState.storedApiBaseUrl,
  setApiBaseUrl: (url: string) => {
    mockState.storedApiBaseUrl = url.trim().replace(/\/+$/, '')
  },
  VaultNativeSecurity: {
    wrapMasterKeyWithHardware: vi.fn(
      async ({ vaultId, mkBase64, pinKekBase64 }: { vaultId: string; mkBase64: string; pinKekBase64: string }) => {
        mockState.hwStore.set(vaultId, { mkBase64, pinKekBase64, fails: 0 })
      },
    ),
    unwrapMasterKeyWithHardware: vi.fn(
      async ({ vaultId, pinKekBase64 }: { vaultId: string; pinKekBase64: string }) => {
        const entry = mockState.hwStore.get(vaultId)
        if (!entry) throw new Error('NO_HARDWARE_KEY')
        if (entry.pinKekBase64 !== pinKekBase64) {
          entry.fails += 1
          if (entry.fails >= 5) {
            mockState.hwStore.delete(vaultId)
            throw new Error('WIPED_MAX_ATTEMPTS')
          }
          throw new Error('INVALID_PIN')
        }
        entry.fails = 0
        return { mkBase64: entry.mkBase64 }
      },
    ),
    hasHardwareKey: vi.fn(async ({ vaultId }: { vaultId: string }) => ({ exists: mockState.hwStore.has(vaultId) })),
    wipeHardwareKey: vi.fn(async ({ vaultId }: { vaultId: string }) => {
      mockState.hwStore.delete(vaultId)
      mockState.bioStore.delete(vaultId)
    }),
    getBiometricStatus: vi.fn(async ({ vaultId }: { vaultId: string }) => ({
      available: mockState.bioAvailable,
      enrolled: mockState.bioAvailable && mockState.bioStore.has(vaultId),
    })),
    enrollBiometricKey: vi.fn(async ({ vaultId, mkBase64 }: { vaultId: string; mkBase64: string }) => {
      if (mockState.bioNextError) {
        const err = mockState.bioNextError
        mockState.bioNextError = ''
        throw new Error(err)
      }
      mockState.bioStore.set(vaultId, mkBase64)
    }),
    unlockWithBiometric: vi.fn(async ({ vaultId }: { vaultId: string }) => {
      if (mockState.bioNextError) {
        const err = mockState.bioNextError
        mockState.bioNextError = ''
        if (err === 'BIOMETRIC_INVALIDATED') {
          mockState.bioStore.delete(vaultId)
        }
        throw new Error(err)
      }
      const mkBase64 = mockState.bioStore.get(vaultId)
      if (!mkBase64) throw new Error('NO_BIOMETRIC_KEY')
      return { mkBase64 }
    }),
    wipeBiometricKey: vi.fn(async ({ vaultId }: { vaultId: string }) => {
      mockState.bioStore.delete(vaultId)
    }),
    copySensitive: vi.fn(async () => ({ systemToastShown: true })),
  },
}))

vi.mock('@/services/storage/sqliteStorage', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/services/storage/sqliteStorage')>()
  return {
    ...actual,
    createCapacitorSqliteExecutor: vi.fn(async () => ({
      execute: vi.fn(async () => {}),
      run: vi.fn(async () => {}),
      query: vi.fn(async () => []),
      close: vi.fn(async () => {}),
    })),
  }
})

vi.mock('@/services/api/protoClient', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/services/api/protoClient')>()
  return {
    ...actual,
    createProtoClient: () => ({
      getMeta: (...args: unknown[]) => mockState.mockGetMeta(...args),
      bootstrap: vi.fn(),
      createSession: vi.fn(),
      enrollPasskey: vi.fn(),
      createPrfSession: vi.fn(),
      setPin: (...args: unknown[]) => mockState.mockSetPin(...args),
      createPinSession: vi.fn(),
      logout: vi.fn(async () => {}),
      pullDelta: vi.fn(),
      pushMutations: vi.fn(),
    }),
  }
})

import { useSessionStore } from '@/stores/session'

const APK_LOCAL_META_KEY = 'vault_apk_local_meta'

describe('Capacitor APK Offline-First Flow (Opsi A)', () => {
  beforeEach(() => {
    mockState.hwStore.clear()
    mockState.bioStore.clear()
    mockState.bioAvailable = true
    mockState.bioNextError = ''
    mockState.storedApiBaseUrl = ''
    window.localStorage.clear()
    mockState.mockGetMeta = vi.fn()
    mockState.mockSetPin = vi.fn()
    setActivePinia(createPinia())
  })

  it('1. enters apk-setup on first-time APK launch with no local vault or server URL', async () => {
    const session = useSessionStore()
    await session.init()

    expect(session.isNative).toBe(true)
    expect(session.phase).toBe('apk-setup')
    expect(mockState.mockGetMeta).not.toHaveBeenCalled()
  })

  it(
    '2. bootstraps local offline vault storing only ciphertext metadata and sets up hardware PIN without server',
    async () => {
      const session = useSessionStore()
      await session.init()

      session.startLocalOfflineBootstrap()
      expect(session.phase).toBe('bootstrap')
      expect(session.isLocalOnlyMode).toBe(true)

      const { formatted: recoveryKey } = generateRecoveryKey()
      const ok = await session.bootstrapLocalVault(recoveryKey)
      expect(ok).toBe(true)
      expect(session.phase).toBe('pin-setup')
      expect(session.isLocalOnlyMode).toBe(true)

      // localStorage must NOT contain plaintext recovery key or plaintext PIN
      const rawMeta = window.localStorage.getItem(APK_LOCAL_META_KEY)
      expect(rawMeta).toBeTruthy()
      expect(rawMeta).not.toContain(recoveryKey)
      expect(rawMeta).not.toContain(recoveryKey.replace(/-/g, ''))
      const parsed = JSON.parse(rawMeta!)
      expect(parsed.mode).toBe('local')
      expect(parsed.vaultId).toBe(session.vaultId)
      expect(typeof parsed.wrappedMkRecoveryB64Url).toBe('string')
      expect(parsed.wrappedMkRecoveryB64Url.length).toBeGreaterThan(20)

      const pinOk = await session.setupSessionPin('135790')
      expect(pinOk).toBe(true)
      expect(session.phase).toBe('unlocked')
      expect(mockState.mockSetPin).not.toHaveBeenCalled()
      expect(mockState.mockGetMeta).not.toHaveBeenCalled()
      expect(mockState.hwStore.has(session.vaultId)).toBe(true)
    },
    20_000,
  )

  it(
    '3. cold-starts directly to pin-lock and unlocks via AndroidKeyStore even when online',
    async () => {
      // First create local vault + PIN
      const firstSession = useSessionStore()
      const { formatted: recoveryKey } = generateRecoveryKey()
      expect(await firstSession.bootstrapLocalVault(recoveryKey)).toBe(true)
      expect(await firstSession.setupSessionPin('246810')).toBe(true)
      const savedVaultId = firstSession.vaultId

      // Simulate cold app restart
      setActivePinia(createPinia())
      const restarted = useSessionStore()
      restarted.isOnline = true
      await restarted.init()

      expect(restarted.phase).toBe('pin-lock')
      expect(restarted.vaultId).toBe(savedVaultId)
      expect(restarted.isLocalOnlyMode).toBe(true)

      const wrongRes = await restarted.unlockSessionWithPin('000000')
      expect(wrongRes).toBe('wrong')
      expect(restarted.pinRemainingAttempts).toBe(4)

      restarted.pinLockoutUntil = 0
      const okRes = await restarted.unlockSessionWithPin('246810')
      expect(okRes).toBe('ok')
      expect(restarted.phase).toBe('unlocked')
      expect(mockState.mockGetMeta).not.toHaveBeenCalled()
    },
    20_000,
  )

  it(
    '4. wipes hardware PIN after 5 wrong attempts, preserves local meta, and recovers offline with Recovery Key',
    async () => {
      const firstSession = useSessionStore()
      const { formatted: recoveryKey } = generateRecoveryKey()
      expect(await firstSession.bootstrapLocalVault(recoveryKey)).toBe(true)
      expect(await firstSession.setupSessionPin('112233')).toBe(true)
      const savedVaultId = firstSession.vaultId

      // Simulate cold restart
      setActivePinia(createPinia())
      const restarted = useSessionStore()
      await restarted.init()
      expect(restarted.phase).toBe('pin-lock')

      for (let i = 0; i < 4; i++) {
        restarted.pinLockoutUntil = 0
        expect(await restarted.unlockSessionWithPin('999999')).toBe('wrong')
      }
      restarted.pinLockoutUntil = 0
      expect(await restarted.unlockSessionWithPin('999999')).toBe('wiped')
      expect(restarted.phase).toBe('recovery-unlock')
      expect(restarted.hasPin).toBe(false)
      expect(mockState.hwStore.has(savedVaultId)).toBe(false)
      // Local vault ciphertext metadata MUST survive 5-attempt PIN wipe
      expect(window.localStorage.getItem(APK_LOCAL_META_KEY)).toBeTruthy()

      // Wrong recovery key fails
      expect(await restarted.unlockWithRecoveryKey(generateRecoveryKey().formatted)).toBe(false)
      expect(restarted.phase).toBe('recovery-unlock')

      // Correct recovery key restores MK offline and prompts new PIN setup
      expect(await restarted.unlockWithRecoveryKey(recoveryKey)).toBe(true)
      expect(restarted.phase).toBe('pin-setup')
      expect(await restarted.setupSessionPin('654321')).toBe(true)
      expect(restarted.phase).toBe('unlocked')
      expect(mockState.hwStore.has(savedVaultId)).toBe(true)
    },
    25_000,
  )

  it(
    '5. verifies and changes PIN completely offline without server calls',
    async () => {
      const session = useSessionStore()
      const { formatted: recoveryKey } = generateRecoveryKey()
      expect(await session.bootstrapLocalVault(recoveryKey)).toBe(true)
      expect(await session.setupSessionPin('123123')).toBe(true)

      expect(await session.verifyCurrentPin('000000')).toBe(false)
      session.pinLockoutUntil = 0
      expect(await session.verifyCurrentPin('123123')).toBe(true)
      expect(await session.changeSessionPin('456456')).toBe(true)
      expect(mockState.mockSetPin).not.toHaveBeenCalled()

      await session.lockSession()
      expect(session.phase).toBe('pin-lock')
      expect(await session.unlockSessionWithPin('123123')).toBe('wrong')
      session.pinLockoutUntil = 0
      expect(await session.unlockSessionWithPin('456456')).toBe('ok')
      expect(session.phase).toBe('unlocked')
    },
    20_000,
  )

  it('6. connectServerAndDetect rejects http:// URLs and routes server states accurately', async () => {
    const session = useSessionStore()
    await session.init()
    expect(session.phase).toBe('apk-setup')

    // Reject insecure HTTP
    const httpOk = await session.connectServerAndDetect('http://vault.example.com')
    expect(httpOk).toBe(false)
    expect(session.errorMessage).toMatch(/https:\/\//i)
    expect(session.phase).toBe('apk-setup')
    expect(mockState.mockGetMeta).not.toHaveBeenCalled()

    // Unbootstrapped server -> bootstrap
    mockState.mockGetMeta.mockResolvedValueOnce({
      isBootstrapped: false,
      vaultId: '',
      recoverySalt: new Uint8Array(0),
      passkeyHints: [],
      hasPin: false,
      pinSalt: new Uint8Array(0),
      pinMaxAttempts: 5,
      pinRemainingAttempts: 0,
    })
    expect(await session.connectServerAndDetect('https://vault.example.com/')).toBe(true)
    expect(session.serverUrl).toBe('https://vault.example.com')
    expect(session.isLocalOnlyMode).toBe(false)
    expect(session.phase).toBe('bootstrap')

    // Bootstrapped server with PIN -> pin-lock
    mockState.mockGetMeta.mockResolvedValueOnce({
      isBootstrapped: true,
      vaultId: '01950f3c-4e1a-7b88-9c10-2a44f1234567',
      recoverySalt: new Uint8Array(16).fill(1),
      kdfParams: { memoryKib: 65536, iterations: 3, parallelism: 1 },
      passkeyHints: [],
      hasPin: true,
      pinSalt: new Uint8Array(16).fill(2),
      pinMaxAttempts: 5,
      pinRemainingAttempts: 5,
    })
    expect(await session.connectServerAndDetect('https://vault.example.com')).toBe(true)
    expect(session.phase).toBe('pin-lock')
    expect(session.hasPin).toBe(true)
  })

  it(
    '7. enrolls, unlocks, cancels, invalidates, disables biometric unlock, and wipes on 5 wrong PINs',
    async () => {
      const session = useSessionStore()
      const { formatted: recoveryKey } = generateRecoveryKey()
      expect(await session.bootstrapLocalVault(recoveryKey)).toBe(true)
      expect(await session.setupSessionPin('135790')).toBe(true)
      const savedVaultId = session.vaultId

      expect(session.biometricAvailable).toBe(true)
      expect(session.biometricEnabled).toBe(false)

      // Enroll biometric
      expect(await session.enableBiometricUnlock()).toBe(true)
      expect(session.biometricEnabled).toBe(true)
      expect(mockState.bioStore.has(savedVaultId)).toBe(true)

      // Lock -> cancel biometric stays on pin-lock -> unlock succeeds
      await session.lockSession()
      expect(session.phase).toBe('pin-lock')
      mockState.bioNextError = 'BIOMETRIC_CANCELLED'
      expect(await session.unlockWithBiometric()).toBe('cancelled')
      expect(session.phase).toBe('pin-lock')
      expect(session.biometricEnabled).toBe(true)

      expect(await session.unlockWithBiometric()).toBe('ok')
      expect(session.phase).toBe('unlocked')

      // Invalidated biometric disables biometricEnabled cleanly
      await session.lockSession()
      mockState.bioNextError = 'BIOMETRIC_INVALIDATED'
      expect(await session.unlockWithBiometric()).toBe('invalidated')
      expect(session.biometricEnabled).toBe(false)
      expect(session.phase).toBe('pin-lock')

      // Unlock with PIN, re-enroll, then disable biometric (PIN must remain intact)
      expect(await session.unlockSessionWithPin('135790')).toBe('ok')
      expect(await session.enableBiometricUnlock()).toBe(true)
      await session.disableBiometricUnlock()
      expect(session.biometricEnabled).toBe(false)
      expect(mockState.hwStore.has(savedVaultId)).toBe(true)

      // Re-enroll, then 5 wrong PIN attempts must wipe BOTH PIN & biometric while keeping local meta
      expect(await session.enableBiometricUnlock()).toBe(true)
      await session.lockSession()
      for (let i = 0; i < 4; i++) {
        session.pinLockoutUntil = 0
        expect(await session.unlockSessionWithPin('000000')).toBe('wrong')
      }
      session.pinLockoutUntil = 0
      expect(await session.unlockSessionWithPin('000000')).toBe('wiped')
      expect(session.phase).toBe('recovery-unlock')
      expect(session.biometricEnabled).toBe(false)
      expect(mockState.bioStore.has(savedVaultId)).toBe(false)
      expect(mockState.hwStore.has(savedVaultId)).toBe(false)
      expect(window.localStorage.getItem(APK_LOCAL_META_KEY)).toBeTruthy()
    },
    25_000,
  )

  it(
    '8. covers native setup, server-mode meta refresh/offline fallback, connect error, and biometric error branches',
    async () => {
      const session = useSessionStore()
      await session.init()
      session.startLocalOfflineBootstrap()
      session.openNativeSetup()
      expect(session.phase).toBe('apk-setup')

      // connectServerAndDetect network failure stays on apk-setup
      mockState.mockGetMeta.mockRejectedValueOnce(new Error('timeout'))
      expect(await session.connectServerAndDetect('https://vault.example.com')).toBe(false)
      expect(session.phase).toBe('apk-setup')
      expect(session.errorMessage).toBe('timeout')

      // Server-mode localMeta refresh on init() (online success)
      window.localStorage.setItem(
        APK_LOCAL_META_KEY,
        JSON.stringify({
          vaultId: '01950f3c-4e1a-7b88-9c10-2a44f1234567',
          recoverySaltB64Url: 'AQEBAQEBAQEBAQEBAQEBAQ',
          wrappedMkRecoveryB64Url: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
          kdfParams: { algorithm: 'argon2id', memoryKiB: 1024, iterations: 1, parallelism: 1 },
          mode: 'server',
        }),
      )
      mockState.storedApiBaseUrl = 'https://vault.example.com'
      session.updateServerUrl('https://vault.example.com')
      mockState.mockGetMeta.mockResolvedValueOnce({
        isBootstrapped: true,
        vaultId: '01950f3c-4e1a-7b88-9c10-2a44f1234567',
        recoverySalt: new Uint8Array(16).fill(1),
        kdfParams: { memoryKib: 1024, iterations: 1, parallelism: 1 },
        passkeyHints: [],
        hasPin: true,
        pinSalt: new Uint8Array(16).fill(2),
        pinMaxAttempts: 5,
        pinRemainingAttempts: 5,
      })
      await session.init()
      expect(session.phase).toBe('pin-lock')

      // Server-mode localMeta offline fallback on init()
      mockState.mockGetMeta.mockRejectedValueOnce(new Error('offline'))
      await session.init()
      expect(session.phase).toBe('recovery-unlock')

      // Biometric enroll/unlock error branches
      window.localStorage.clear()
      const { formatted: recoveryKey } = generateRecoveryKey()
      expect(await session.bootstrapLocalVault(recoveryKey)).toBe(true)
      mockState.bioNextError = 'BIOMETRIC_CANCELLED'
      expect(await session.enableBiometricUnlock()).toBe(false)
      expect(session.errorMessage).toBe('')

      mockState.bioNextError = 'BIOMETRIC_UNAVAILABLE' as never
      expect(await session.enableBiometricUnlock()).toBe(false)
      expect(session.errorMessage).toMatch(/No strong biometric/i)

      mockState.bioNextError = 'OTHER_ERR' as never
      expect(await session.enableBiometricUnlock()).toBe(false)
      expect(session.errorMessage).toMatch(/Unable to enable/i)

      mockState.bioNextError = 'OTHER_ERR' as never
      expect(await session.unlockWithBiometric()).toBe('error')

      // Verify offline current PIN 5x wipe
      expect(await session.setupSessionPin('112233')).toBe(true)
      for (let i = 0; i < 4; i++) {
        session.pinLockoutUntil = 0
        expect(await session.verifyCurrentPin('000000')).toBe(false)
      }
      session.pinLockoutUntil = 0
      expect(await session.verifyCurrentPin('000000')).toBe(false)
      expect(session.phase).toBe('recovery-unlock')
      expect(session.hasPin).toBe(false)
    },
    25_000,
  )
})
