import { Network } from '@capacitor/network'
import { defineStore } from 'pinia'
import { ref } from 'vue'
import { ErrorCode } from '@/gen/vault/v1/error_pb'
import { ApiProtoError, createProtoClient, type VaultApiClient } from '@/services/api/protoClient'
import {
  checkHardwarePinAvailable,
  createCapacitorKeystoreProvider,
} from '@/services/crypto/capacitorKeystoreProvider'
import {
  base64UrlToBytes,
  bytesToBase64Url,
  createWebRamCryptoProvider,
  deriveServerPinKeys,
  deriveVaultSubkeys,
  randomBytes,
  RECOVERY_KDF_PARAMS,
  unwrapMasterKeyFromServerPin,
  wrapMasterKeyForServerPin,
  zeroBytes,
  type CryptoKeyProvider,
  type KdfParamsConfig,
  type PasskeyHintItem,
} from '@/services/crypto'
import { getApiBaseUrl, isCapacitorNative, setApiBaseUrl, VaultNativeSecurity } from '@/services/platform/nativeBridge'
import { createCapacitorSqliteExecutor, SqliteStorageAdapter } from '@/services/storage/sqliteStorage'
import { OfflineSyncWorker } from '@/services/sync/offlineSyncWorker'
import { useToastStore } from './toast'
import { useVaultStore } from './vault'

export type SessionPhase =
  | 'loading'
  | 'apk-setup'
  | 'bootstrap'
  | 'recovery-unlock'
  | 'passkey-offer'
  | 'pin-setup'
  | 'pin-lock'
  | 'unlocked'

export interface ActiveCryptoSession {
  vaultId: string
  sessionToken: string
  kEnc: Uint8Array
  kIdx: Uint8Array
}

interface ApkLocalVaultMeta {
  vaultId: string
  recoverySaltB64Url: string
  wrappedMkRecoveryB64Url: string
  kdfParams: KdfParamsConfig
  mode: 'local' | 'server'
}

const APK_VAULT_ID_KEY = 'vault_apk_vault_id'
const APK_LOCAL_META_KEY = 'vault_apk_local_meta'

function readApkLocalMeta(): ApkLocalVaultMeta | null {
  try {
    const raw = window.localStorage.getItem(APK_LOCAL_META_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw) as Partial<ApkLocalVaultMeta>
    if (
      !parsed ||
      typeof parsed.vaultId !== 'string' ||
      !parsed.vaultId ||
      typeof parsed.recoverySaltB64Url !== 'string' ||
      typeof parsed.wrappedMkRecoveryB64Url !== 'string' ||
      !parsed.kdfParams ||
      (parsed.mode !== 'local' && parsed.mode !== 'server')
    ) {
      return null
    }
    return {
      vaultId: parsed.vaultId,
      recoverySaltB64Url: parsed.recoverySaltB64Url,
      wrappedMkRecoveryB64Url: parsed.wrappedMkRecoveryB64Url,
      kdfParams: {
        algorithm: 'argon2id',
        memoryKiB: parsed.kdfParams.memoryKiB || RECOVERY_KDF_PARAMS.memoryKiB,
        iterations: parsed.kdfParams.iterations || RECOVERY_KDF_PARAMS.iterations,
        parallelism: parsed.kdfParams.parallelism || RECOVERY_KDF_PARAMS.parallelism,
      },
      mode: parsed.mode,
    }
  } catch {
    return null
  }
}

function saveApkLocalMeta(meta: ApkLocalVaultMeta): void {
  try {
    window.localStorage.setItem(APK_LOCAL_META_KEY, JSON.stringify(meta))
  } catch {
    // Ignore storage errors.
  }
}

// Non-reactive module-scoped secret holders (never placed in Pinia reactive state or browser storage).
let api: VaultApiClient = createProtoClient(getApiBaseUrl())
let cryptoProvider: CryptoKeyProvider = createWebRamCryptoProvider()
let sqliteAdapter: SqliteStorageAdapter | null = null
let offlineWorker: OfflineSyncWorker | null = null
let activeMk: Uint8Array | null = null
let activeKEnc: Uint8Array | null = null
let activeKIdx: Uint8Array | null = null
let activeSessionToken = ''
let networkInitialized = false

const PIN_BACKOFF_MS = [0, 1000, 2000, 5000] as const
const MAX_PIN_ATTEMPTS = 5

function zeroActiveKeys(): void {
  zeroBytes(activeMk, activeKEnc, activeKIdx)
  activeMk = null
  activeKEnc = null
  activeKIdx = null
}

function bytesToStdBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!)
  }
  return btoa(binary)
}

function stdBase64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i)
  }
  return out
}

function parseRemainingAttempts(message: string, fallback: number): number {
  const m = message.match(/(\d+)\s+attempts?\s+remaining/i)
  if (m && m[1]) {
    return Number.parseInt(m[1], 10)
  }
  return Math.max(0, fallback - 1)
}

export const useSessionStore = defineStore('session', () => {
  const phase = ref<SessionPhase>('loading')
  const vaultId = ref('')
  const isBootstrapped = ref(false)
  const kdfParams = ref<KdfParamsConfig>({ ...RECOVERY_KDF_PARAMS })
  const recoverySalt = ref<Uint8Array>(new Uint8Array(0))
  const passkeyHints = ref<PasskeyHintItem[]>([])
  const hasPin = ref(false)
  const pinSalt = ref<Uint8Array>(new Uint8Array(0))
  const pinMaxAttempts = ref(MAX_PIN_ATTEMPTS)
  const pinRemainingAttempts = ref(MAX_PIN_ATTEMPTS)
  const hasActivePinWrapper = ref(false)
  const pinFailedAttempts = ref(0)
  const pinLockoutUntil = ref(0)
  const errorMessage = ref('')
  const busy = ref(false)
  const webAuthnPrfSupported = ref(false)
  const biometricAvailable = ref(false)
  const biometricEnabled = ref(false)
  const isNative = ref(isCapacitorNative())
  const isOnline = ref(true)
  const isLocalOnlyMode = ref(false)
  const serverUrl = ref(getApiBaseUrl())

  function getApiClient(): VaultApiClient {
    return api
  }

  function getSqliteAdapter(): SqliteStorageAdapter | null {
    return sqliteAdapter
  }

  function getOfflineWorker(): OfflineSyncWorker | null {
    return offlineWorker
  }

  function updateServerUrl(url: string): void {
    setApiBaseUrl(url)
    serverUrl.value = getApiBaseUrl()
    api = createProtoClient(serverUrl.value)
  }

  function getCryptoSession(): ActiveCryptoSession | null {
    if (!activeKEnc || !activeKIdx || !vaultId.value) {
      return null
    }
    return {
      vaultId: vaultId.value,
      sessionToken: activeSessionToken,
      kEnc: activeKEnc,
      kIdx: activeKIdx,
    }
  }

  async function ensureNativeRuntime(): Promise<void> {
    if (!isCapacitorNative()) return
    cryptoProvider = createCapacitorKeystoreProvider(() => vaultId.value)
    if (!sqliteAdapter) {
      const exec = await createCapacitorSqliteExecutor('vault_local')
      sqliteAdapter = new SqliteStorageAdapter(exec)
      await sqliteAdapter.initSchema()
      offlineWorker = new OfflineSyncWorker(sqliteAdapter)
    }
    if (!networkInitialized) {
      networkInitialized = true
      try {
        const status = await Network.getStatus()
        isOnline.value = status.connected
        await Network.addListener('networkStatusChange', (s) => {
          isOnline.value = s.connected
          if (s.connected && phase.value === 'unlocked') {
            void useVaultStore().fullSync()
          }
        })
      } catch {
        isOnline.value = navigator.onLine
      }
    }
  }

  function applyServerMeta(meta: Awaited<ReturnType<VaultApiClient['getMeta']>>): void {
    isBootstrapped.value = meta.isBootstrapped
    if (!meta.isBootstrapped) {
      phase.value = 'bootstrap'
      return
    }
    vaultId.value = meta.vaultId
    recoverySalt.value = meta.recoverySalt
    if (meta.kdfParams) {
      kdfParams.value = {
        algorithm: 'argon2id',
        memoryKiB: meta.kdfParams.memoryKib || RECOVERY_KDF_PARAMS.memoryKiB,
        iterations: meta.kdfParams.iterations || RECOVERY_KDF_PARAMS.iterations,
        parallelism: meta.kdfParams.parallelism || RECOVERY_KDF_PARAMS.parallelism,
      }
    }
    passkeyHints.value = meta.passkeyHints.map((h) => ({
      credentialId: new Uint8Array(h.credentialId),
      prfSalt: new Uint8Array(h.prfSalt),
    }))
    hasPin.value = meta.hasPin
    pinSalt.value = new Uint8Array(meta.pinSalt)
    pinMaxAttempts.value = meta.pinMaxAttempts || MAX_PIN_ATTEMPTS
    pinRemainingAttempts.value = meta.hasPin ? meta.pinRemainingAttempts : 0
    hasActivePinWrapper.value = meta.hasPin

    phase.value = meta.hasPin ? 'pin-lock' : 'recovery-unlock'
  }

  function openNativeSetup(): void {
    if (!isCapacitorNative()) return
    errorMessage.value = ''
    isLocalOnlyMode.value = false
    phase.value = 'apk-setup'
  }

  function startLocalOfflineBootstrap(): void {
    errorMessage.value = ''
    updateServerUrl('')
    isLocalOnlyMode.value = true
    phase.value = 'bootstrap'
  }

  async function connectServerAndDetect(rawUrl: string): Promise<boolean> {
    const cleaned = rawUrl.trim().replace(/\/+$/, '')
    if (!cleaned || !cleaned.startsWith('https://')) {
      errorMessage.value = 'Server URL must start with https://'
      return false
    }
    busy.value = true
    errorMessage.value = ''
    try {
      updateServerUrl(cleaned)
      isLocalOnlyMode.value = false
      const [meta, prfSupported] = await Promise.all([
        api.getMeta(),
        cryptoProvider.isWebAuthnPrfSupported(),
      ])
      webAuthnPrfSupported.value = prfSupported
      applyServerMeta(meta)
      return true
    } catch (err) {
      errorMessage.value = err instanceof Error ? err.message : 'Unable to reach Vault server.'
      phase.value = 'apk-setup'
      return false
    } finally {
      busy.value = false
    }
  }

  async function refreshBiometricStatus(targetVaultId = vaultId.value): Promise<{ available: boolean; enrolled: boolean }> {
    if (!isCapacitorNative()) {
      biometricAvailable.value = false
      biometricEnabled.value = false
      return { available: false, enrolled: false }
    }
    try {
      const status = await VaultNativeSecurity.getBiometricStatus({ vaultId: targetVaultId })
      biometricAvailable.value = Boolean(status.available)
      biometricEnabled.value = Boolean(status.enrolled)
      return { available: biometricAvailable.value, enrolled: biometricEnabled.value }
    } catch {
      biometricAvailable.value = false
      biometricEnabled.value = false
      return { available: false, enrolled: false }
    }
  }

  async function init(): Promise<void> {
    phase.value = 'loading'
    errorMessage.value = ''
    await ensureNativeRuntime()

    // On Capacitor Android APK, prefer offline-capable local vault / hardware-backed PIN cold-start.
    if (isCapacitorNative()) {
      const localMeta = readApkLocalMeta()
      const savedVaultId = localMeta?.vaultId || window.localStorage.getItem(APK_VAULT_ID_KEY) || ''
      const [hwPinReady, bioStatus] = await Promise.all([
        savedVaultId ? checkHardwarePinAvailable(savedVaultId) : Promise.resolve(false),
        refreshBiometricStatus(savedVaultId),
      ])
      if (savedVaultId && (hwPinReady || bioStatus.enrolled)) {
        vaultId.value = savedVaultId
        isBootstrapped.value = true
        hasPin.value = hwPinReady
        hasActivePinWrapper.value = hwPinReady
        isLocalOnlyMode.value = localMeta?.mode === 'local' || !serverUrl.value
        if (localMeta) {
          recoverySalt.value = base64UrlToBytes(localMeta.recoverySaltB64Url)
          kdfParams.value = { ...localMeta.kdfParams }
        }
        phase.value = 'pin-lock'
        return
      }

      if (localMeta) {
        vaultId.value = localMeta.vaultId
        isBootstrapped.value = true
        recoverySalt.value = base64UrlToBytes(localMeta.recoverySaltB64Url)
        kdfParams.value = { ...localMeta.kdfParams }
        hasPin.value = false
        hasActivePinWrapper.value = false
        isLocalOnlyMode.value = localMeta.mode === 'local' || !serverUrl.value
        if (localMeta.mode === 'server' && serverUrl.value) {
          try {
            const meta = await api.getMeta()
            if (meta.isBootstrapped) {
              applyServerMeta(meta)
              return
            }
          } catch {
            // Stay ready for offline recovery unlock.
          }
        }
        phase.value = 'recovery-unlock'
        return
      }

      if (!serverUrl.value) {
        isLocalOnlyMode.value = false
        phase.value = 'apk-setup'
        return
      }
    }

    try {
      const [meta, prfSupported] = await Promise.all([
        api.getMeta(),
        cryptoProvider.isWebAuthnPrfSupported(),
      ])
      webAuthnPrfSupported.value = prfSupported
      applyServerMeta(meta)
    } catch (err) {
      errorMessage.value = err instanceof Error ? err.message : 'Unable to reach Vault server.'
      phase.value = 'recovery-unlock'
    }
  }

  async function bootstrapLocalVault(recoveryKey: string): Promise<boolean> {
    busy.value = true
    errorMessage.value = ''
    let kek: Uint8Array | null = null
    let mk: Uint8Array | null = null
    try {
      const newVaultId = crypto.randomUUID()
      const salt = randomBytes(16)
      mk = randomBytes(32)

      kek = await cryptoProvider.deriveRecoveryKeyKEK(recoveryKey, salt, RECOVERY_KDF_PARAMS)
      const wrappedMk = await cryptoProvider.wrapMasterKeyWithRecoveryKey(mk, kek, newVaultId)

      saveApkLocalMeta({
        vaultId: newVaultId,
        recoverySaltB64Url: bytesToBase64Url(salt),
        wrappedMkRecoveryB64Url: bytesToBase64Url(wrappedMk),
        kdfParams: { ...RECOVERY_KDF_PARAMS },
        mode: 'local',
      })
      window.localStorage.setItem(APK_VAULT_ID_KEY, newVaultId)

      const subkeys = await deriveVaultSubkeys(mk, newVaultId)
      zeroActiveKeys()
      activeMk = mk
      mk = null
      activeKEnc = subkeys.kEnc
      activeKIdx = subkeys.kIdx
      activeSessionToken = ''

      vaultId.value = newVaultId
      isBootstrapped.value = true
      isLocalOnlyMode.value = true
      recoverySalt.value = salt
      kdfParams.value = { ...RECOVERY_KDF_PARAMS }
      hasPin.value = false
      pinRemainingAttempts.value = MAX_PIN_ATTEMPTS
      pinFailedAttempts.value = 0
      pinLockoutUntil.value = 0
      hasActivePinWrapper.value = false

      phase.value = 'pin-setup'
      return true
    } catch (err) {
      zeroActiveKeys()
      errorMessage.value = err instanceof Error ? err.message : 'Failed to initialize local Vault.'
      return false
    } finally {
      zeroBytes(kek, mk)
      busy.value = false
    }
  }

  async function bootstrapVault(recoveryKey: string, bootstrapToken: string): Promise<boolean> {
    busy.value = true
    errorMessage.value = ''
    let kek: Uint8Array | null = null
    let authKey: Uint8Array | null = null
    let mk: Uint8Array | null = null
    try {
      const newVaultId = crypto.randomUUID()
      const salt = randomBytes(16)
      mk = randomBytes(32)

      kek = await cryptoProvider.deriveRecoveryKeyKEK(recoveryKey, salt, RECOVERY_KDF_PARAMS)
      authKey = await cryptoProvider.deriveAuthKey(kek, salt)
      const wrappedMk = await cryptoProvider.wrapMasterKeyWithRecoveryKey(mk, kek, newVaultId)

      const res = await api.bootstrap(
        {
          vaultId: newVaultId,
          kdfParams: {
            algorithm: RECOVERY_KDF_PARAMS.algorithm,
            memoryKib: RECOVERY_KDF_PARAMS.memoryKiB,
            iterations: RECOVERY_KDF_PARAMS.iterations,
            parallelism: RECOVERY_KDF_PARAMS.parallelism,
          },
          recoverySalt: salt,
          wrappedMkRecovery: wrappedMk,
          authKey,
        },
        bootstrapToken.trim(),
      )

      const subkeys = await deriveVaultSubkeys(mk, newVaultId)
      zeroActiveKeys()
      activeMk = mk
      mk = null
      activeKEnc = subkeys.kEnc
      activeKIdx = subkeys.kIdx
      activeSessionToken = res.sessionToken

      vaultId.value = newVaultId
      if (isCapacitorNative()) {
        window.localStorage.setItem(APK_VAULT_ID_KEY, newVaultId)
        saveApkLocalMeta({
          vaultId: newVaultId,
          recoverySaltB64Url: bytesToBase64Url(salt),
          wrappedMkRecoveryB64Url: bytesToBase64Url(wrappedMk),
          kdfParams: { ...RECOVERY_KDF_PARAMS },
          mode: 'server',
        })
      }
      isBootstrapped.value = true
      isLocalOnlyMode.value = false
      recoverySalt.value = salt
      kdfParams.value = { ...RECOVERY_KDF_PARAMS }
      hasPin.value = false
      pinRemainingAttempts.value = MAX_PIN_ATTEMPTS
      pinFailedAttempts.value = 0
      pinLockoutUntil.value = 0
      hasActivePinWrapper.value = false

      if (webAuthnPrfSupported.value && !isCapacitorNative()) {
        phase.value = 'passkey-offer'
      } else {
        phase.value = 'pin-setup'
      }
      return true
    } catch (err) {
      if (err instanceof ApiProtoError) {
        if (err.code === ErrorCode.ALREADY_BOOTSTRAPPED) {
          errorMessage.value = 'Vault is already initialized. Reload to unlock.'
        } else if (err.code === ErrorCode.UNAUTHORIZED) {
          errorMessage.value = 'Invalid bootstrap token.'
        } else {
          errorMessage.value = err.message
        }
      } else {
        errorMessage.value = err instanceof Error ? err.message : 'Failed to initialize Vault.'
      }
      return false
    } finally {
      zeroBytes(kek, authKey, mk)
      busy.value = false
    }
  }

  async function enrollPasskey(label = 'Vault Passkey'): Promise<boolean> {
    if (!activeMk || !activeSessionToken || !vaultId.value) {
      errorMessage.value = 'Vault must be unlocked to enroll a passkey.'
      return false
    }
    busy.value = true
    errorMessage.value = ''
    let prfAuthKey: Uint8Array | null = null
    try {
      const payload = await cryptoProvider.enrollPasskeyPrf(activeMk, vaultId.value, label)
      prfAuthKey = payload.prfAuthKey
      await api.enrollPasskey(
        {
          credentialId: payload.credentialId,
          prfSalt: payload.prfSalt,
          wrappedMkPrf: payload.wrappedMkPrf,
          prfAuthKey: payload.prfAuthKey,
          label: payload.label,
        },
        activeSessionToken,
      )
      passkeyHints.value = [
        ...passkeyHints.value,
        { credentialId: new Uint8Array(payload.credentialId), prfSalt: new Uint8Array(payload.prfSalt) },
      ]
      useToastStore().show('Passkey enabled')
      return true
    } catch (err) {
      errorMessage.value = err instanceof Error ? err.message : 'Passkey enrollment failed.'
      return false
    } finally {
      zeroBytes(prfAuthKey)
      busy.value = false
    }
  }

  function skipPasskeyOffer(): void {
    errorMessage.value = ''
    phase.value = hasPin.value ? 'unlocked' : 'pin-setup'
  }

  async function unlockWithRecoveryKey(recoveryKey: string): Promise<boolean> {
    busy.value = true
    errorMessage.value = ''
    let kek: Uint8Array | null = null
    let authKey: Uint8Array | null = null
    let mk: Uint8Array | null = null
    try {
      // Offline / local-only recovery path on Capacitor Android APK.
      if (isCapacitorNative() && (isLocalOnlyMode.value || !serverUrl.value || !isOnline.value)) {
        const localMeta = readApkLocalMeta()
        if (!localMeta) {
          errorMessage.value = 'No local vault metadata found.'
          return false
        }
        const localSalt = base64UrlToBytes(localMeta.recoverySaltB64Url)
        const localWrapped = base64UrlToBytes(localMeta.wrappedMkRecoveryB64Url)
        kek = await cryptoProvider.deriveRecoveryKeyKEK(recoveryKey, localSalt, localMeta.kdfParams)
        mk = await cryptoProvider.unwrapMasterKeyWithRecoveryKey(localWrapped, kek, localMeta.vaultId)

        const subkeys = await deriveVaultSubkeys(mk, localMeta.vaultId)
        zeroActiveKeys()
        activeMk = mk
        mk = null
        activeKEnc = subkeys.kEnc
        activeKIdx = subkeys.kIdx
        activeSessionToken = ''
        vaultId.value = localMeta.vaultId
        isBootstrapped.value = true
        recoverySalt.value = localSalt
        kdfParams.value = { ...localMeta.kdfParams }
        isLocalOnlyMode.value = localMeta.mode === 'local' || !serverUrl.value
        pinFailedAttempts.value = 0
        pinLockoutUntil.value = 0

        await useVaultStore().fullSync()

        const hwPin = await checkHardwarePinAvailable(localMeta.vaultId)
        await refreshBiometricStatus(localMeta.vaultId)
        hasPin.value = hwPin
        hasActivePinWrapper.value = hwPin
        phase.value = hwPin ? 'unlocked' : 'pin-setup'
        return true
      }

      if (!vaultId.value || recoverySalt.value.byteLength !== 16) {
        await init()
        if (!isBootstrapped.value) return false
      }
      kek = await cryptoProvider.deriveRecoveryKeyKEK(recoveryKey, recoverySalt.value, kdfParams.value)
      authKey = await cryptoProvider.deriveAuthKey(kek, recoverySalt.value)
      const res = await api.createSession(authKey)
      mk = await cryptoProvider.unwrapMasterKeyWithRecoveryKey(res.wrappedMkRecovery, kek, vaultId.value)

      const subkeys = await deriveVaultSubkeys(mk, vaultId.value)
      zeroActiveKeys()
      activeMk = mk
      mk = null
      activeKEnc = subkeys.kEnc
      activeKIdx = subkeys.kIdx
      activeSessionToken = res.sessionToken
      isLocalOnlyMode.value = false
      if (isCapacitorNative()) {
        window.localStorage.setItem(APK_VAULT_ID_KEY, vaultId.value)
        saveApkLocalMeta({
          vaultId: vaultId.value,
          recoverySaltB64Url: bytesToBase64Url(recoverySalt.value),
          wrappedMkRecoveryB64Url: bytesToBase64Url(res.wrappedMkRecovery),
          kdfParams: { ...kdfParams.value },
          mode: 'server',
        })
      }
      pinFailedAttempts.value = 0
      pinLockoutUntil.value = 0
      hasActivePinWrapper.value = hasPin.value

      const vaultStore = useVaultStore()
      await vaultStore.fullSync()
      if (isCapacitorNative()) {
        await refreshBiometricStatus(vaultId.value)
      }

      // Go straight to Home if PIN is already configured; only prompt PIN setup when none exists (e.g. after 5-attempt wipe).
      phase.value = hasPin.value ? 'unlocked' : 'pin-setup'
      return true
    } catch {
      zeroActiveKeys()
      errorMessage.value = 'Invalid Recovery Key'
      return false
    } finally {
      zeroBytes(kek, authKey, mk)
      busy.value = false
    }
  }

  async function unlockWithPasskey(): Promise<boolean> {
    busy.value = true
    errorMessage.value = ''
    let mk: Uint8Array | null = null
    try {
      const result = await cryptoProvider.unlockWithPasskeyPrf(
        passkeyHints.value,
        vaultId.value,
        async (credentialId, prfAuthKey) => {
          const res = await api.createPrfSession(credentialId, prfAuthKey)
          return { wrappedMkPrf: res.wrappedMkPrf, sessionToken: res.sessionToken }
        },
      )
      mk = result.mk
      const subkeys = await deriveVaultSubkeys(mk, vaultId.value)
      zeroActiveKeys()
      activeMk = mk
      mk = null
      activeKEnc = subkeys.kEnc
      activeKIdx = subkeys.kIdx
      activeSessionToken = result.sessionToken
      pinFailedAttempts.value = 0
      pinLockoutUntil.value = 0
      hasActivePinWrapper.value = hasPin.value

      const vaultStore = useVaultStore()
      await vaultStore.fullSync()

      // Always enter Home directly after Passkey unlock.
      phase.value = 'unlocked'
      return true
    } catch {
      zeroActiveKeys()
      errorMessage.value = 'Passkey unlock failed'
      return false
    } finally {
      zeroBytes(mk)
      busy.value = false
    }
  }

  async function persistPinToServerAndDevice(pin: string): Promise<void> {
    if (!activeMk || !vaultId.value) {
      throw new Error('Vault session is not active.')
    }
    const useServer = Boolean(activeSessionToken) && !isLocalOnlyMode.value
    if (!isCapacitorNative() && !useServer) {
      throw new Error('Vault session is not active.')
    }
    let kekPin: Uint8Array | null = null
    let pinAuthKey: Uint8Array | null = null
    try {
      if (useServer) {
        const newSalt = randomBytes(16)
        const derived = await deriveServerPinKeys(pin, newSalt, kdfParams.value)
        kekPin = derived.kekPin
        pinAuthKey = derived.pinAuthKey
        const wrappedMkPin = await wrapMasterKeyForServerPin(activeMk, kekPin, vaultId.value)
        await api.setPin(
          {
            pinSalt: newSalt,
            wrappedMkPin,
            pinAuthKey,
          },
          activeSessionToken,
        )
        pinSalt.value = newSalt
      }
      if (isCapacitorNative()) {
        await cryptoProvider.lockSessionWithPin(pin, activeMk, vaultId.value)
        await refreshBiometricStatus(vaultId.value)
      }
      hasPin.value = true
      hasActivePinWrapper.value = true
      pinRemainingAttempts.value = pinMaxAttempts.value
      pinFailedAttempts.value = 0
      pinLockoutUntil.value = 0
    } finally {
      zeroBytes(kekPin, pinAuthKey)
    }
  }

  async function setupSessionPin(pin: string): Promise<boolean> {
    if (!activeMk || !vaultId.value) {
      phase.value = 'recovery-unlock'
      return false
    }
    busy.value = true
    errorMessage.value = ''
    try {
      await persistPinToServerAndDevice(pin)
      phase.value = 'unlocked'
      useToastStore().show('PIN created')
      return true
    } catch (err) {
      errorMessage.value = err instanceof Error ? err.message : 'Unable to set PIN.'
      return false
    } finally {
      busy.value = false
    }
  }

  async function verifyCurrentPin(currentPin: string): Promise<boolean> {
    if (!vaultId.value || !hasPin.value) return false
    if (Date.now() < pinLockoutUntil.value) return false

    // Offline / local-only verification path on Capacitor Android APK.
    if (
      isCapacitorNative() &&
      (isLocalOnlyMode.value || !isOnline.value || !activeSessionToken || pinSalt.value.byteLength !== 16)
    ) {
      let mk: Uint8Array | null = null
      try {
        mk = await cryptoProvider.unlockSessionWithPin(currentPin, vaultId.value)
        pinFailedAttempts.value = 0
        pinRemainingAttempts.value = pinMaxAttempts.value
        pinLockoutUntil.value = 0
        return true
      } catch (err) {
        const wipedByHardware = err instanceof Error && err.message.includes('WIPED_MAX_ATTEMPTS')
        const nextFails = pinFailedAttempts.value + 1
        pinFailedAttempts.value = nextFails
        if (wipedByHardware || nextFails >= MAX_PIN_ATTEMPTS) {
          await hardLogoutAndWipe(false)
          hasPin.value = false
          hasActivePinWrapper.value = false
          pinRemainingAttempts.value = 0
          errorMessage.value = 'PIN disabled after 5 failed attempts. Unlock with your Recovery Key.'
          return false
        }
        pinRemainingAttempts.value = Math.max(0, MAX_PIN_ATTEMPTS - nextFails)
        const delay = PIN_BACKOFF_MS[Math.min(nextFails, PIN_BACKOFF_MS.length - 1)] ?? 0
        if (delay > 0) {
          pinLockoutUntil.value = Date.now() + delay
        }
        return false
      } finally {
        zeroBytes(mk)
      }
    }

    if (pinSalt.value.byteLength !== 16) return false

    let kekPin: Uint8Array | null = null
    let pinAuthKey: Uint8Array | null = null
    try {
      const derived = await deriveServerPinKeys(currentPin, pinSalt.value, kdfParams.value)
      kekPin = derived.kekPin
      pinAuthKey = derived.pinAuthKey
      const res = await api.createPinSession(pinAuthKey)
      activeSessionToken = res.sessionToken
      pinFailedAttempts.value = 0
      pinRemainingAttempts.value = pinMaxAttempts.value
      pinLockoutUntil.value = 0
      return true
    } catch (err) {
      if (err instanceof ApiProtoError && err.code === ErrorCode.PIN_WIPED) {
        await hardLogoutAndWipe(false)
        hasPin.value = false
        pinRemainingAttempts.value = 0
        errorMessage.value = 'PIN disabled after 5 failed attempts. Unlock with your Recovery Key.'
        return false
      }
      const nextFails = pinFailedAttempts.value + 1
      pinFailedAttempts.value = nextFails
      if (err instanceof ApiProtoError) {
        pinRemainingAttempts.value = parseRemainingAttempts(err.message, pinRemainingAttempts.value)
      }
      const delay = PIN_BACKOFF_MS[Math.min(nextFails, PIN_BACKOFF_MS.length - 1)] ?? 0
      if (delay > 0) {
        pinLockoutUntil.value = Date.now() + delay
      }
      return false
    } finally {
      zeroBytes(kekPin, pinAuthKey)
    }
  }

  async function changeSessionPin(newPin: string): Promise<boolean> {
    if (!activeMk || !vaultId.value) return false
    busy.value = true
    try {
      await persistPinToServerAndDevice(newPin)
      useToastStore().show('PIN updated')
      void useVaultStore().logPinChange()
      return true
    } finally {
      busy.value = false
    }
  }

  async function lockSession(): Promise<void> {
    if (!hasPin.value && !isCapacitorNative()) {
      await hardLogoutAndWipe(false)
      return
    }
    zeroActiveKeys()
    useVaultStore().clearPlaintextState()
    errorMessage.value = ''
    phase.value = 'pin-lock'
  }

  function switchToRecoveryUnlock(): void {
    zeroActiveKeys()
    useVaultStore().clearPlaintextState()
    errorMessage.value = ''
    phase.value = 'recovery-unlock'
  }

  function switchToPinLock(): void {
    if (!hasPin.value) return
    errorMessage.value = ''
    phase.value = 'pin-lock'
  }

  async function unlockSessionWithPin(pin: string): Promise<'ok' | 'wrong' | 'backoff' | 'wiped'> {
    if (!vaultId.value) {
      await hardLogoutAndWipe(false)
      return 'wiped'
    }
    if (Date.now() < pinLockoutUntil.value) {
      return 'backoff'
    }

    // Native offline/local-only path via Android Keystore
    const hwAvailable =
      isCapacitorNative() &&
      (cryptoProvider.hasActivePinWrapper() || (await checkHardwarePinAvailable(vaultId.value)))
    if (
      isCapacitorNative() &&
      hwAvailable &&
      (isLocalOnlyMode.value || !isOnline.value || !serverUrl.value || pinSalt.value.byteLength !== 16)
    ) {
      let restoredMk: Uint8Array | null = null
      try {
        restoredMk = await cryptoProvider.unlockSessionWithPin(pin, vaultId.value)
        const subkeys = await deriveVaultSubkeys(restoredMk, vaultId.value)
        zeroActiveKeys()
        activeMk = restoredMk
        restoredMk = null
        activeKEnc = subkeys.kEnc
        activeKIdx = subkeys.kIdx
        pinFailedAttempts.value = 0
        pinLockoutUntil.value = 0
        errorMessage.value = ''
        phase.value = 'unlocked'
        await useVaultStore().fullSync()
        await refreshBiometricStatus(vaultId.value)
        return 'ok'
      } catch (err) {
        const wipedByHardware = err instanceof Error && err.message.includes('WIPED_MAX_ATTEMPTS')
        const nextFails = pinFailedAttempts.value + 1
        pinFailedAttempts.value = nextFails
        if (wipedByHardware || nextFails >= MAX_PIN_ATTEMPTS) {
          await hardLogoutAndWipe(false)
          hasPin.value = false
          hasActivePinWrapper.value = false
          pinRemainingAttempts.value = 0
          errorMessage.value = 'PIN disabled after 5 failed attempts. Unlock with your Recovery Key.'
          return 'wiped'
        }
        pinRemainingAttempts.value = Math.max(0, MAX_PIN_ATTEMPTS - nextFails)
        const delay = PIN_BACKOFF_MS[Math.min(nextFails, PIN_BACKOFF_MS.length - 1)] ?? 0
        if (delay > 0) {
          pinLockoutUntil.value = Date.now() + delay
        }
        return 'wrong'
      } finally {
        zeroBytes(restoredMk)
      }
    }

    // Server-enforced persistent PIN (atomic 5-attempt wipe on PostgreSQL)
    if (!hasPin.value || pinSalt.value.byteLength !== 16) {
      phase.value = 'recovery-unlock'
      return 'wiped'
    }

    let kekPin: Uint8Array | null = null
    let pinAuthKey: Uint8Array | null = null
    let restoredMk: Uint8Array | null = null
    try {
      const derived = await deriveServerPinKeys(pin, pinSalt.value, kdfParams.value)
      kekPin = derived.kekPin
      pinAuthKey = derived.pinAuthKey

      const res = await api.createPinSession(pinAuthKey)
      restoredMk = await unwrapMasterKeyFromServerPin(res.wrappedMkPin, kekPin, vaultId.value)
      const subkeys = await deriveVaultSubkeys(restoredMk, vaultId.value)

      if (isCapacitorNative()) {
        try {
          await cryptoProvider.lockSessionWithPin(pin, restoredMk, vaultId.value)
        } catch {
          // Non-fatal: server session is already active.
        }
        await refreshBiometricStatus(vaultId.value)
        const existing = readApkLocalMeta()
        if (existing && existing.vaultId === vaultId.value) {
          saveApkLocalMeta({ ...existing, mode: 'server' })
        }
      }

      zeroActiveKeys()
      activeMk = restoredMk
      restoredMk = null
      activeKEnc = subkeys.kEnc
      activeKIdx = subkeys.kIdx
      activeSessionToken = res.sessionToken
      pinFailedAttempts.value = 0
      pinRemainingAttempts.value = pinMaxAttempts.value
      pinLockoutUntil.value = 0
      errorMessage.value = ''
      phase.value = 'unlocked'
      await useVaultStore().fullSync()
      return 'ok'
    } catch (err) {
      if (err instanceof ApiProtoError && err.code === ErrorCode.PIN_WIPED) {
        await hardLogoutAndWipe(false)
        hasPin.value = false
        pinRemainingAttempts.value = 0
        errorMessage.value = 'PIN disabled after 5 failed attempts. Unlock with your Recovery Key.'
        return 'wiped'
      }
      const nextFails = pinFailedAttempts.value + 1
      pinFailedAttempts.value = nextFails
      if (err instanceof ApiProtoError) {
        pinRemainingAttempts.value = parseRemainingAttempts(err.message, pinRemainingAttempts.value)
      }
      const delay = PIN_BACKOFF_MS[Math.min(nextFails, PIN_BACKOFF_MS.length - 1)] ?? 0
      if (delay > 0) {
        pinLockoutUntil.value = Date.now() + delay
      }
      return 'wrong'
    } finally {
      zeroBytes(kekPin, pinAuthKey, restoredMk)
    }
  }

  async function enableBiometricUnlock(): Promise<boolean> {
    if (!isCapacitorNative() || !activeMk || !vaultId.value) return false
    busy.value = true
    errorMessage.value = ''
    try {
      await VaultNativeSecurity.enrollBiometricKey({
        vaultId: vaultId.value,
        mkBase64: bytesToStdBase64(activeMk),
      })
      biometricEnabled.value = true
      biometricAvailable.value = true
      useToastStore().show('Biometric enabled')
      return true
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      if (!msg.includes('BIOMETRIC_CANCELLED')) {
        errorMessage.value = msg.includes('BIOMETRIC_UNAVAILABLE')
          ? 'No strong biometric enrolled on this device.'
          : 'Unable to enable biometric unlock.'
      }
      return false
    } finally {
      busy.value = false
    }
  }

  async function disableBiometricUnlock(): Promise<void> {
    if (!isCapacitorNative() || !vaultId.value) return
    try {
      await VaultNativeSecurity.wipeBiometricKey({ vaultId: vaultId.value })
    } catch {
      // Best-effort cleanup.
    }
    biometricEnabled.value = false
    useToastStore().show('Biometric disabled')
  }

  async function unlockWithBiometric(): Promise<'ok' | 'cancelled' | 'invalidated' | 'error'> {
    if (!isCapacitorNative() || !vaultId.value) return 'error'
    let restoredMk: Uint8Array | null = null
    try {
      const res = await VaultNativeSecurity.unlockWithBiometric({ vaultId: vaultId.value })
      restoredMk = stdBase64ToBytes(res.mkBase64)
      const subkeys = await deriveVaultSubkeys(restoredMk, vaultId.value)

      zeroActiveKeys()
      activeMk = restoredMk
      restoredMk = null
      activeKEnc = subkeys.kEnc
      activeKIdx = subkeys.kIdx
      pinFailedAttempts.value = 0
      pinLockoutUntil.value = 0
      errorMessage.value = ''
      phase.value = 'unlocked'
      await useVaultStore().fullSync()
      return 'ok'
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      if (msg.includes('BIOMETRIC_CANCELLED')) {
        return 'cancelled'
      }
      if (msg.includes('BIOMETRIC_INVALIDATED') || msg.includes('NO_BIOMETRIC_KEY')) {
        biometricEnabled.value = false
        return 'invalidated'
      }
      return 'error'
    } finally {
      zeroBytes(restoredMk)
    }
  }

  async function hardLogoutAndWipe(keepalive = false): Promise<void> {
    const tokenToRevoke = activeSessionToken
    const currentVaultId = vaultId.value
    activeSessionToken = ''
    zeroActiveKeys()
    cryptoProvider.wipeAll()
    if (isCapacitorNative()) {
      biometricEnabled.value = false
      if (currentVaultId) {
        void VaultNativeSecurity.wipeBiometricKey({ vaultId: currentVaultId }).catch(() => {
          // Best-effort cleanup.
        })
      }
      if (!isLocalOnlyMode.value) {
        window.localStorage.removeItem(APK_VAULT_ID_KEY)
      }
    }
    hasActivePinWrapper.value = isCapacitorNative() ? false : hasPin.value
    pinFailedAttempts.value = 0
    pinLockoutUntil.value = 0
    useVaultStore().clearAll()

    if (tokenToRevoke) {
      try {
        await api.logout(tokenToRevoke, keepalive)
      } catch {
        // Session may already be revoked/expired.
      }
    }
    if (phase.value !== 'bootstrap') {
      phase.value = 'recovery-unlock'
    }
  }

  return {
    phase,
    vaultId,
    isBootstrapped,
    kdfParams,
    recoverySalt,
    passkeyHints,
    hasPin,
    pinSalt,
    pinMaxAttempts,
    pinRemainingAttempts,
    hasActivePinWrapper,
    pinFailedAttempts,
    pinLockoutUntil,
    errorMessage,
    busy,
    webAuthnPrfSupported,
    biometricAvailable,
    biometricEnabled,
    isNative,
    isOnline,
    isLocalOnlyMode,
    serverUrl,
    getApiClient,
    getSqliteAdapter,
    getOfflineWorker,
    updateServerUrl,
    getCryptoSession,
    openNativeSetup,
    startLocalOfflineBootstrap,
    connectServerAndDetect,
    init,
    bootstrapVault,
    bootstrapLocalVault,
    enrollPasskey,
    skipPasskeyOffer,
    unlockWithRecoveryKey,
    unlockWithPasskey,
    enableBiometricUnlock,
    disableBiometricUnlock,
    unlockWithBiometric,
    setupSessionPin,
    verifyCurrentPin,
    changeSessionPin,
    lockSession,
    switchToRecoveryUnlock,
    switchToPinLock,
    unlockSessionWithPin,
    hardLogoutAndWipe,
  }
})
