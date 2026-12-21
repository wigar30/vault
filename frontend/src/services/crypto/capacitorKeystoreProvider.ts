import { VaultNativeSecurity } from '@/services/platform/nativeBridge'
import { base64UrlToBytes, bytesToBase64Url, randomBytes, zeroBytes } from './encoding'
import { argon2idDerive } from './primitives'
import {
  CryptoIntegrityError,
  RAM_PIN_KDF_PARAMS,
  type CryptoKeyProvider,
} from './types'
import { createWebRamCryptoProvider } from './webRamProvider'

const PIN_SALT_STORAGE_PREFIX = 'vault_apk_pin_salt_'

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

function getOrCreatePinSalt(vaultId: string): Uint8Array {
  const key = `${PIN_SALT_STORAGE_PREFIX}${vaultId}`
  const existing = window.localStorage.getItem(key)
  if (existing) {
    return base64UrlToBytes(existing)
  }
  const salt = randomBytes(16)
  window.localStorage.setItem(key, bytesToBase64Url(salt))
  return salt
}

function readPinSalt(vaultId: string): Uint8Array | null {
  const raw = window.localStorage.getItem(`${PIN_SALT_STORAGE_PREFIX}${vaultId}`)
  return raw ? base64UrlToBytes(raw) : null
}

/**
 * Capacitor Android Keystore CryptoKeyProvider.
 * Double-wraps MK using:
 *   1) PIN-derived KEK (Argon2id m=16384, t=2, p=1)
 *   2) Hardware-backed Android Keystore (TEE / StrongBox) AES-256-GCM key
 * Supports cold-start 6-digit PIN unlock offline with 5-attempt hardware wipe.
 */
export function createCapacitorKeystoreProvider(getVaultId: () => string): CryptoKeyProvider {
  const base = createWebRamCryptoProvider()
  let wrapperArmed = false

  return {
    deriveRecoveryKeyKEK: base.deriveRecoveryKeyKEK,
    deriveAuthKey: base.deriveAuthKey,
    wrapMasterKeyWithRecoveryKey: base.wrapMasterKeyWithRecoveryKey,
    unwrapMasterKeyWithRecoveryKey: base.unwrapMasterKeyWithRecoveryKey,
    isWebAuthnPrfSupported: async () => false,
    enrollPasskeyPrf: base.enrollPasskeyPrf,
    unlockWithPasskeyPrf: base.unlockWithPasskeyPrf,

    async lockSessionWithPin(pin: string, mk: Uint8Array, vaultId: string): Promise<void> {
      if (!/^\d{6}$/.test(pin)) {
        throw new CryptoIntegrityError('Session PIN must be exactly 6 numeric digits')
      }
      const salt = getOrCreatePinSalt(vaultId)
      const kekPin = await argon2idDerive(pin, salt, {
        memoryKiB: RAM_PIN_KDF_PARAMS.memoryKiB,
        iterations: RAM_PIN_KDF_PARAMS.iterations,
        parallelism: RAM_PIN_KDF_PARAMS.parallelism,
        hashLength: 32,
      })
      try {
        await VaultNativeSecurity.wrapMasterKeyWithHardware({
          vaultId,
          mkBase64: bytesToStdBase64(mk),
          pinKekBase64: bytesToStdBase64(kekPin),
        })
        wrapperArmed = true
      } finally {
        zeroBytes(kekPin)
      }
    },

    async unlockSessionWithPin(pin: string, vaultId: string): Promise<Uint8Array> {
      const salt = readPinSalt(vaultId)
      if (!salt) {
        throw new CryptoIntegrityError('No hardware PIN wrapper found')
      }
      if (!/^\d{6}$/.test(pin)) {
        throw new CryptoIntegrityError('Session PIN must be exactly 6 numeric digits')
      }
      const kekPin = await argon2idDerive(pin, salt, {
        memoryKiB: RAM_PIN_KDF_PARAMS.memoryKiB,
        iterations: RAM_PIN_KDF_PARAMS.iterations,
        parallelism: RAM_PIN_KDF_PARAMS.parallelism,
        hashLength: 32,
      })
      try {
        const res = await VaultNativeSecurity.unwrapMasterKeyWithHardware({
          vaultId,
          pinKekBase64: bytesToStdBase64(kekPin),
        })
        return stdBase64ToBytes(res.mkBase64)
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        if (msg.includes('WIPED_MAX_ATTEMPTS')) {
          wrapperArmed = false
          window.localStorage.removeItem(`${PIN_SALT_STORAGE_PREFIX}${vaultId}`)
          throw new CryptoIntegrityError('WIPED_MAX_ATTEMPTS')
        }
        throw new CryptoIntegrityError('Invalid hardware PIN')
      } finally {
        zeroBytes(kekPin)
      }
    },

    hasActivePinWrapper(): boolean {
      return wrapperArmed
    },

    wipeAll(): void {
      wrapperArmed = false
      const vaultId = getVaultId()
      if (vaultId) {
        window.localStorage.removeItem(`${PIN_SALT_STORAGE_PREFIX}${vaultId}`)
        void VaultNativeSecurity.wipeHardwareKey({ vaultId }).catch(() => {
          // Best-effort keystore cleanup.
        })
      }
      base.wipeAll()
    },
  }
}

export async function checkHardwarePinAvailable(vaultId: string): Promise<boolean> {
  if (!vaultId) return false
  try {
    const res = await VaultNativeSecurity.hasHardwareKey({ vaultId })
    return Boolean(res.exists)
  } catch {
    return false
  }
}
