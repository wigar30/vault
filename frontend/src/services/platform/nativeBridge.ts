import { Capacitor, registerPlugin } from '@capacitor/core'
import { Haptics, ImpactStyle } from '@capacitor/haptics'

const API_BASE_URL_KEY = 'vault_api_base_url'

export interface VaultNativeSecurityPlugin {
  wrapMasterKeyWithHardware(options: {
    vaultId: string
    mkBase64: string
    pinKekBase64: string
  }): Promise<void>
  unwrapMasterKeyWithHardware(options: {
    vaultId: string
    pinKekBase64: string
  }): Promise<{ mkBase64: string }>
  hasHardwareKey(options: { vaultId: string }): Promise<{ exists: boolean }>
  wipeHardwareKey(options: { vaultId: string }): Promise<void>
  getBiometricStatus(options: { vaultId: string }): Promise<{ available: boolean; enrolled: boolean }>
  enrollBiometricKey(options: { vaultId: string; mkBase64: string }): Promise<void>
  unlockWithBiometric(options: { vaultId: string }): Promise<{ mkBase64: string }>
  wipeBiometricKey(options: { vaultId: string }): Promise<void>
  copySensitive(options: { text: string }): Promise<{ systemToastShown?: boolean }>
}

export const VaultNativeSecurity = registerPlugin<VaultNativeSecurityPlugin>('VaultNativeSecurity')

export function isCapacitorNative(): boolean {
  return Capacitor.isNativePlatform()
}

export async function triggerLightHaptic(): Promise<void> {
  if (!isCapacitorNative()) return
  try {
    await Haptics.impact({ style: ImpactStyle.Light })
  } catch {
    // Non-fatal on devices without haptic actuator.
  }
}

export function getApiBaseUrl(): string {
  if (!isCapacitorNative()) return ''
  try {
    return (window.localStorage.getItem(API_BASE_URL_KEY) ?? '').replace(/\/+$/, '')
  } catch {
    return ''
  }
}

export function setApiBaseUrl(url: string): void {
  if (!isCapacitorNative()) return
  try {
    const cleaned = url.trim().replace(/\/+$/, '')
    if (cleaned) {
      window.localStorage.setItem(API_BASE_URL_KEY, cleaned)
    } else {
      window.localStorage.removeItem(API_BASE_URL_KEY)
    }
  } catch {
    // Ignore storage errors.
  }
}
