import { base64UrlToBytes, parseRecoveryKey, randomBytes, toArrayBuffer, zeroBytes } from './encoding'
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  argon2idDerive,
  buildMetaRecoveryAad,
  buildPrfAad,
  buildRamPinAad,
  buildServerPinAad,
  HKDF_INFO_PIN_AUTH,
  HKDF_INFO_PRF_AUTH,
  HKDF_INFO_PRF_KEK,
  HKDF_INFO_SERVER_AUTH,
  hkdfSha256,
  packWrappedKey,
  unpackWrappedKey,
} from './primitives'
import {
  CryptoIntegrityError,
  RAM_PIN_KDF_PARAMS,
  RECOVERY_KDF_PARAMS,
  type CryptoKeyProvider,
  type KdfParamsConfig,
  type PasskeyEnrollPayload,
  type PasskeyHintItem,
} from './types'

interface PrfExtensionResult {
  prf?: {
    enabled?: boolean
    results?: {
      first?: ArrayBuffer
    }
  }
}

export async function derivePrfSubkeys(
  prfOutput: Uint8Array,
  prfSalt: Uint8Array,
): Promise<{ kekPrf: Uint8Array; prfAuthKey: Uint8Array }> {
  if (prfOutput.byteLength !== 32) {
    throw new CryptoIntegrityError(`WebAuthn PRF output must be 32 bytes, got ${prfOutput.byteLength}`)
  }
  if (prfSalt.byteLength !== 32) {
    throw new CryptoIntegrityError(`WebAuthn PRF salt must be 32 bytes, got ${prfSalt.byteLength}`)
  }
  const [kekPrf, prfAuthKey] = await Promise.all([
    hkdfSha256(prfOutput, prfSalt, HKDF_INFO_PRF_KEK, 32),
    hkdfSha256(prfOutput, prfSalt, HKDF_INFO_PRF_AUTH, 32),
  ])
  return { kekPrf, prfAuthKey }
}

export async function wrapMasterKeyWithPrf(
  mk: Uint8Array,
  kekPrf: Uint8Array,
  vaultId: string,
  credentialId: Uint8Array,
): Promise<Uint8Array> {
  const aad = buildPrfAad(vaultId, credentialId)
  const { nonce, ciphertext } = await aesGcmEncrypt(kekPrf, mk, aad)
  return packWrappedKey(nonce, ciphertext)
}

export async function unwrapMasterKeyWithPrf(
  wrappedMkPrf: Uint8Array,
  kekPrf: Uint8Array,
  vaultId: string,
  credentialId: Uint8Array,
): Promise<Uint8Array> {
  const { nonce, ciphertext } = unpackWrappedKey(wrappedMkPrf)
  const aad = buildPrfAad(vaultId, credentialId)
  return aesGcmDecrypt(kekPrf, nonce, ciphertext, aad)
}

export async function deriveServerPinKeys(
  pin: string,
  pinSalt: Uint8Array,
  params: KdfParamsConfig = RECOVERY_KDF_PARAMS,
): Promise<{ kekPin: Uint8Array; pinAuthKey: Uint8Array }> {
  if (!/^\d{6}$/.test(pin)) {
    throw new CryptoIntegrityError('PIN must be exactly 6 numeric digits')
  }
  if (pinSalt.byteLength !== 16) {
    throw new CryptoIntegrityError(`PIN salt must be 16 bytes, got ${pinSalt.byteLength}`)
  }
  const kekPin = await argon2idDerive(pin, pinSalt, {
    memoryKiB: params.memoryKiB,
    iterations: params.iterations,
    parallelism: params.parallelism,
    hashLength: 32,
  })
  const pinAuthKey = await hkdfSha256(kekPin, pinSalt, HKDF_INFO_PIN_AUTH, 32)
  return { kekPin, pinAuthKey }
}

export async function wrapMasterKeyForServerPin(
  mk: Uint8Array,
  kekPin: Uint8Array,
  vaultId: string,
): Promise<Uint8Array> {
  if (mk.byteLength !== 32) {
    throw new CryptoIntegrityError(`Master key must be 32 bytes, got ${mk.byteLength}`)
  }
  const aad = buildServerPinAad(vaultId)
  const { nonce, ciphertext } = await aesGcmEncrypt(kekPin, mk, aad)
  return packWrappedKey(nonce, ciphertext)
}

export async function unwrapMasterKeyFromServerPin(
  wrappedMkPin: Uint8Array,
  kekPin: Uint8Array,
  vaultId: string,
): Promise<Uint8Array> {
  const { nonce, ciphertext } = unpackWrappedKey(wrappedMkPin)
  const aad = buildServerPinAad(vaultId)
  return aesGcmDecrypt(kekPin, nonce, ciphertext, aad)
}

function getNormalizedRecoveryBytes(recoveryKey: string): Uint8Array {
  return parseRecoveryKey(recoveryKey)
}

export function createWebRamCryptoProvider(): CryptoKeyProvider {
  // Non-reactive closure state ONLY (never exposed on window, Pinia, or browser storage).
  let ramWrappedMk: Uint8Array | null = null
  let ramPinSalt: Uint8Array | null = null
  let ramPinNonce: Uint8Array | null = null

  function clearPinWrapper(): void {
    zeroBytes(ramWrappedMk, ramPinSalt, ramPinNonce)
    ramWrappedMk = null
    ramPinSalt = null
    ramPinNonce = null
  }

  return {
    async deriveRecoveryKeyKEK(
      recoveryKey: string,
      salt: Uint8Array,
      params: KdfParamsConfig = RECOVERY_KDF_PARAMS,
    ): Promise<Uint8Array> {
      const keyBytes = getNormalizedRecoveryBytes(recoveryKey)
      try {
        return await argon2idDerive(keyBytes, salt, {
          memoryKiB: params.memoryKiB,
          iterations: params.iterations,
          parallelism: params.parallelism,
          hashLength: 32,
        })
      } finally {
        zeroBytes(keyBytes)
      }
    },

    async deriveAuthKey(kek: Uint8Array, salt: Uint8Array): Promise<Uint8Array> {
      return hkdfSha256(kek, salt, HKDF_INFO_SERVER_AUTH, 32)
    },

    async wrapMasterKeyWithRecoveryKey(mk: Uint8Array, kek: Uint8Array, vaultId: string): Promise<Uint8Array> {
      if (mk.byteLength !== 32) {
        throw new CryptoIntegrityError(`Master key must be 32 bytes, got ${mk.byteLength}`)
      }
      const aad = buildMetaRecoveryAad(vaultId)
      const { nonce, ciphertext } = await aesGcmEncrypt(kek, mk, aad)
      return packWrappedKey(nonce, ciphertext)
    },

    async unwrapMasterKeyWithRecoveryKey(wrappedMk: Uint8Array, kek: Uint8Array, vaultId: string): Promise<Uint8Array> {
      const { nonce, ciphertext } = unpackWrappedKey(wrappedMk)
      const aad = buildMetaRecoveryAad(vaultId)
      return aesGcmDecrypt(kek, nonce, ciphertext, aad)
    },

    async isWebAuthnPrfSupported(): Promise<boolean> {
      if (typeof window === 'undefined' || !window.PublicKeyCredential) {
        return false
      }
      if (typeof PublicKeyCredential.getClientCapabilities === 'function') {
        try {
          const caps = await PublicKeyCredential.getClientCapabilities()
          if (typeof caps['extension:prf'] === 'boolean') {
            return caps['extension:prf']
          }
        } catch {
          // Fall through to generic capability check.
        }
      }
      return typeof navigator !== 'undefined' && typeof navigator.credentials?.create === 'function'
    },

    async enrollPasskeyPrf(mk: Uint8Array, vaultId: string, label = 'Vault Passkey'): Promise<PasskeyEnrollPayload> {
      if (typeof navigator === 'undefined' || !navigator.credentials?.create) {
        throw new CryptoIntegrityError('WebAuthn is not supported in this browser')
      }
      const prfSalt = randomBytes(32)
      const challenge = randomBytes(32)
      const userId = randomBytes(16)

      const credential = (await navigator.credentials.create({
        publicKey: {
          challenge: toArrayBuffer(challenge),
          rp: { name: 'Vault', id: window.location.hostname },
          user: { id: toArrayBuffer(userId), name: 'vault-owner', displayName: 'Vault Owner' },
          pubKeyCredParams: [
            { type: 'public-key', alg: -7 },
            { type: 'public-key', alg: -257 },
          ],
          authenticatorSelection: {
            residentKey: 'preferred',
            userVerification: 'required',
          },
          extensions: {
            prf: {
              eval: {
                first: toArrayBuffer(prfSalt),
              },
            },
          } as AuthenticationExtensionsClientInputs,
        },
      })) as PublicKeyCredential | null

      if (!credential) {
        throw new CryptoIntegrityError('Passkey creation was cancelled')
      }

      const extResults = credential.getClientExtensionResults() as PrfExtensionResult
      const prfFirst = extResults.prf?.results?.first
      if (!prfFirst || prfFirst.byteLength !== 32) {
        throw new CryptoIntegrityError('Authenticator did not return a 32-byte WebAuthn PRF output')
      }

      const credentialId = new Uint8Array(credential.rawId.slice(0))
      const prfOutput = new Uint8Array(prfFirst.slice(0))
      let kekPrf: Uint8Array | null = null
      try {
        const derived = await derivePrfSubkeys(prfOutput, prfSalt)
        kekPrf = derived.kekPrf
        const wrappedMkPrf = await wrapMasterKeyWithPrf(mk, kekPrf, vaultId, credentialId)
        return {
          credentialId,
          prfSalt,
          wrappedMkPrf,
          prfAuthKey: derived.prfAuthKey,
          label,
        }
      } finally {
        zeroBytes(prfOutput, kekPrf)
      }
    },

    async unlockWithPasskeyPrf(
      passkeyHints: PasskeyHintItem[],
      vaultId: string,
      exchangeFn: (
        credentialId: Uint8Array,
        prfAuthKey: Uint8Array,
      ) => Promise<{ wrappedMkPrf: Uint8Array; sessionToken: string }>,
    ): Promise<{ mk: Uint8Array; sessionToken: string }> {
      if (passkeyHints.length === 0) {
        throw new CryptoIntegrityError('No passkeys enrolled for this vault')
      }
      if (typeof navigator === 'undefined' || !navigator.credentials?.get) {
        throw new CryptoIntegrityError('WebAuthn is not supported in this browser')
      }

      const challenge = randomBytes(32)
      const evalByCredential: Record<string, { first: ArrayBuffer }> = {}
      const allowCredentials: PublicKeyCredentialDescriptor[] = passkeyHints.map((hint) => {
        const b64 = btoa(String.fromCharCode(...hint.credentialId))
          .replace(/\+/g, '-')
          .replace(/\//g, '_')
          .replace(/=+$/, '')
        evalByCredential[b64] = { first: toArrayBuffer(hint.prfSalt) }
        return {
          type: 'public-key',
          id: toArrayBuffer(hint.credentialId),
        }
      })

      const assertion = (await navigator.credentials.get({
        publicKey: {
          challenge: toArrayBuffer(challenge),
          rpId: window.location.hostname,
          allowCredentials,
          userVerification: 'required',
          extensions: {
            prf: {
              evalByCredential,
            },
          } as AuthenticationExtensionsClientInputs,
        },
      })) as PublicKeyCredential | null

      if (!assertion) {
        throw new CryptoIntegrityError('Passkey unlock was cancelled')
      }

      const matchedId = new Uint8Array(assertion.rawId.slice(0))
      const matchedHint = passkeyHints.find(
        (h) => h.credentialId.byteLength === matchedId.byteLength && h.credentialId.every((b, idx) => b === matchedId[idx]),
      ) ?? passkeyHints[0]!

      const extResults = assertion.getClientExtensionResults() as PrfExtensionResult
      const prfFirst = extResults.prf?.results?.first
      if (!prfFirst || prfFirst.byteLength !== 32) {
        throw new CryptoIntegrityError('Authenticator did not return a valid WebAuthn PRF output')
      }

      const prfOutput = new Uint8Array(prfFirst.slice(0))
      let kekPrf: Uint8Array | null = null
      let prfAuthKey: Uint8Array | null = null
      try {
        const derived = await derivePrfSubkeys(prfOutput, matchedHint.prfSalt)
        kekPrf = derived.kekPrf
        prfAuthKey = derived.prfAuthKey
        const { wrappedMkPrf, sessionToken } = await exchangeFn(matchedId, prfAuthKey)
        const mk = await unwrapMasterKeyWithPrf(wrappedMkPrf, kekPrf, vaultId, matchedId)
        return { mk, sessionToken }
      } finally {
        zeroBytes(prfOutput, kekPrf, prfAuthKey)
      }
    },

    async lockSessionWithPin(pin: string, mk: Uint8Array, vaultId: string): Promise<void> {
      if (!/^\d{6}$/.test(pin)) {
        throw new CryptoIntegrityError('Session PIN must be exactly 6 numeric digits')
      }
      if (mk.byteLength !== 32) {
        throw new CryptoIntegrityError(`Master key must be 32 bytes, got ${mk.byteLength}`)
      }
      const newSalt = randomBytes(16)
      const kekPin = await argon2idDerive(pin, newSalt, {
        memoryKiB: RAM_PIN_KDF_PARAMS.memoryKiB,
        iterations: RAM_PIN_KDF_PARAMS.iterations,
        parallelism: RAM_PIN_KDF_PARAMS.parallelism,
        hashLength: 32,
      })
      try {
        const { nonce, ciphertext } = await aesGcmEncrypt(kekPin, mk, buildRamPinAad(vaultId))
        clearPinWrapper()
        ramPinSalt = newSalt
        ramPinNonce = nonce
        ramWrappedMk = ciphertext
      } finally {
        zeroBytes(kekPin)
      }
    },

    async unlockSessionWithPin(pin: string, vaultId: string): Promise<Uint8Array> {
      if (!ramWrappedMk || !ramPinSalt || !ramPinNonce) {
        throw new CryptoIntegrityError('No active RAM PIN wrapper available')
      }
      if (!/^\d{6}$/.test(pin)) {
        throw new CryptoIntegrityError('Session PIN must be exactly 6 numeric digits')
      }
      const kekPin = await argon2idDerive(pin, ramPinSalt, {
        memoryKiB: RAM_PIN_KDF_PARAMS.memoryKiB,
        iterations: RAM_PIN_KDF_PARAMS.iterations,
        parallelism: RAM_PIN_KDF_PARAMS.parallelism,
        hashLength: 32,
      })
      try {
        return await aesGcmDecrypt(kekPin, ramPinNonce, ramWrappedMk, buildRamPinAad(vaultId))
      } finally {
        zeroBytes(kekPin)
      }
    },

    hasActivePinWrapper(): boolean {
      return ramWrappedMk !== null && ramPinSalt !== null && ramPinNonce !== null
    },

    wipeAll(): void {
      clearPinWrapper()
    },
  }
}

export { base64UrlToBytes }
