import { CryptoIntegrityError } from './types'

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

export function uuidToRawBytes(uuid: string): Uint8Array {
  if (!UUID_REGEX.test(uuid)) {
    throw new CryptoIntegrityError(`Invalid canonical UUID format: ${uuid}`)
  }
  const hex = uuid.replace(/-/g, '')
  const out = new Uint8Array(16)
  for (let i = 0; i < 16; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!)
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function base64UrlToBytes(b64url: string): Uint8Array {
  const normalized = b64url.replace(/-/g, '+').replace(/_/g, '/')
  const padLen = (4 - (normalized.length % 4)) % 4
  const padded = normalized + '='.repeat(padLen)
  const binary = atob(padded)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i)
  }
  return out
}

export function encodeBase32NoPad(bytes: Uint8Array): string {
  let bits = 0
  let value = 0
  let out = ''
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i]!
    bits += 8
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31]
  }
  return out
}

export function decodeBase32NoPad(input: string): Uint8Array {
  const cleaned = input.replace(/[-\s]/g, '').toUpperCase()
  if (cleaned.length === 0) {
    throw new CryptoIntegrityError('Empty Base32 recovery key')
  }
  let bits = 0
  let value = 0
  const out: number[] = []
  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i]!
    const idx = BASE32_ALPHABET.indexOf(ch)
    if (idx === -1) {
      throw new CryptoIntegrityError(`Invalid Base32 character: ${ch}`)
    }
    value = (value << 5) | idx
    bits += 5
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255)
      bits -= 8
    }
  }
  return new Uint8Array(out)
}

export function formatBase32Groups(b32: string, groupSize = 4): string {
  const parts: string[] = []
  for (let i = 0; i < b32.length; i += groupSize) {
    parts.push(b32.slice(i, i + groupSize))
  }
  return parts.join('-')
}

export function generateRecoveryKey(): { raw: Uint8Array; formatted: string } {
  const raw = new Uint8Array(32)
  crypto.getRandomValues(raw)
  const b32 = encodeBase32NoPad(raw)
  return { raw, formatted: formatBase32Groups(b32, 4) }
}

export function parseRecoveryKey(formatted: string): Uint8Array {
  const cleaned = formatted.replace(/[-\s]/g, '').toUpperCase()
  if (cleaned.length !== 52) {
    throw new CryptoIntegrityError('Recovery key must be 52 Base32 characters (256-bit)')
  }
  const bytes = decodeBase32NoPad(cleaned)
  if (bytes.length !== 32) {
    throw new CryptoIntegrityError(`Recovery key must decode to 32 bytes, got ${bytes.length}`)
  }
  return bytes
}

export function normalizeIdentity(identity: string): string {
  return identity.trim().toLowerCase().normalize('NFKC')
}

export function utf8Encode(value: string): Uint8Array {
  return new TextEncoder().encode(value)
}

export function utf8Decode(bytes: Uint8Array): string {
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes)
}

export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength)
  copy.set(bytes)
  return copy.buffer
}

export function zeroBytes(...buffers: Array<Uint8Array | null | undefined>): void {
  for (const buf of buffers) {
    if (buf) {
      buf.fill(0)
    }
  }
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length)
  crypto.getRandomValues(out)
  return out
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!
  }
  return diff === 0
}
