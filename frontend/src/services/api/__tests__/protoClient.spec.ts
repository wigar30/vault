import { create, toBinary, type DescMessage, type MessageInitShape } from '@bufbuild/protobuf'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ErrorCode, ErrorResponseSchema } from '@/gen/vault/v1/error_pb'
import { PullDeltaResponseSchema, PushMutationsResponseSchema } from '@/gen/vault/v1/sync_pb'
import {
  BootstrapVaultResponseSchema,
  CreatePinSessionResponseSchema,
  CreatePrfSessionResponseSchema,
  CreateSessionResponseSchema,
  EnrollPasskeyResponseSchema,
  GetVaultMetaResponseSchema,
  LogoutResponseSchema,
  SetPinResponseSchema,
} from '@/gen/vault/v1/vault_pb'
import { ApiProtoError, createProtoClient, PROTOBUF_CONTENT_TYPE } from '../protoClient'

function protoResponse<T extends DescMessage>(schema: T, init: MessageInitShape<T>, status = 200): Response {
  const bytes = toBinary(schema, create(schema, init))
  return new Response(bytes, {
    status,
    headers: { 'Content-Type': PROTOBUF_CONTENT_TYPE },
  })
}

describe('protoClient', () => {
  const originalFetch = globalThis.fetch

  beforeEach(() => {
    globalThis.fetch = vi.fn()
  })

  afterEach(() => {
    globalThis.fetch = originalFetch
  })

  it('invokes all 10 protobuf endpoints with proper headers and decodes responses', async () => {
    const fetchMock = vi.mocked(globalThis.fetch)
    const client = createProtoClient('https://vault.example.com')

    fetchMock.mockResolvedValueOnce(
      protoResponse(GetVaultMetaResponseSchema, { isBootstrapped: true, vaultId: 'v-1' }),
    )
    const meta = await client.getMeta()
    expect(meta.isBootstrapped).toBe(true)

    fetchMock.mockResolvedValueOnce(
      protoResponse(BootstrapVaultResponseSchema, { vaultId: 'v-1', sessionToken: 'tok-boot' }),
    )
    const boot = await client.bootstrap(
      {
        vaultId: 'v-1',
        recoverySalt: new Uint8Array(16),
        wrappedMkRecovery: new Uint8Array(32),
        authKey: new Uint8Array(32),
      },
      'secret-boot',
    )
    expect(boot.sessionToken).toBe('tok-boot')
    expect((fetchMock.mock.calls[1]?.[1]?.headers as Record<string, string>)['X-Bootstrap-Token']).toBe('secret-boot')

    fetchMock.mockResolvedValueOnce(
      protoResponse(CreateSessionResponseSchema, { sessionToken: 'tok-sess' }),
    )
    expect((await client.createSession(new Uint8Array(32))).sessionToken).toBe('tok-sess')

    fetchMock.mockResolvedValueOnce(
      protoResponse(EnrollPasskeyResponseSchema, { enrolled: true }),
    )
    expect(
      (
        await client.enrollPasskey(
          {
            credentialId: new Uint8Array([1, 2]),
            prfSalt: new Uint8Array(32),
            wrappedMkPrf: new Uint8Array(32),
            prfAuthKey: new Uint8Array(32),
            label: 'Mac',
          },
          'tok-sess',
        )
      ).enrolled,
    ).toBe(true)

    fetchMock.mockResolvedValueOnce(
      protoResponse(CreatePrfSessionResponseSchema, { sessionToken: 'tok-prf' }),
    )
    expect((await client.createPrfSession(new Uint8Array([1, 2]), new Uint8Array(32))).sessionToken).toBe('tok-prf')

    fetchMock.mockResolvedValueOnce(
      protoResponse(SetPinResponseSchema, { configured: true }),
    )
    expect(
      (
        await client.setPin(
          {
            pinSalt: new Uint8Array(16),
            wrappedMkPin: new Uint8Array(32),
            pinAuthKey: new Uint8Array(32),
          },
          'tok-sess',
        )
      ).configured,
    ).toBe(true)

    fetchMock.mockResolvedValueOnce(
      protoResponse(CreatePinSessionResponseSchema, { sessionToken: 'tok-pin' }),
    )
    expect((await client.createPinSession(new Uint8Array(32))).sessionToken).toBe('tok-pin')

    fetchMock.mockResolvedValueOnce(
      protoResponse(PullDeltaResponseSchema, { latestSyncVersion: 5n, hasMore: false }),
    )
    expect((await client.pullDelta({ sinceSyncVersion: 0n }, 'tok-pin')).latestSyncVersion).toBe(5n)

    fetchMock.mockResolvedValueOnce(
      protoResponse(PushMutationsResponseSchema, { latestSyncVersion: 6n }),
    )
    expect((await client.pushMutations({ mutations: [], atomicBatch: true }, 'tok-pin')).latestSyncVersion).toBe(6n)

    // Standard logout
    fetchMock.mockResolvedValueOnce(protoResponse(LogoutResponseSchema, { revoked: true }))
    expect((await client.logout('tok-pin'))?.revoked).toBe(true)

    // Keepalive logout (including swallowed rejection)
    fetchMock.mockRejectedValueOnce(new Error('network closing'))
    await client.logout('tok-pin', true)
    expect(fetchMock.mock.calls.at(-1)?.[1]?.keepalive).toBe(true)
  })

  it('throws ApiProtoError for protobuf and non-protobuf HTTP error responses', async () => {
    const fetchMock = vi.mocked(globalThis.fetch)
    const client = createProtoClient('')

    fetchMock.mockResolvedValueOnce(
      protoResponse(
        ErrorResponseSchema,
        { code: ErrorCode.PIN_WIPED, message: 'PIN disabled', retryAfterSeconds: 30n },
        401,
      ),
    )
    await expect(client.getMeta()).rejects.toMatchObject({
      name: 'ApiProtoError',
      status: 401,
      code: ErrorCode.PIN_WIPED,
      message: 'PIN disabled',
      retryAfterSeconds: 30n,
    })

    // Non-protobuf body fallback
    fetchMock.mockResolvedValueOnce(new Response(new Uint8Array([0xff, 0xff]), { status: 502 }))
    try {
      await client.getMeta()
      expect.fail('should throw')
    } catch (e) {
      expect(e).toBeInstanceOf(ApiProtoError)
      expect((e as ApiProtoError).status).toBe(502)
      expect((e as ApiProtoError).code).toBe(ErrorCode.UNSPECIFIED)
    }
  })
})
