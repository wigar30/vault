import { create, fromBinary, toBinary, type DescMessage, type MessageInitShape, type MessageShape } from '@bufbuild/protobuf'
import { ErrorCode, ErrorResponseSchema } from '@/gen/vault/v1/error_pb'
import {
  PullDeltaRequestSchema,
  PullDeltaResponseSchema,
  PushMutationsRequestSchema,
  PushMutationsResponseSchema,
  type PullDeltaRequest,
  type PullDeltaResponse,
  type PushMutationsRequest,
  type PushMutationsResponse,
} from '@/gen/vault/v1/sync_pb'
import {
  BootstrapVaultRequestSchema,
  BootstrapVaultResponseSchema,
  CreatePinSessionRequestSchema,
  CreatePinSessionResponseSchema,
  CreatePrfSessionRequestSchema,
  CreatePrfSessionResponseSchema,
  CreateSessionRequestSchema,
  CreateSessionResponseSchema,
  EnrollPasskeyRequestSchema,
  EnrollPasskeyResponseSchema,
  GetVaultMetaResponseSchema,
  LogoutRequestSchema,
  LogoutResponseSchema,
  SetPinRequestSchema,
  SetPinResponseSchema,
  type BootstrapVaultRequest,
  type BootstrapVaultResponse,
  type CreatePinSessionResponse,
  type CreatePrfSessionResponse,
  type CreateSessionResponse,
  type EnrollPasskeyRequest,
  type EnrollPasskeyResponse,
  type GetVaultMetaResponse,
  type LogoutResponse,
  type SetPinRequest,
  type SetPinResponse,
} from '@/gen/vault/v1/vault_pb'
import { toArrayBuffer } from '@/services/crypto/encoding'

export const PROTOBUF_CONTENT_TYPE = 'application/x-protobuf'

export class ApiProtoError extends Error {
  readonly status: number
  readonly code: ErrorCode
  readonly retryAfterSeconds: bigint

  constructor(status: number, code: ErrorCode, message: string, retryAfterSeconds = 0n) {
    super(message)
    this.name = 'ApiProtoError'
    this.status = status
    this.code = code
    this.retryAfterSeconds = retryAfterSeconds
  }
}

export interface VaultApiClient {
  getMeta(): Promise<GetVaultMetaResponse>
  bootstrap(req: MessageInitShape<typeof BootstrapVaultRequestSchema>, bootstrapToken: string): Promise<BootstrapVaultResponse>
  createSession(authKey: Uint8Array): Promise<CreateSessionResponse>
  enrollPasskey(req: MessageInitShape<typeof EnrollPasskeyRequestSchema>, sessionToken: string): Promise<EnrollPasskeyResponse>
  createPrfSession(credentialId: Uint8Array, prfAuthKey: Uint8Array): Promise<CreatePrfSessionResponse>
  setPin(req: MessageInitShape<typeof SetPinRequestSchema>, sessionToken: string): Promise<SetPinResponse>
  createPinSession(pinAuthKey: Uint8Array): Promise<CreatePinSessionResponse>
  logout(sessionToken: string, keepalive?: boolean): Promise<LogoutResponse | void>
  pullDelta(req: MessageInitShape<typeof PullDeltaRequestSchema>, sessionToken: string): Promise<PullDeltaResponse>
  pushMutations(req: MessageInitShape<typeof PushMutationsRequestSchema>, sessionToken: string): Promise<PushMutationsResponse>
}

export function createProtoClient(baseUrl = ''): VaultApiClient {
  async function requestProto<TReq extends DescMessage, TRes extends DescMessage>(
    method: 'GET' | 'POST',
    path: string,
    resSchema: TRes,
    options?: {
      reqSchema?: TReq
      reqInit?: MessageInitShape<TReq>
      token?: string
      extraHeaders?: Record<string, string>
      keepalive?: boolean
    },
  ): Promise<MessageShape<TRes>> {
    const headers: Record<string, string> = {
      Accept: PROTOBUF_CONTENT_TYPE,
      ...(options?.extraHeaders ?? {}),
    }
    if (options?.token) {
      headers.Authorization = `Bearer ${options.token}`
    }
    let body: ArrayBuffer | undefined
    if (options?.reqSchema && options.reqInit !== undefined) {
      headers['Content-Type'] = PROTOBUF_CONTENT_TYPE
      const msg = create(options.reqSchema, options.reqInit)
      body = toArrayBuffer(toBinary(options.reqSchema, msg))
    }

    const res = await fetch(`${baseUrl}${path}`, {
      method,
      headers,
      body,
      keepalive: options?.keepalive,
    })

    const buf = new Uint8Array(await res.arrayBuffer())
    if (!res.ok) {
      try {
        const errMsg = fromBinary(ErrorResponseSchema, buf)
        throw new ApiProtoError(res.status, errMsg.code, errMsg.message || `HTTP ${res.status}`, errMsg.retryAfterSeconds)
      } catch (e) {
        if (e instanceof ApiProtoError) throw e
        throw new ApiProtoError(res.status, ErrorCode.UNSPECIFIED, `HTTP ${res.status}`)
      }
    }

    return fromBinary(resSchema, buf)
  }

  return {
    getMeta() {
      return requestProto('GET', '/api/v1/vault/meta', GetVaultMetaResponseSchema)
    },

    bootstrap(req: MessageInitShape<typeof BootstrapVaultRequestSchema>, bootstrapToken: string) {
      return requestProto('POST', '/api/v1/vault/bootstrap', BootstrapVaultResponseSchema, {
        reqSchema: BootstrapVaultRequestSchema,
        reqInit: req as BootstrapVaultRequest,
        extraHeaders: { 'X-Bootstrap-Token': bootstrapToken },
      })
    },

    createSession(authKey: Uint8Array) {
      return requestProto('POST', '/api/v1/auth/session', CreateSessionResponseSchema, {
        reqSchema: CreateSessionRequestSchema,
        reqInit: { authKey },
      })
    },

    enrollPasskey(req: MessageInitShape<typeof EnrollPasskeyRequestSchema>, sessionToken: string) {
      return requestProto('POST', '/api/v1/auth/passkey/enroll', EnrollPasskeyResponseSchema, {
        reqSchema: EnrollPasskeyRequestSchema,
        reqInit: req as EnrollPasskeyRequest,
        token: sessionToken,
      })
    },

    createPrfSession(credentialId: Uint8Array, prfAuthKey: Uint8Array) {
      return requestProto('POST', '/api/v1/auth/session/prf', CreatePrfSessionResponseSchema, {
        reqSchema: CreatePrfSessionRequestSchema,
        reqInit: { credentialId, prfAuthKey },
      })
    },

    setPin(req: MessageInitShape<typeof SetPinRequestSchema>, sessionToken: string) {
      return requestProto('POST', '/api/v1/auth/pin/set', SetPinResponseSchema, {
        reqSchema: SetPinRequestSchema,
        reqInit: req as SetPinRequest,
        token: sessionToken,
      })
    },

    createPinSession(pinAuthKey: Uint8Array) {
      return requestProto('POST', '/api/v1/auth/session/pin', CreatePinSessionResponseSchema, {
        reqSchema: CreatePinSessionRequestSchema,
        reqInit: { pinAuthKey },
      })
    },

    logout(sessionToken: string, keepalive = false) {
      if (keepalive) {
        const body = toArrayBuffer(toBinary(LogoutRequestSchema, create(LogoutRequestSchema, {})))
        void fetch(`${baseUrl}/api/v1/auth/logout`, {
          method: 'POST',
          keepalive: true,
          headers: {
            'Content-Type': PROTOBUF_CONTENT_TYPE,
            Authorization: `Bearer ${sessionToken}`,
          },
          body,
        }).catch(() => {
          // Best-effort revocation on pagehide/beforeunload.
        })
        return Promise.resolve()
      }
      return requestProto('POST', '/api/v1/auth/logout', LogoutResponseSchema, {
        reqSchema: LogoutRequestSchema,
        reqInit: {},
        token: sessionToken,
      })
    },

    pullDelta(req: MessageInitShape<typeof PullDeltaRequestSchema>, sessionToken: string) {
      return requestProto('POST', '/api/v1/sync/pull', PullDeltaResponseSchema, {
        reqSchema: PullDeltaRequestSchema,
        reqInit: req as PullDeltaRequest,
        token: sessionToken,
      })
    },

    pushMutations(req: MessageInitShape<typeof PushMutationsRequestSchema>, sessionToken: string) {
      return requestProto('POST', '/api/v1/sync/push', PushMutationsResponseSchema, {
        reqSchema: PushMutationsRequestSchema,
        reqInit: req as PushMutationsRequest,
        token: sessionToken,
      })
    },
  }
}
