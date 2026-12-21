# ARCHITECTURE.md — Go + Fiber v3 Clean Architecture, Sync Schema, Protobuf & Capacitor APK

> **Scope:** Arsitektur backend Go + Fiber v3 (`v3.8.0`, default port `8080`), skema PostgreSQL single-user sync-ready, kontrak binary Protobuf (`buf` v2), serta implementasi Phase 5 offline-first SQLite + per-email sync + native security di **Capacitor Android APK** (`frontend/android/`).

---

## 1. Go + Fiber Clean Architecture

Dependency rule ketat: arah ketergantungan **selalu ke dalam** (`adapter/http` & `adapter/repo` → `usecase` → `domain`). Package `internal/domain` **nol import** Fiber, `pgx`, atau Protobuf.

```text
vault-server/
├── cmd/server/
│   └── main.go                       # Bootstrap config, pgxpool, DI wiring, Fiber app, graceful shutdown
├── internal/
│   ├── domain/                       # Pure entities, value objects, domain errors, repo interfaces
│   │   ├── vault.go                  # VaultMeta, PasskeyCredential, AuthSession, RecordType, VaultRecord
│   │   ├── sync.go                   # SyncMutation, AppliedMutation, SyncConflict, PullResult
│   │   ├── errors.go                 # ErrNotBootstrapped, ErrAlreadyBootstrapped, ErrUnauthorized, ErrConflict, ErrSyncResetRequired, ErrRateLimited
│   │   └── repository.go             # VaultRepository, PasskeyRepository, SessionRepository, SyncRepository, TxManager interfaces
│   ├── usecase/                      # Application business rules (framework-agnostic)
│   │   ├── get_meta.go               # Unauthenticated safe metadata projection + public passkey_hints (NO wrapped_mk_recovery / wrapped_mk_prf)
│   │   ├── bootstrap_vault.go        # Verify VAULT_BOOTSTRAP_TOKEN, fail-closed 409 if exists, store SHA-256(auth_key) & issue initial auth_sessions row
│   │   ├── authenticate.go           # ConstantTimeCompare(SHA-256(auth_key), auth_verifier_hash) -> issue session + wrapped_mk_recovery
│   │   ├── enroll_passkey.go         # Authenticated Bearer: save WebAuthn PRF credential_id, prf_salt, wrapped_mk_prf, SHA-256(prf_auth_key)
│   │   ├── authenticate_prf.go       # ConstantTimeCompare(SHA-256(prf_auth_key), prf_auth_verifier_hash) -> issue session + wrapped_mk_prf
│   │   ├── logout.go                 # Revoke active session token in auth_sessions
│   │   ├── pull_delta.go             # REPEATABLE READ READ ONLY snapshot, check tombstone_floor, selective identity_blind_indexes filter, page_cursor_sync_version
│   │   └── push_mutations.go         # Single DB tx: pg_advisory_xact_lock BEFORE nextval('vault_sync_seq'), OCC base_version check, active parent_id check, atomic_batch support
│   ├── adapter/
│   │   ├── http/                     # Fiber HTTP transport & middleware
│   │   │   ├── router.go             # Route registration (/api/v1/*)
│   │   │   ├── protobuf_codec.go     # Strict application/x-protobuf parser/serializer + ErrorResponse envelope
│   │   │   ├── auth_middleware.go    # Bearer token -> SHA-256 lookup in auth_sessions (unrevoked & unexpired)
│   │   │   ├── rate_limit.go         # Limiter per IP/endpoint (/auth/* & /sync/*)
│   │   │   ├── security_headers.go   # Strict CSP, X-Content-Type-Options, Cache-Control: no-store
│   │   │   └── handlers_*.go         # Thin HTTP handlers mapping Protobuf <-> Usecase DTO
│   │   └── repo/postgres/            # pgx/v5 implementations
│   │       ├── tx.go                 # pgx.Tx runner + isolation handling
│   │       ├── vault_repo.go         # vault_meta & auth_sessions queries
│   │       └── sync_repo.go          # vault_records upsert/tombstone, vault_sync_seq, tombstone GC
│   └── infra/
│       ├── config.go                 # Env parsing (DATABASE_URL, VAULT_BOOTSTRAP_TOKEN, TLS/CORS, rate limits)
│       ├── postgres.go               # pgxpool.Pool init & healthcheck
│       ├── logger.go                 # Structured slog (zero secret/token logging)
│       └── gen/proto/vault/v1/       # Generated Go Protobuf structs (google.golang.org/protobuf)
└── proto/vault/v1/                   # buf v2 contracts
```

---

## 2. Skema PostgreSQL Sync-Ready (Single-User)

Dirancang sejak hari pertama untuk sinkronisasi inkremental multi-perangkat (Web sekarang + future Capacitor Android APK SQLite) tanpa perlu migrasi ulang struktur sync inti.

```sql
-- Sequence monotonik global untuk kursor delta sync
CREATE SEQUENCE vault_sync_seq START WITH 1 INCREMENT BY 1 NO CYCLE;

-- Metadata single-user vault (maksimal 1 row aktif, dijamin DB singleton constraint)
CREATE TABLE vault_meta (
    id                  UUID PRIMARY KEY,
    singleton           BOOLEAN NOT NULL UNIQUE DEFAULT TRUE CHECK (singleton),
    kdf_algo            TEXT NOT NULL DEFAULT 'argon2id',
    kdf_params          BYTEA NOT NULL,             -- Protobuf/JSON canonical KDF params (m=65536,t=3,p=1)
    recovery_salt       BYTEA NOT NULL,             -- 16 bytes CSPRNG salt
    wrapped_mk_recovery BYTEA NOT NULL,             -- nonce(12) || AES-256-GCM(MK) || tag(16)
    auth_verifier_hash  BYTEA NOT NULL,             -- SHA-256(auth_key), 32 bytes
    schema_version      INT NOT NULL DEFAULT 1,
    latest_sync_version BIGINT NOT NULL DEFAULT 0,
    tombstone_floor     BIGINT NOT NULL DEFAULT 0,  -- Naik monotonik saat tombstone kedaluwarsa di-prune
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_recovery_salt_len CHECK (octet_length(recovery_salt) = 16),
    CONSTRAINT chk_auth_verifier_len CHECK (octet_length(auth_verifier_hash) = 32)
);

-- Kredensial Passkey WebAuthn PRF (Checkpoint #1 Option B; Zero-Knowledge)
CREATE TABLE passkey_credentials (
    credential_id          BYTEA PRIMARY KEY,       -- Raw WebAuthn credential ID bytes
    prf_salt               BYTEA NOT NULL,          -- 32 bytes CSPRNG salt
    wrapped_mk_prf         BYTEA NOT NULL,          -- nonce(12) || AES-256-GCM(MK, AAD="v1:prf:<vault_id>:<credential_id_b64url>") || tag(16)
    prf_auth_verifier_hash BYTEA NOT NULL,          -- SHA-256(prf_auth_key), 32 bytes
    label                  TEXT NOT NULL DEFAULT '',
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_prf_salt_len CHECK (octet_length(prf_salt) = 32),
    CONSTRAINT chk_prf_auth_verifier_len CHECK (octet_length(prf_auth_verifier_hash) = 32)
);

-- Sesi autentikasi server-side agar explicit logout & revokasi bekerja nyata
CREATE TABLE auth_sessions (
    token_hash BYTEA PRIMARY KEY,                   -- SHA-256(raw_session_token), 32 bytes
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_auth_sessions_expires_at ON auth_sessions (expires_at);

-- Tabel sync terpadu untuk semua record terenkripsi:
-- record_type: 1 = IDENTITY_GROUP, 2 = APPLICATION, 3 = CHANGE_HISTORY
CREATE TABLE vault_records (
    id                   UUID PRIMARY KEY,          -- Client-generated UUIDv7 / UUIDv4
    record_type          SMALLINT NOT NULL CHECK (record_type IN (1, 2, 3)),
    parent_id            UUID NULL,                 -- Menunjuk IDENTITY_GROUP.id untuk APPLICATION
    identity_blind_index BYTEA NULL,                -- 32-byte HMAC-SHA256(K_idx, normalize(identity))
    ciphertext           BYTEA NOT NULL,            -- Encrypted payload + 16-byte GCM tag (berisi parent_id, sort_order & is_deleted terautentikasi; AAD=v1:<record_type>:<uuid>:<aad_version>:<active|deleted>)
    nonce                BYTEA NOT NULL,            -- 12-byte CSPRNG GCM nonce
    aad_version          SMALLINT NOT NULL DEFAULT 1,
    version              BIGINT NOT NULL DEFAULT 1, -- Per-record Optimistic Concurrency Counter
    sync_version         BIGINT NOT NULL UNIQUE,    -- Monotonic cursor dari vault_sync_seq
    is_deleted           BOOLEAN NOT NULL DEFAULT FALSE,
    deleted_at           TIMESTAMPTZ NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_nonce_len CHECK (octet_length(nonce) = 12),
    CONSTRAINT chk_blind_index_len CHECK (
        identity_blind_index IS NULL OR octet_length(identity_blind_index) = 32
    ),
    CONSTRAINT chk_tombstone_consistency CHECK (
        (is_deleted = FALSE AND deleted_at IS NULL) OR
        (is_deleted = TRUE AND deleted_at IS NOT NULL)
    )
);

-- Index untuk delta pull global
CREATE INDEX idx_vault_records_sync_version
    ON vault_records (sync_version ASC);

-- Index untuk selective sync per email/username (APK future & filtered pull)
CREATE INDEX idx_vault_records_blind_idx_sync
    ON vault_records (identity_blind_index, sync_version ASC)
    WHERE identity_blind_index IS NOT NULL;

-- Index untuk bounded tombstone garbage collection
CREATE INDEX idx_vault_records_tombstone_gc
    ON vault_records (is_deleted, deleted_at)
    WHERE is_deleted = TRUE;
```

### Aturan Sync, Tombstone, Blind Index & Conflict Handling

> **Peringatan (Cascading Tombstones & `tombstone_floor`):**
> 1. **Penghapusan `IDENTITY_GROUP`:** Menghapus sebuah `IDENTITY_GROUP` bersifat permanen dan wajib memancarkan cascading tombstones (`is_deleted = TRUE`, `deleted_at = NOW()`, `sync_version` baru) untuk record `IDENTITY_GROUP` tersebut **beserta seluruh child `APPLICATION` di bawahnya** dalam satu transaksi atomik `PushMutations`. Jika tidak dilakukan dalam satu transaksi, perangkat offline lain berisiko meninggalkan aplikasi yatim (*orphan records*) setelah sinkronisasi.
> 2. **Bounded Tombstone GC & `SYNC_RESET_REQUIRED`:** Saat server memangkas tombstone lama (misalnya `deleted_at < NOW() - INTERVAL '90 days'`), server wajib memajukan `vault_meta.tombstone_floor` secara atomik hingga minimal `MAX(sync_version)` dari tombstone yang dihapus. Ketika klien offline lama memanggil `POST /api/v1/sync/pull` dengan `0 < since_sync_version < tombstone_floor`, server **wajib menolak** dengan error `SYNC_RESET_REQUIRED` agar klien tidak diam-diam melewatkan penghapusan historis, dan klien harus melakukan full resync (`since_sync_version = 0`) serta membersihkan cache lokal yang sudah hilang.

1. **PostgreSQL MVCC `sync_version` Lock Ordering & `PullDelta` Snapshot Consistency:**
   - Di dalam transaksi `PushMutations`, server **WAJIB** memanggil `SELECT pg_advisory_xact_lock(hashtext('vault_sync_write'))` **SEBELUM** memanggil `nextval('vault_sync_seq')` untuk mutasi apa pun. Tanpa urutan ini, dua transaksi konkuren bisa mendapat `sync_version` 10 & 11 lalu commit terbalik (11 commit sebelum 10), menyebabkan `PullDelta` melihat 11, memajukan kursor ke 11, lalu melewatkan 10 selamanya.
   - Transaksi `PullDelta` **WAJIB** berjalan dalam `BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY` agar pembacaan `vault_meta` (`tombstone_floor`, `latest_sync_version`) dan `vault_records` berada pada satu snapshot MVCC yang konsisten.
   - Pada `PullDelta`, server mengembalikan `page_cursor_sync_version = max(sync_version)` dari halaman yang dikembalikan (atau `since_sync_version` jika halaman kosong). Klien menyimpan `page_cursor_sync_version` sebagai kursor halaman berikutnya — mencegah bug skip record bila `latest_sync_version` lebih besar dari batas `limit` halaman.
2. **Integritas Multi-Device Sync (`PushMutations` Integrity & `atomic_batch`):**
   - **Active `parent_id` Validation:** Untuk mutasi `APPLICATION` aktif (`is_deleted = FALSE`), `PushMutations` wajib memverifikasi bahwa `parent_id` menunjuk ke record `IDENTITY_GROUP` yang ada dan berstatus `is_deleted = FALSE` (termasuk bila baru dibuat pada batch yang sama). Jika induk sudah dihapus/tidak ada, tolak mutasi dengan `ConflictItem` (`CONFLICT_REASON_PARENT_DELETED`) agar aplikasi yatim (*orphan*) tidak pernah masuk DB.
   - **`atomic_batch = true`:** Wajib diaktifkan klien untuk batch rename `IDENTITY_GROUP` + child `APPLICATION`, pemindahan aplikasi antar grup, serta cascading delete `IDENTITY_GROUP`. Jika satu mutasi gagal validasi OCC atau `PARENT_DELETED`, seluruh transaksi `PushMutations` wajib `ROLLBACK` all-or-nothing sehingga `identity_blind_index` dan tombstones tidak pernah terbelah sebagian.
   - **Reject Missing/GC'd Rows on Update/Delete (`base_version > 0`):** Mutasi dengan `base_version > 0` terhadap `id` yang tidak ditemukan di `vault_records` (misalnya sudah di-prune GC) **WAJIB DITOLAK** sebagai `ConflictItem` (`CONFLICT_REASON_NOT_FOUND`, `server_record` unset) dan **TIDAK BOLEH** melakukan `UPSERT`/resurrect diam-diam.
3. **Per-Email Selective Sync (`identity_blind_index`) & Rename Safety:**
   - Saat menarik dengan `PullDeltaRequest.identity_blind_indexes` tidak kosong, klien **wajib selalu menyinkronkan seluruh header `record_type = IDENTITY_GROUP`** (atau server menyertakan `IDENTITY_GROUP` pada delta pull selektif) sehingga rename grup `old@x.com -> new@x.com` (yang mengganti `identity_blind_index` dari indeks lama ke indeks baru) selalu terdeteksi oleh perangkat yang hanya subscribe indeks lama.
   - Query filter server:
     ```sql
     WHERE sync_version > $1
       AND (
         identity_blind_index = ANY($2)
         OR record_type = 1
         OR ($3::boolean = TRUE AND record_type = 3)
       )
     ORDER BY sync_version ASC
     LIMIT $4
     ```
     (`$3` = `include_change_history`). Hasil mengembalikan semua perubahan header `IDENTITY_GROUP` (untuk deteksi rename/hapus grup) ditambah child `APPLICATION` (serta tombstones-nya) yang cocok dengan `identity_blind_indexes` yang diminta.
4. **Optimistic Concurrency Control (OCC) vs Last-Write-Wins (LWW):**
   - **Default desain: OCC (`base_version == current.version`)**.
   - Mutasi update/delete yang membawa `base_version != current.version` ditolak di `PushMutations`, dan server mengembalikan `ConflictItem { id, expected_version, reason, server_record }` berisi ciphertext terbaru di server (atau `server_record` kosong bila `NOT_FOUND`). Klien mendekripsi `server_record` dan menampilkan/menyelesaikan konflik tanpa silent data loss.
   - **LWW trade-off:** LWW berdasarkan timestamp klien rentan clock skew dan diam-diam menimpa perubahan password baru dari perangkat lain; tetap dibahas di `/grill-me` bila user ingin auto-resolve tanpa prompt.

---

## 3. Kontrak Protobuf Binary over Fiber HTTP

- **Tooling:** `buf` v2 (`buf.yaml`, `buf.gen.yaml`), Go `google.golang.org/protobuf`, Frontend `@bufbuild/protobuf` v2 + `@bufbuild/protoc-gen-es`.
- **Wire format:** Semua request & response memakai `Content-Type: application/x-protobuf` (termasuk error payload memakai `vault.v1.ErrorResponse`).

### `buf.yaml` & `buf.gen.yaml`

```yaml
# buf.yaml
version: v2
modules:
  - path: proto
lint:
  use:
    - STANDARD
breaking:
  use:
    - FILE
```

```yaml
# buf.gen.yaml
version: v2
inputs:
  - directory: proto
plugins:
  - remote: buf.build/protocolbuffers/go
    out: backend/internal/infra/gen/proto
    opt: paths=source_relative
  - remote: buf.build/bufbuild/es:v2.2.5
    out: frontend/src/gen
    opt: target=ts
```
*(Alternatif setara: `out: backend/internal/infra/gen` dengan `opt: module=vault/internal/infra/gen`, sehingga hasil Go selalu mendarat presisi di `backend/internal/infra/gen/proto/vault/v1` sesuai `go_package = "vault/internal/infra/gen/proto/vault/v1;vaultv1"`.)*

### `proto/vault/v1/error.proto`

```protobuf
syntax = "proto3";
package vault.v1;

option go_package = "vault/internal/infra/gen/proto/vault/v1;vaultv1";

enum ErrorCode {
  ERROR_CODE_UNSPECIFIED = 0;
  ERROR_CODE_INVALID_ARGUMENT = 1;
  ERROR_CODE_UNAUTHORIZED = 2;
  ERROR_CODE_NOT_BOOTSTRAPPED = 3;
  ERROR_CODE_ALREADY_BOOTSTRAPPED = 4;
  ERROR_CODE_RATE_LIMITED = 5;
  ERROR_CODE_SYNC_RESET_REQUIRED = 6;
  ERROR_CODE_INTERNAL = 7;
}

message ErrorResponse {
  ErrorCode code = 1;
  string message = 2;
  int64 retry_after_seconds = 3;
}
```

### `proto/vault/v1/vault.proto`

```protobuf
syntax = "proto3";
package vault.v1;

option go_package = "vault/internal/infra/gen/proto/vault/v1;vaultv1";

message KdfParams {
  string algorithm = 1;      // "argon2id"
  uint32 memory_kib = 2;     // 65536
  uint32 iterations = 3;     // 3
  uint32 parallelism = 4;    // 1
}

message PasskeyHint {
  bytes credential_id = 1;
  bytes prf_salt = 2;        // 32 bytes public salt for WebAuthn PRF eval
}

// GET /api/v1/vault/meta (unauthenticated; TIDAK pernah mengandung wrapped_mk_recovery / wrapped_mk_prf / verifier hash)
message GetVaultMetaResponse {
  string vault_id = 1;
  bool is_bootstrapped = 2;
  KdfParams kdf_params = 3;
  bytes recovery_salt = 4;   // 16 bytes
  int32 schema_version = 5;
  repeated PasskeyHint passkey_hints = 6; // Public hints only
}

// POST /api/v1/vault/bootstrap (requires header X-Bootstrap-Token / VAULT_BOOTSTRAP_TOKEN)
message BootstrapVaultRequest {
  string vault_id = 1;
  KdfParams kdf_params = 2;
  bytes recovery_salt = 3;         // 16 bytes
  bytes wrapped_mk_recovery = 4;   // nonce(12) || ciphertext || tag(16)
  bytes auth_key = 5;              // 32 bytes; server hashes via SHA-256 before storing
}

message BootstrapVaultResponse {
  string vault_id = 1;
  int64 latest_sync_version = 2;
  string session_token = 3;        // Sesi awal diterbitkan atomik saat bootstrap sukses
  int64 expires_at_unix = 4;
}

// POST /api/v1/auth/session (Recovery Key)
message CreateSessionRequest {
  bytes auth_key = 1;              // 32 bytes
}

message CreateSessionResponse {
  string session_token = 1;
  int64 expires_at_unix = 2;
  bytes wrapped_mk_recovery = 3;   // Dikembalikan HANYA setelah auth sukses
}

// POST /api/v1/auth/passkey/enroll (Bearer session_token)
message EnrollPasskeyRequest {
  bytes credential_id = 1;         // Raw WebAuthn credential ID
  bytes prf_salt = 2;              // 32 bytes CSPRNG
  bytes wrapped_mk_prf = 3;        // nonce(12) || AES-256-GCM(MK) || tag(16)
  bytes prf_auth_key = 4;          // 32 bytes; server hashes via SHA-256 before storing
  string label = 5;
}

message EnrollPasskeyResponse {
  bool enrolled = 1;
}

// POST /api/v1/auth/session/prf (WebAuthn PRF Passkey, public + rate-limited)
message CreatePrfSessionRequest {
  bytes credential_id = 1;
  bytes prf_auth_key = 2;          // 32 bytes
}

message CreatePrfSessionResponse {
  string session_token = 1;
  int64 expires_at_unix = 2;
  bytes wrapped_mk_prf = 3;        // Dikembalikan HANYA setelah auth sukses
}

// POST /api/v1/auth/logout
message LogoutRequest {}
message LogoutResponse {
  bool revoked = 1;
}
```

### `proto/vault/v1/sync.proto`

```protobuf
syntax = "proto3";
package vault.v1;

option go_package = "vault/internal/infra/gen/proto/vault/v1;vaultv1";

enum RecordType {
  RECORD_TYPE_UNSPECIFIED = 0;
  RECORD_TYPE_IDENTITY_GROUP = 1;
  RECORD_TYPE_APPLICATION = 2;
  RECORD_TYPE_CHANGE_HISTORY = 3;
}

enum ConflictReason {
  CONFLICT_REASON_UNSPECIFIED = 0;
  CONFLICT_REASON_VERSION_MISMATCH = 1;
  CONFLICT_REASON_PARENT_DELETED = 2;
  CONFLICT_REASON_NOT_FOUND = 3;
}

message EncryptedRecord {
  string id = 1;                     // UUID
  RecordType record_type = 2;
  string parent_id = 3;              // Kosong jika bukan APPLICATION
  bytes identity_blind_index = 4;    // 32 bytes HMAC-SHA256 atau kosong untuk CHANGE_HISTORY
  bytes ciphertext = 5;              // AES-256-GCM ciphertext + tag; AAD=v1:<record_type>:<uuid>:<aad_version>:<active|deleted>
  bytes nonce = 6;                   // 12 bytes CSPRNG
  uint32 aad_version = 7;
  int64 version = 8;                 // OCC record version
  int64 sync_version = 9;            // Server monotonic sync cursor
  bool is_deleted = 10;
  int64 deleted_at_unix = 11;
  int64 created_at_unix = 12;
  int64 updated_at_unix = 13;
}

// POST /api/v1/sync/pull
message PullDeltaRequest {
  int64 since_sync_version = 1;
  repeated bytes identity_blind_indexes = 2; // Kosong = tarik semua record
  bool include_change_history = 3;
  uint32 limit = 4;                          // Default/max server-enforced (mis. 200)
}

message PullDeltaResponse {
  repeated EncryptedRecord records = 1;
  int64 page_cursor_sync_version = 2;        // max(sync_version) pada halaman ini
  int64 latest_sync_version = 3;
  bool has_more = 4;
}

message SyncMutation {
  string id = 1;
  RecordType record_type = 2;
  string parent_id = 3;
  bytes identity_blind_index = 4;
  bytes ciphertext = 5;
  bytes nonce = 6;
  uint32 aad_version = 7;
  int64 base_version = 8;            // 0 untuk create; >0 untuk update/tombstone
  bool is_deleted = 9;
}

// POST /api/v1/sync/push
message PushMutationsRequest {
  repeated SyncMutation mutations = 1;
  bool atomic_batch = 2;             // true = rollback seluruh tx bila ada OCC/parent conflict (wajib utk rename/move/cascade delete)
}

message AppliedMutation {
  string id = 1;
  int64 new_version = 2;
  int64 new_sync_version = 3;
}

message ConflictItem {
  string id = 1;
  int64 expected_version = 2;
  ConflictReason reason = 3;
  EncryptedRecord server_record = 4; // Ciphertext terbaru di server (unset jika CONFLICT_REASON_NOT_FOUND)
}

message PushMutationsResponse {
  repeated AppliedMutation applied = 1;
  repeated ConflictItem conflicts = 2;
  int64 latest_sync_version = 3;
}
```

### Ringkasan Endpoint HTTP Fiber

| Endpoint | Auth | Request Body | Response Body | Aturan Keamanan Kunci |
|---|---|---|---|---|
| `GET /api/v1/vault/meta` | Public | — | `GetVaultMetaResponse` | **TIDAK pernah** sertakan `wrapped_mk_recovery`, `wrapped_mk_prf`, atau verifier hash (`passkey_hints` publik saja). |
| `POST /api/v1/vault/bootstrap` | `X-Bootstrap-Token` (`VAULT_BOOTSTRAP_TOKEN`) | `BootstrapVaultRequest` | `BootstrapVaultResponse` | Fail-closed `409 Conflict` (`ERROR_CODE_ALREADY_BOOTSTRAPPED`) via `singleton` constraint jika `vault_meta` sudah ada; atomik insert initial `auth_sessions` & return `session_token`. |
| `POST /api/v1/auth/session` | Public + Rate Limit | `CreateSessionRequest` | `CreateSessionResponse` | `subtle.ConstantTimeCompare` atas `SHA-256(auth_key)`; return `wrapped_mk_recovery` hanya jika valid. |
| `POST /api/v1/auth/passkey/enroll` | Bearer `session_token` | `EnrollPasskeyRequest` | `EnrollPasskeyResponse` | Simpan `credential_id`, `prf_salt`, `wrapped_mk_prf`, `SHA-256(prf_auth_key)` di `passkey_credentials`. |
| `POST /api/v1/auth/session/prf` | Public + Rate Limit | `CreatePrfSessionRequest` | `CreatePrfSessionResponse` | `subtle.ConstantTimeCompare` atas `SHA-256(prf_auth_key)`; return `wrapped_mk_prf` hanya jika valid. |
| `POST /api/v1/auth/logout` | Bearer `session_token` | `LogoutRequest` | `LogoutResponse` | Set `revoked_at = NOW()` di `auth_sessions`; pada close Web wajib pakai `fetch(..., { method: 'POST', keepalive: true, headers: { Authorization: ... } })` (BUKAN `navigator.sendBeacon` karena tidak mendukung header `Authorization: Bearer`). |
| `POST /api/v1/sync/pull` | Bearer `session_token` | `PullDeltaRequest` | `PullDeltaResponse` | `REPEATABLE READ READ ONLY` snapshot; jika `0 < since_sync_version < tombstone_floor` → `409` dengan `ERROR_CODE_SYNC_RESET_REQUIRED`. |
| `POST /api/v1/sync/push` | Bearer `session_token` | `PushMutationsRequest` | `PushMutationsResponse` | `pg_advisory_xact_lock` sebelum `nextval('vault_sync_seq')`; OCC & `base_version > 0` check; validasi active `parent_id`; `atomic_batch` all-or-nothing. |

---

## 4. Capacitor Android APK Offline-First SQLite & Per-Email Sync Gap Analysis

### 4.1 APK Readiness Gap Matrix (Now vs Deferred APK Phase)

| Area | Harus Dirancang & Dibangun SEKARANG (Web + Go Backend) | Masih Kurang / Ditunda untuk Fase APK (`Capacitor Android`) |
|---|---|---|
| **Identitas Record** | Client-generated UUIDv7/UUIDv4 agar offline insert di APK nanti bebas tabrakan PK. | Tidak ada gap (sudah tertutup sejak fase Web). |
| **Delta Sync & Tombstones** | `sync_version` (`vault_sync_seq`), `is_deleted`, `deleted_at`, `tombstone_floor`, `SYNC_RESET_REQUIRED`, `page_cursor_sync_version`. | Background sync worker APK (Android WorkManager + `@capacitor/network` listener + exponential retry). |
| **Per-Email Selective Sync** | `identity_blind_index = HMAC-SHA256(K_idx, normalize(identity))` di `vault_records` + filter `PullDeltaRequest.identity_blind_indexes` + atomic rename/move batch re-encryption. | UI & local config di APK untuk memilih subset `identity_blind_indexes` yang disinkronkan/di-cache per perangkat. |
| **Conflict Handling** | `version` (OCC) + `ConflictItem` dengan `server_record` di `PushMutationsResponse`. | UI resolusi konflik di klien APK saat mutasi offline di outbox bertabrakan dengan server (`Keep Local` / `Use Server` / `Merge`). |
| **Kriptografi & KDF** | `Argon2id` deterministik (`m=65536, t=3, p=1`) + abstraksi TypeScript `CryptoKeyProvider` & `StorageAdapter`. | Plugin native Android Keystore (TEE / StrongBox) + `BiometricPrompt` agar 6-digit PIN bisa unlock cold-start offline tanpa simpan PIN-wrapped MK mentah di disk. |
| **Local Offline Storage** | Abstraksi `StorageAdapter` (Web memakai in-memory store saja; zero `localStorage`/`IndexedDB` untuk secrets). | Mesin SQLite lokal via `@capacitor-community/sqlite` (dengan SQLCipher atau enkripsi baris `AES-256-GCM`) + tabel `local_records`, `outbox_mutations`, `sync_checkpoints`. |
| **APK Shell & Lifecycle** | `AUTO_LOCK_MS = 300_000` + lock on `pagehide`/`beforeunload`. | Proyek Capacitor 6/7 (`capacitor.config.ts`, `android/`), hook `@capacitor/app` (`pause`/`appStateChange` lock), `FLAG_SECURE` cegah screenshot/recents preview, Android sensitive clipboard flag (`ClipDescription.EXTRA_IS_SENSITIVE`). |

### 4.2 Target Skema SQLite Lokal APK (Preview Desain Masa Depan)

Disiapkan kompatibel 1:1 dengan `vault.v1.EncryptedRecord` agar sinkronisasi offline-first per email/username di fase APK tinggal mengimplementasikan `SqliteStorageAdapter`:

```sql
-- Preview skema SQLite lokal untuk Fase 5 (Capacitor APK) — belum dibuat di disk sekarang
CREATE TABLE local_records (
    id                   TEXT PRIMARY KEY,
    record_type          INTEGER NOT NULL,
    parent_id            TEXT NULL,
    identity_blind_index BLOB NULL,
    ciphertext           BLOB NOT NULL,
    nonce                BLOB NOT NULL,
    aad_version          INTEGER NOT NULL,
    version              INTEGER NOT NULL,
    sync_version         INTEGER NOT NULL,
    is_deleted           INTEGER NOT NULL DEFAULT 0,
    deleted_at_unix      INTEGER NULL,
    updated_at_unix      INTEGER NOT NULL
);

CREATE TABLE outbox_mutations (
    seq                  INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id            TEXT NOT NULL,
    record_type          INTEGER NOT NULL,
    parent_id            TEXT NULL,
    identity_blind_index BLOB NULL,
    ciphertext           BLOB NOT NULL,
    nonce                BLOB NOT NULL,
    aad_version          INTEGER NOT NULL,
    base_version         INTEGER NOT NULL,
    is_deleted           INTEGER NOT NULL,
    created_at_unix      INTEGER NOT NULL
);

CREATE TABLE sync_checkpoints (
    scope_key            TEXT PRIMARY KEY,          -- 'global' atau hex(identity_blind_index)
    last_sync_version    INTEGER NOT NULL DEFAULT 0,
    updated_at_unix      INTEGER NOT NULL
);
```

### 4.3 Alur Per-Email Offline-First Sync (Target APK)

1. Klien APK memilih grup email/username aktif (atau semua) dan menurunkan `identity_blind_index` memakai `K_idx`.
2. Saat online, APK flush `outbox_mutations` berurutan via `POST /api/v1/sync/push`; jika ada `ConflictItem`, pindahkan ke conflict queue untuk resolusi user.
3. APK memanggil `POST /api/v1/sync/pull` dengan `since_sync_version` dari `sync_checkpoints` dan `identity_blind_indexes` yang dilanggani; upsert ke `local_records` selama `has_more == true` memakai `page_cursor_sync_version`.
4. Jika server balas `ERROR_CODE_SYNC_RESET_REQUIRED`, APK reset `last_sync_version = 0`, tarik full snapshot terfilter, lalu hapus `local_records` yatim yang tidak muncul lagi (kecuali yang masih punya pending `outbox_mutations`).
