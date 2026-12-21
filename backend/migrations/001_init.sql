-- Sequence monotonik global untuk kursor delta sync
CREATE SEQUENCE IF NOT EXISTS vault_sync_seq START WITH 1 INCREMENT BY 1 NO CYCLE;

-- Metadata single-user vault (maksimal 1 row aktif, dijamin DB singleton constraint)
CREATE TABLE IF NOT EXISTS vault_meta (
    id                  UUID PRIMARY KEY,
    singleton           BOOLEAN NOT NULL UNIQUE DEFAULT TRUE CHECK (singleton),
    kdf_algo            TEXT NOT NULL DEFAULT 'argon2id',
    kdf_params          BYTEA NOT NULL,
    recovery_salt       BYTEA NOT NULL,
    wrapped_mk_recovery BYTEA NOT NULL,
    auth_verifier_hash  BYTEA NOT NULL,
    schema_version      INT NOT NULL DEFAULT 1,
    latest_sync_version BIGINT NOT NULL DEFAULT 0,
    tombstone_floor     BIGINT NOT NULL DEFAULT 0,
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_recovery_salt_len CHECK (octet_length(recovery_salt) = 16),
    CONSTRAINT chk_auth_verifier_len CHECK (octet_length(auth_verifier_hash) = 32)
);

-- Kredensial Passkey WebAuthn PRF (Zero-Knowledge)
CREATE TABLE IF NOT EXISTS passkey_credentials (
    credential_id          BYTEA PRIMARY KEY,
    prf_salt               BYTEA NOT NULL,
    wrapped_mk_prf         BYTEA NOT NULL,
    prf_auth_verifier_hash BYTEA NOT NULL,
    label                  TEXT NOT NULL DEFAULT '',
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_prf_salt_len CHECK (octet_length(prf_salt) = 32),
    CONSTRAINT chk_prf_auth_verifier_len CHECK (octet_length(prf_auth_verifier_hash) = 32)
);

-- Sesi autentikasi server-side agar explicit logout & revokasi bekerja nyata
CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash BYTEA PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires_at ON auth_sessions (expires_at);

-- Tabel sync terpadu untuk semua record terenkripsi:
-- record_type: 1 = IDENTITY_GROUP, 2 = APPLICATION, 3 = CHANGE_HISTORY
CREATE TABLE IF NOT EXISTS vault_records (
    id                   UUID PRIMARY KEY,
    record_type          SMALLINT NOT NULL CHECK (record_type IN (1, 2, 3)),
    parent_id            UUID NULL,
    identity_blind_index BYTEA NULL,
    ciphertext           BYTEA NOT NULL,
    nonce                BYTEA NOT NULL,
    aad_version          SMALLINT NOT NULL DEFAULT 1,
    version              BIGINT NOT NULL DEFAULT 1,
    sync_version         BIGINT NOT NULL UNIQUE,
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

CREATE INDEX IF NOT EXISTS idx_vault_records_sync_version
    ON vault_records (sync_version ASC);

CREATE INDEX IF NOT EXISTS idx_vault_records_blind_idx_sync
    ON vault_records (identity_blind_index, sync_version ASC)
    WHERE identity_blind_index IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_vault_records_tombstone_gc
    ON vault_records (is_deleted, deleted_at)
    WHERE is_deleted = TRUE;
