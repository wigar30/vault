-- Persistent 6-digit PIN wrapper with strict server-enforced 5-attempt wipe
CREATE TABLE IF NOT EXISTS pin_credentials (
    singleton              BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    pin_salt               BYTEA NOT NULL,
    wrapped_mk_pin         BYTEA NOT NULL,
    pin_auth_verifier_hash BYTEA NOT NULL,
    failed_attempts        INT NOT NULL DEFAULT 0,
    max_attempts           INT NOT NULL DEFAULT 5,
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_pin_salt_len CHECK (octet_length(pin_salt) = 16),
    CONSTRAINT chk_pin_auth_verifier_len CHECK (octet_length(pin_auth_verifier_hash) = 32)
);
