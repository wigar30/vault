package domain

import (
	"context"
	"time"
)

type TxRepos struct {
	Vault    VaultRepository
	Passkeys PasskeyRepository
	Pin      PinRepository
	Sessions SessionRepository
	Sync     SyncRepository
}

type TxManager interface {
	WithinTx(ctx context.Context, fn func(ctx context.Context, repos TxRepos) error) error
	WithinReadOnlyRepeatableReadTx(ctx context.Context, fn func(ctx context.Context, repos TxRepos) error) error
}

type VaultRepository interface {
	GetMeta(ctx context.Context) (*VaultMeta, error)
	CreateMeta(ctx context.Context, meta VaultMeta) error
	UpdateLatestSyncVersion(ctx context.Context, syncVersion int64) error
	AdvanceTombstoneFloor(ctx context.Context, floor int64) error
}

type PasskeyRepository interface {
	ListHints(ctx context.Context) ([]PasskeyHint, error)
	GetByCredentialID(ctx context.Context, credentialID []byte) (*PasskeyCredential, error)
	Save(ctx context.Context, cred PasskeyCredential) error
}

type PinRepository interface {
	Get(ctx context.Context) (*PinCredential, error)
	GetForUpdate(ctx context.Context) (*PinCredential, error)
	Upsert(ctx context.Context, cred PinCredential) error
	UpdateFailedAttempts(ctx context.Context, attempts int32, updatedAt time.Time) error
	Delete(ctx context.Context) error
}

type SessionRepository interface {
	Create(ctx context.Context, session AuthSession) error
	GetActive(ctx context.Context, tokenHash []byte, now time.Time) (*AuthSession, error)
	Revoke(ctx context.Context, tokenHash []byte, revokedAt time.Time) (bool, error)
	RevokeAll(ctx context.Context, revokedAt time.Time) error
}

type SyncRepository interface {
	AcquireSyncWriteLock(ctx context.Context) error
	NextSyncVersion(ctx context.Context) (int64, error)
	GetRecordByID(ctx context.Context, id string) (*VaultRecord, error)
	InsertRecord(ctx context.Context, rec VaultRecord) error
	UpdateRecord(ctx context.Context, rec VaultRecord) error
	PullRecords(ctx context.Context, params PullParams, fetchLimit int) ([]VaultRecord, error)
	PruneExpiredTombstones(ctx context.Context, cutoff time.Time) (int64, int64, error)
}
