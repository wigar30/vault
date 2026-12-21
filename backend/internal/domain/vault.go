package domain

import "time"

type RecordType int16

const (
	RecordTypeUnspecified   RecordType = 0
	RecordTypeIdentityGroup RecordType = 1
	RecordTypeApplication   RecordType = 2
	RecordTypeChangeHistory RecordType = 3
)

func (r RecordType) Valid() bool {
	return r == RecordTypeIdentityGroup || r == RecordTypeApplication || r == RecordTypeChangeHistory
}

type KdfParams struct {
	Algorithm   string
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint32
}

type VaultMeta struct {
	ID                string
	KdfAlgo           string
	KdfParams         KdfParams
	RecoverySalt      []byte
	WrappedMkRecovery []byte
	AuthVerifierHash  []byte
	SchemaVersion     int32
	LatestSyncVersion int64
	TombstoneFloor    int64
	UpdatedAt         time.Time
}

type PasskeyHint struct {
	CredentialID []byte
	PrfSalt      []byte
}

type PasskeyCredential struct {
	CredentialID        []byte
	PrfSalt             []byte
	WrappedMkPrf        []byte
	PrfAuthVerifierHash []byte
	Label               string
	CreatedAt           time.Time
}

type PinCredential struct {
	PinSalt             []byte
	WrappedMkPin        []byte
	PinAuthVerifierHash []byte
	FailedAttempts      int32
	MaxAttempts         int32
	UpdatedAt           time.Time
}

type AuthSession struct {
	TokenHash []byte
	ExpiresAt time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

type VaultRecord struct {
	ID                 string
	RecordType         RecordType
	ParentID           string
	IdentityBlindIndex []byte
	Ciphertext         []byte
	Nonce              []byte
	AADVersion         uint32
	Version            int64
	SyncVersion        int64
	IsDeleted          bool
	DeletedAt          *time.Time
	CreatedAt          time.Time
	UpdatedAt          time.Time
}
