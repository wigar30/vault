package domain

type ConflictReason int32

const (
	ConflictReasonUnspecified     ConflictReason = 0
	ConflictReasonVersionMismatch ConflictReason = 1
	ConflictReasonParentDeleted   ConflictReason = 2
	ConflictReasonNotFound        ConflictReason = 3
)

type SyncMutation struct {
	ID                 string
	RecordType         RecordType
	ParentID           string
	IdentityBlindIndex []byte
	Ciphertext         []byte
	Nonce              []byte
	AADVersion         uint32
	BaseVersion        int64
	IsDeleted          bool
}

type AppliedMutation struct {
	ID             string
	NewVersion     int64
	NewSyncVersion int64
}

type SyncConflict struct {
	ID              string
	ExpectedVersion int64
	Reason          ConflictReason
	ServerRecord    *VaultRecord
}

type PullParams struct {
	SinceSyncVersion     int64
	IdentityBlindIndexes [][]byte
	IncludeChangeHistory bool
	Limit                uint32
}

type PullResult struct {
	Records               []VaultRecord
	PageCursorSyncVersion int64
	LatestSyncVersion     int64
	HasMore               bool
}

type PushParams struct {
	Mutations   []SyncMutation
	AtomicBatch bool
}

type PushResult struct {
	Applied           []AppliedMutation
	Conflicts         []SyncConflict
	LatestSyncVersion int64
}
