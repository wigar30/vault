package usecase

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"vault/internal/domain"
)

var errAtomicBatchConflict = errors.New("atomic batch conflict")

type PushMutationsUsecase struct {
	tx    domain.TxManager
	nowFn func() time.Time
}

func NewPushMutationsUsecase(tx domain.TxManager) *PushMutationsUsecase {
	return &PushMutationsUsecase{
		tx:    tx,
		nowFn: time.Now,
	}
}

func validateMutation(m domain.SyncMutation) error {
	if _, err := uuid.Parse(m.ID); err != nil {
		return fmt.Errorf("%w: invalid mutation id", domain.ErrInvalidArgument)
	}
	if !m.RecordType.Valid() {
		return fmt.Errorf("%w: invalid record_type", domain.ErrInvalidArgument)
	}
	if m.RecordType == domain.RecordTypeApplication {
		if _, err := uuid.Parse(m.ParentID); err != nil {
			return fmt.Errorf("%w: application requires valid parent_id UUID", domain.ErrInvalidArgument)
		}
	}
	if len(m.IdentityBlindIndex) != 0 && len(m.IdentityBlindIndex) != 32 {
		return fmt.Errorf("%w: identity_blind_index must be 32 bytes or empty", domain.ErrInvalidArgument)
	}
	if len(m.Nonce) != 12 {
		return fmt.Errorf("%w: nonce must be 12 bytes", domain.ErrInvalidArgument)
	}
	if len(m.Ciphertext) < 16 {
		return fmt.Errorf("%w: ciphertext must include 16-byte GCM tag", domain.ErrInvalidArgument)
	}
	if m.BaseVersion < 0 {
		return fmt.Errorf("%w: base_version cannot be negative", domain.ErrInvalidArgument)
	}
	return nil
}

func (u *PushMutationsUsecase) Execute(ctx context.Context, params domain.PushParams) (*domain.PushResult, error) {
	for _, m := range params.Mutations {
		if err := validateMutation(m); err != nil {
			return nil, err
		}
	}

	now := u.nowFn().UTC()
	out := &domain.PushResult{
		Applied:   make([]domain.AppliedMutation, 0, len(params.Mutations)),
		Conflicts: make([]domain.SyncConflict, 0),
	}

	err := u.tx.WithinTx(ctx, func(txCtx context.Context, repos domain.TxRepos) error {
		// Mandatory lock ordering: acquire advisory xact lock BEFORE any nextval('vault_sync_seq').
		if err := repos.Sync.AcquireSyncWriteLock(txCtx); err != nil {
			return err
		}

		meta, err := repos.Vault.GetMeta(txCtx)
		if err != nil {
			return err
		}
		latestSync := meta.LatestSyncVersion

		if len(params.Mutations) == 0 {
			out.LatestSyncVersion = latestSync
			return nil
		}

		// Track groups created/updated/deleted earlier in the same batch for active parent validation.
		batchGroupActive := make(map[string]bool)

		for _, m := range params.Mutations {
			existing, getErr := repos.Sync.GetRecordByID(txCtx, m.ID)
			if getErr != nil && !errors.Is(getErr, domain.ErrNotFound) {
				return getErr
			}

			// OCC validation
			if m.BaseVersion == 0 && existing != nil {
				out.Conflicts = append(out.Conflicts, domain.SyncConflict{
					ID:              m.ID,
					ExpectedVersion: 0,
					Reason:          domain.ConflictReasonVersionMismatch,
					ServerRecord:    existing,
				})
				continue
			}
			if m.BaseVersion > 0 && existing == nil {
				// NEVER upsert/resurrect a missing or GC'd row.
				out.Conflicts = append(out.Conflicts, domain.SyncConflict{
					ID:              m.ID,
					ExpectedVersion: m.BaseVersion,
					Reason:          domain.ConflictReasonNotFound,
					ServerRecord:    nil,
				})
				continue
			}
			if m.BaseVersion > 0 && existing.Version != m.BaseVersion {
				out.Conflicts = append(out.Conflicts, domain.SyncConflict{
					ID:              m.ID,
					ExpectedVersion: m.BaseVersion,
					Reason:          domain.ConflictReasonVersionMismatch,
					ServerRecord:    existing,
				})
				continue
			}

			// Active parent_id validation for non-deleted APPLICATION mutations.
			if m.RecordType == domain.RecordTypeApplication && !m.IsDeleted {
				active, seen := batchGroupActive[m.ParentID]
				if !seen {
					parentRec, pErr := repos.Sync.GetRecordByID(txCtx, m.ParentID)
					if pErr != nil && !errors.Is(pErr, domain.ErrNotFound) {
						return pErr
					}
					active = parentRec != nil && parentRec.RecordType == domain.RecordTypeIdentityGroup && !parentRec.IsDeleted
				}
				if !active {
					out.Conflicts = append(out.Conflicts, domain.SyncConflict{
						ID:              m.ID,
						ExpectedVersion: m.BaseVersion,
						Reason:          domain.ConflictReasonParentDeleted,
						ServerRecord:    existing,
					})
					continue
				}
			}

			newSyncVersion, err := repos.Sync.NextSyncVersion(txCtx)
			if err != nil {
				return err
			}
			newVersion := m.BaseVersion + 1

			var deletedAt *time.Time
			if m.IsDeleted {
				t := now
				deletedAt = &t
			}

			var blindIdx []byte
			if len(m.IdentityBlindIndex) == 32 {
				blindIdx = m.IdentityBlindIndex
			}

			rec := domain.VaultRecord{
				ID:                 m.ID,
				RecordType:         m.RecordType,
				ParentID:           m.ParentID,
				IdentityBlindIndex: blindIdx,
				Ciphertext:         m.Ciphertext,
				Nonce:              m.Nonce,
				AADVersion:         m.AADVersion,
				Version:            newVersion,
				SyncVersion:        newSyncVersion,
				IsDeleted:          m.IsDeleted,
				DeletedAt:          deletedAt,
				CreatedAt:          now,
				UpdatedAt:          now,
			}
			if rec.AADVersion == 0 {
				rec.AADVersion = 1
			}

			if existing == nil {
				if err := repos.Sync.InsertRecord(txCtx, rec); err != nil {
					return err
				}
			} else {
				rec.CreatedAt = existing.CreatedAt
				if err := repos.Sync.UpdateRecord(txCtx, rec); err != nil {
					return err
				}
			}

			if m.RecordType == domain.RecordTypeIdentityGroup {
				batchGroupActive[m.ID] = !m.IsDeleted
			}

			latestSync = newSyncVersion
			out.Applied = append(out.Applied, domain.AppliedMutation{
				ID:             m.ID,
				NewVersion:     newVersion,
				NewSyncVersion: newSyncVersion,
			})
		}

		if params.AtomicBatch && len(out.Conflicts) > 0 {
			out.Applied = nil
			out.LatestSyncVersion = meta.LatestSyncVersion
			return errAtomicBatchConflict
		}

		if latestSync > meta.LatestSyncVersion {
			if err := repos.Vault.UpdateLatestSyncVersion(txCtx, latestSync); err != nil {
				return err
			}
		}
		out.LatestSyncVersion = latestSync
		return nil
	})
	if err != nil {
		if errors.Is(err, errAtomicBatchConflict) {
			return out, nil
		}
		return nil, err
	}
	return out, nil
}
