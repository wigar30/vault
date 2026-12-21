package usecase

import (
	"context"
	"time"

	"vault/internal/domain"
)

type TombstoneGCUsecase struct {
	tx    domain.TxManager
	nowFn func() time.Time
}

func NewTombstoneGCUsecase(tx domain.TxManager) *TombstoneGCUsecase {
	return &TombstoneGCUsecase{
		tx:    tx,
		nowFn: time.Now,
	}
}

func (u *TombstoneGCUsecase) PruneExpiredTombstones(ctx context.Context, olderThan time.Duration) (deletedCount int64, newFloor int64, err error) {
	cutoff := u.nowFn().UTC().Add(-olderThan)
	err = u.tx.WithinTx(ctx, func(txCtx context.Context, repos domain.TxRepos) error {
		if err := repos.Sync.AcquireSyncWriteLock(txCtx); err != nil {
			return err
		}
		meta, err := repos.Vault.GetMeta(txCtx)
		if err != nil {
			return err
		}
		count, maxDeletedSync, err := repos.Sync.PruneExpiredTombstones(txCtx, cutoff)
		if err != nil {
			return err
		}
		deletedCount = count
		newFloor = meta.TombstoneFloor
		if maxDeletedSync > newFloor {
			if err := repos.Vault.AdvanceTombstoneFloor(txCtx, maxDeletedSync); err != nil {
				return err
			}
			newFloor = maxDeletedSync
		}
		return nil
	})
	return deletedCount, newFloor, err
}
