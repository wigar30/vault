package usecase

import (
	"context"
	"fmt"

	"vault/internal/domain"
)

const (
	defaultPullLimit = 200
	maxPullLimit     = 500
)

type PullDeltaUsecase struct {
	tx domain.TxManager
}

func NewPullDeltaUsecase(tx domain.TxManager) *PullDeltaUsecase {
	return &PullDeltaUsecase{tx: tx}
}

func (u *PullDeltaUsecase) Execute(ctx context.Context, params domain.PullParams) (*domain.PullResult, error) {
	if params.SinceSyncVersion < 0 {
		return nil, fmt.Errorf("%w: since_sync_version cannot be negative", domain.ErrInvalidArgument)
	}
	for _, idx := range params.IdentityBlindIndexes {
		if len(idx) != 32 {
			return nil, fmt.Errorf("%w: identity_blind_index must be 32 bytes", domain.ErrInvalidArgument)
		}
	}

	limit := int(params.Limit)
	if limit <= 0 {
		limit = defaultPullLimit
	}
	if limit > maxPullLimit {
		limit = maxPullLimit
	}
	params.Limit = uint32(limit)

	var result *domain.PullResult
	err := u.tx.WithinReadOnlyRepeatableReadTx(ctx, func(txCtx context.Context, repos domain.TxRepos) error {
		meta, err := repos.Vault.GetMeta(txCtx)
		if err != nil {
			return err
		}

		if params.SinceSyncVersion > 0 && params.SinceSyncVersion < meta.TombstoneFloor {
			return domain.ErrSyncResetRequired
		}

		rows, err := repos.Sync.PullRecords(txCtx, params, limit+1)
		if err != nil {
			return err
		}

		hasMore := false
		if len(rows) > limit {
			hasMore = true
			rows = rows[:limit]
		}

		pageCursor := params.SinceSyncVersion
		for _, r := range rows {
			if r.SyncVersion > pageCursor {
				pageCursor = r.SyncVersion
			}
		}

		result = &domain.PullResult{
			Records:               rows,
			PageCursorSyncVersion: pageCursor,
			LatestSyncVersion:     meta.LatestSyncVersion,
			HasMore:               hasMore,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
