package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"vault/internal/domain"
)

type querier interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type TxManager struct {
	pool *pgxpool.Pool
}

func NewTxManager(pool *pgxpool.Pool) *TxManager {
	return &TxManager{pool: pool}
}

func (m *TxManager) WithinTx(ctx context.Context, fn func(ctx context.Context, repos domain.TxRepos) error) error {
	tx, err := m.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	repos := domain.TxRepos{
		Vault:    &VaultRepo{q: tx},
		Passkeys: &PasskeyRepo{q: tx},
		Pin:      &PinRepo{q: tx},
		Sessions: &SessionRepo{q: tx},
		Sync:     &SyncRepo{q: tx},
	}
	if err := fn(ctx, repos); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (m *TxManager) WithinReadOnlyRepeatableReadTx(ctx context.Context, fn func(ctx context.Context, repos domain.TxRepos) error) error {
	tx, err := m.pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel:   pgx.RepeatableRead,
		AccessMode: pgx.ReadOnly,
	})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	repos := domain.TxRepos{
		Vault:    &VaultRepo{q: tx},
		Passkeys: &PasskeyRepo{q: tx},
		Pin:      &PinRepo{q: tx},
		Sessions: &SessionRepo{q: tx},
		Sync:     &SyncRepo{q: tx},
	}
	if err := fn(ctx, repos); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
