package postgres

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"vault/internal/domain"
)

type VaultRepo struct {
	q querier
}

func NewVaultRepo(pool *pgxpool.Pool) *VaultRepo {
	return &VaultRepo{q: pool}
}

func (r *VaultRepo) GetMeta(ctx context.Context) (*domain.VaultMeta, error) {
	var m domain.VaultMeta
	var kdfParamsRaw []byte
	err := r.q.QueryRow(ctx, `
		SELECT id, kdf_algo, kdf_params, recovery_salt, wrapped_mk_recovery,
		       auth_verifier_hash, schema_version, latest_sync_version,
		       tombstone_floor, updated_at
		FROM vault_meta
		LIMIT 1
	`).Scan(
		&m.ID, &m.KdfAlgo, &kdfParamsRaw, &m.RecoverySalt, &m.WrappedMkRecovery,
		&m.AuthVerifierHash, &m.SchemaVersion, &m.LatestSyncVersion,
		&m.TombstoneFloor, &m.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotBootstrapped
		}
		return nil, err
	}
	if err := json.Unmarshal(kdfParamsRaw, &m.KdfParams); err != nil {
		return nil, err
	}
	return &m, nil
}

func (r *VaultRepo) CreateMeta(ctx context.Context, meta domain.VaultMeta) error {
	paramsBytes, err := json.Marshal(meta.KdfParams)
	if err != nil {
		return err
	}
	_, err = r.q.Exec(ctx, `
		INSERT INTO vault_meta (
			id, singleton, kdf_algo, kdf_params, recovery_salt,
			wrapped_mk_recovery, auth_verifier_hash, schema_version,
			latest_sync_version, tombstone_floor, updated_at
		) VALUES ($1, TRUE, $2, $3, $4, $5, $6, $7, $8, $9, $10)
	`,
		meta.ID, meta.KdfAlgo, paramsBytes, meta.RecoverySalt,
		meta.WrappedMkRecovery, meta.AuthVerifierHash, meta.SchemaVersion,
		meta.LatestSyncVersion, meta.TombstoneFloor, meta.UpdatedAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return domain.ErrAlreadyBootstrapped
		}
		return err
	}
	return nil
}

func (r *VaultRepo) UpdateLatestSyncVersion(ctx context.Context, syncVersion int64) error {
	_, err := r.q.Exec(ctx, `
		UPDATE vault_meta
		SET latest_sync_version = GREATEST(latest_sync_version, $1),
		    updated_at = NOW()
	`, syncVersion)
	return err
}

func (r *VaultRepo) AdvanceTombstoneFloor(ctx context.Context, floor int64) error {
	_, err := r.q.Exec(ctx, `
		UPDATE vault_meta
		SET tombstone_floor = GREATEST(tombstone_floor, $1),
		    updated_at = NOW()
	`, floor)
	return err
}
