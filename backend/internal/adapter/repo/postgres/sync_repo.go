package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"vault/internal/domain"
)

type SyncRepo struct {
	q querier
}

func NewSyncRepo(pool *pgxpool.Pool) *SyncRepo {
	return &SyncRepo{q: pool}
}

func (r *SyncRepo) AcquireSyncWriteLock(ctx context.Context) error {
	_, err := r.q.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('vault_sync_write'))`)
	return err
}

func (r *SyncRepo) NextSyncVersion(ctx context.Context) (int64, error) {
	var next int64
	if err := r.q.QueryRow(ctx, `SELECT nextval('vault_sync_seq')`).Scan(&next); err != nil {
		return 0, err
	}
	return next, nil
}

func nullableUUID(id string) any {
	if id == "" {
		return nil
	}
	return id
}

func nullableBytes(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

func scanRecord(row pgx.Row) (*domain.VaultRecord, error) {
	var rec domain.VaultRecord
	var parentID *string
	var recType int16
	var aadVer int16
	err := row.Scan(
		&rec.ID, &recType, &parentID, &rec.IdentityBlindIndex,
		&rec.Ciphertext, &rec.Nonce, &aadVer, &rec.Version,
		&rec.SyncVersion, &rec.IsDeleted, &rec.DeletedAt,
		&rec.CreatedAt, &rec.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	rec.RecordType = domain.RecordType(recType)
	rec.AADVersion = uint32(aadVer)
	if parentID != nil {
		rec.ParentID = *parentID
	}
	return &rec, nil
}

func (r *SyncRepo) GetRecordByID(ctx context.Context, id string) (*domain.VaultRecord, error) {
	rec, err := scanRecord(r.q.QueryRow(ctx, `
		SELECT id, record_type, parent_id, identity_blind_index,
		       ciphertext, nonce, aad_version, version,
		       sync_version, is_deleted, deleted_at, created_at, updated_at
		FROM vault_records
		WHERE id = $1
	`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	return rec, nil
}

func (r *SyncRepo) InsertRecord(ctx context.Context, rec domain.VaultRecord) error {
	_, err := r.q.Exec(ctx, `
		INSERT INTO vault_records (
			id, record_type, parent_id, identity_blind_index,
			ciphertext, nonce, aad_version, version,
			sync_version, is_deleted, deleted_at, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
	`,
		rec.ID, int16(rec.RecordType), nullableUUID(rec.ParentID), nullableBytes(rec.IdentityBlindIndex),
		rec.Ciphertext, rec.Nonce, int16(rec.AADVersion), rec.Version,
		rec.SyncVersion, rec.IsDeleted, rec.DeletedAt, rec.CreatedAt, rec.UpdatedAt,
	)
	return err
}

func (r *SyncRepo) UpdateRecord(ctx context.Context, rec domain.VaultRecord) error {
	_, err := r.q.Exec(ctx, `
		UPDATE vault_records
		SET record_type = $2,
		    parent_id = $3,
		    identity_blind_index = $4,
		    ciphertext = $5,
		    nonce = $6,
		    aad_version = $7,
		    version = $8,
		    sync_version = $9,
		    is_deleted = $10,
		    deleted_at = $11,
		    updated_at = $12
		WHERE id = $1
	`,
		rec.ID, int16(rec.RecordType), nullableUUID(rec.ParentID), nullableBytes(rec.IdentityBlindIndex),
		rec.Ciphertext, rec.Nonce, int16(rec.AADVersion), rec.Version,
		rec.SyncVersion, rec.IsDeleted, rec.DeletedAt, rec.UpdatedAt,
	)
	return err
}

func (r *SyncRepo) PullRecords(ctx context.Context, params domain.PullParams, fetchLimit int) ([]domain.VaultRecord, error) {
	var rows pgx.Rows
	var err error

	if len(params.IdentityBlindIndexes) > 0 {
		rows, err = r.q.Query(ctx, `
			SELECT id, record_type, parent_id, identity_blind_index,
			       ciphertext, nonce, aad_version, version,
			       sync_version, is_deleted, deleted_at, created_at, updated_at
			FROM vault_records
			WHERE sync_version > $1
			  AND (
			      identity_blind_index = ANY($2)
			      OR record_type = 1
			      OR ($3::boolean = TRUE AND record_type = 3)
			  )
			ORDER BY sync_version ASC
			LIMIT $4
		`, params.SinceSyncVersion, params.IdentityBlindIndexes, params.IncludeChangeHistory, fetchLimit)
	} else {
		rows, err = r.q.Query(ctx, `
			SELECT id, record_type, parent_id, identity_blind_index,
			       ciphertext, nonce, aad_version, version,
			       sync_version, is_deleted, deleted_at, created_at, updated_at
			FROM vault_records
			WHERE sync_version > $1
			  AND ($2::boolean = TRUE OR record_type <> 3)
			ORDER BY sync_version ASC
			LIMIT $3
		`, params.SinceSyncVersion, params.IncludeChangeHistory, fetchLimit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var results []domain.VaultRecord
	for rows.Next() {
		rec, err := scanRecord(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, *rec)
	}
	return results, rows.Err()
}

func (r *SyncRepo) PruneExpiredTombstones(ctx context.Context, cutoff time.Time) (int64, int64, error) {
	var count int64
	var maxSync *int64
	err := r.q.QueryRow(ctx, `
		WITH deleted AS (
			DELETE FROM vault_records
			WHERE is_deleted = TRUE AND deleted_at < $1
			RETURNING sync_version
		)
		SELECT COUNT(*), MAX(sync_version) FROM deleted
	`, cutoff).Scan(&count, &maxSync)
	if err != nil {
		return 0, 0, err
	}
	if maxSync == nil {
		return count, 0, nil
	}
	return count, *maxSync, nil
}
