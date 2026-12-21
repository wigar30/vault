package postgres

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"vault/internal/domain"
)

type PasskeyRepo struct {
	q querier
}

func NewPasskeyRepo(pool *pgxpool.Pool) *PasskeyRepo {
	return &PasskeyRepo{q: pool}
}

func (r *PasskeyRepo) ListHints(ctx context.Context) ([]domain.PasskeyHint, error) {
	rows, err := r.q.Query(ctx, `
		SELECT credential_id, prf_salt
		FROM passkey_credentials
		ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var hints []domain.PasskeyHint
	for rows.Next() {
		var h domain.PasskeyHint
		if err := rows.Scan(&h.CredentialID, &h.PrfSalt); err != nil {
			return nil, err
		}
		hints = append(hints, h)
	}
	return hints, rows.Err()
}

func (r *PasskeyRepo) GetByCredentialID(ctx context.Context, credentialID []byte) (*domain.PasskeyCredential, error) {
	var c domain.PasskeyCredential
	err := r.q.QueryRow(ctx, `
		SELECT credential_id, prf_salt, wrapped_mk_prf, prf_auth_verifier_hash, label, created_at
		FROM passkey_credentials
		WHERE credential_id = $1
	`, credentialID).Scan(
		&c.CredentialID, &c.PrfSalt, &c.WrappedMkPrf,
		&c.PrfAuthVerifierHash, &c.Label, &c.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	return &c, nil
}

func (r *PasskeyRepo) Save(ctx context.Context, cred domain.PasskeyCredential) error {
	_, err := r.q.Exec(ctx, `
		INSERT INTO passkey_credentials (
			credential_id, prf_salt, wrapped_mk_prf, prf_auth_verifier_hash, label, created_at
		) VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (credential_id) DO UPDATE SET
			prf_salt = EXCLUDED.prf_salt,
			wrapped_mk_prf = EXCLUDED.wrapped_mk_prf,
			prf_auth_verifier_hash = EXCLUDED.prf_auth_verifier_hash,
			label = EXCLUDED.label
	`,
		cred.CredentialID, cred.PrfSalt, cred.WrappedMkPrf,
		cred.PrfAuthVerifierHash, cred.Label, cred.CreatedAt,
	)
	return err
}
