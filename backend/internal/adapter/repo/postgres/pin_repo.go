package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"vault/internal/domain"
)

type PinRepo struct {
	q querier
}

func NewPinRepo(pool *pgxpool.Pool) *PinRepo {
	return &PinRepo{q: pool}
}

func (r *PinRepo) Get(ctx context.Context) (*domain.PinCredential, error) {
	var c domain.PinCredential
	err := r.q.QueryRow(ctx, `
		SELECT pin_salt, wrapped_mk_pin, pin_auth_verifier_hash, failed_attempts, max_attempts, updated_at
		FROM pin_credentials
		WHERE singleton = TRUE
	`).Scan(&c.PinSalt, &c.WrappedMkPin, &c.PinAuthVerifierHash, &c.FailedAttempts, &c.MaxAttempts, &c.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	return &c, nil
}

func (r *PinRepo) GetForUpdate(ctx context.Context) (*domain.PinCredential, error) {
	var c domain.PinCredential
	err := r.q.QueryRow(ctx, `
		SELECT pin_salt, wrapped_mk_pin, pin_auth_verifier_hash, failed_attempts, max_attempts, updated_at
		FROM pin_credentials
		WHERE singleton = TRUE
		FOR UPDATE
	`).Scan(&c.PinSalt, &c.WrappedMkPin, &c.PinAuthVerifierHash, &c.FailedAttempts, &c.MaxAttempts, &c.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	return &c, nil
}

func (r *PinRepo) Upsert(ctx context.Context, cred domain.PinCredential) error {
	_, err := r.q.Exec(ctx, `
		INSERT INTO pin_credentials (
			singleton, pin_salt, wrapped_mk_pin, pin_auth_verifier_hash, failed_attempts, max_attempts, updated_at
		) VALUES (TRUE, $1, $2, $3, $4, $5, $6)
		ON CONFLICT (singleton) DO UPDATE SET
			pin_salt = EXCLUDED.pin_salt,
			wrapped_mk_pin = EXCLUDED.wrapped_mk_pin,
			pin_auth_verifier_hash = EXCLUDED.pin_auth_verifier_hash,
			failed_attempts = 0,
			max_attempts = EXCLUDED.max_attempts,
			updated_at = EXCLUDED.updated_at
	`, cred.PinSalt, cred.WrappedMkPin, cred.PinAuthVerifierHash, cred.FailedAttempts, cred.MaxAttempts, cred.UpdatedAt)
	return err
}

func (r *PinRepo) UpdateFailedAttempts(ctx context.Context, attempts int32, updatedAt time.Time) error {
	_, err := r.q.Exec(ctx, `
		UPDATE pin_credentials
		SET failed_attempts = $1, updated_at = $2
		WHERE singleton = TRUE
	`, attempts, updatedAt)
	return err
}

func (r *PinRepo) Delete(ctx context.Context) error {
	_, err := r.q.Exec(ctx, `DELETE FROM pin_credentials WHERE singleton = TRUE`)
	return err
}
