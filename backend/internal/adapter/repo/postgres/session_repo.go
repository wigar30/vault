package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"vault/internal/domain"
)

type SessionRepo struct {
	q querier
}

func NewSessionRepo(pool *pgxpool.Pool) *SessionRepo {
	return &SessionRepo{q: pool}
}

func (r *SessionRepo) Create(ctx context.Context, session domain.AuthSession) error {
	_, err := r.q.Exec(ctx, `
		INSERT INTO auth_sessions (token_hash, expires_at, revoked_at, created_at)
		VALUES ($1, $2, NULL, $3)
	`, session.TokenHash, session.ExpiresAt, session.CreatedAt)
	return err
}

func (r *SessionRepo) GetActive(ctx context.Context, tokenHash []byte, now time.Time) (*domain.AuthSession, error) {
	var s domain.AuthSession
	err := r.q.QueryRow(ctx, `
		SELECT token_hash, expires_at, revoked_at, created_at
		FROM auth_sessions
		WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $2
	`, tokenHash, now).Scan(&s.TokenHash, &s.ExpiresAt, &s.RevokedAt, &s.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, domain.ErrUnauthorized
		}
		return nil, err
	}
	return &s, nil
}

func (r *SessionRepo) Revoke(ctx context.Context, tokenHash []byte, revokedAt time.Time) (bool, error) {
	tag, err := r.q.Exec(ctx, `
		UPDATE auth_sessions
		SET revoked_at = COALESCE(revoked_at, $2)
		WHERE token_hash = $1
	`, tokenHash, revokedAt)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (r *SessionRepo) RevokeAll(ctx context.Context, revokedAt time.Time) error {
	_, err := r.q.Exec(ctx, `
		UPDATE auth_sessions
		SET revoked_at = COALESCE(revoked_at, $1)
		WHERE revoked_at IS NULL
	`, revokedAt)
	return err
}
