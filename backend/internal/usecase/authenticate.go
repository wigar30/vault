package usecase

import (
	"context"
	"crypto/subtle"
	"fmt"
	"time"

	"vault/internal/domain"
)

type AuthenticateResult struct {
	SessionToken      string
	ExpiresAt         time.Time
	WrappedMkRecovery []byte
}

type AuthenticateUsecase struct {
	vault      domain.VaultRepository
	sessions   domain.SessionRepository
	sessionTTL time.Duration
	nowFn      func() time.Time
}

func NewAuthenticateUsecase(vault domain.VaultRepository, sessions domain.SessionRepository, sessionTTL time.Duration) *AuthenticateUsecase {
	if sessionTTL <= 0 {
		sessionTTL = 12 * time.Hour
	}
	return &AuthenticateUsecase{
		vault:      vault,
		sessions:   sessions,
		sessionTTL: sessionTTL,
		nowFn:      time.Now,
	}
}

func (u *AuthenticateUsecase) Execute(ctx context.Context, authKey []byte) (*AuthenticateResult, error) {
	if len(authKey) != 32 {
		return nil, fmt.Errorf("%w: auth_key must be 32 bytes", domain.ErrInvalidArgument)
	}

	meta, err := u.vault.GetMeta(ctx)
	if err != nil {
		return nil, err
	}

	incomingHash := sha256Bytes(authKey)
	if subtle.ConstantTimeCompare(incomingHash, meta.AuthVerifierHash) != 1 {
		return nil, domain.ErrUnauthorized
	}

	now := u.nowFn().UTC()
	rawToken, tokenHash, err := generateSessionToken()
	if err != nil {
		return nil, err
	}
	expiresAt := now.Add(u.sessionTTL)

	if err := u.sessions.Create(ctx, domain.AuthSession{
		TokenHash: tokenHash,
		ExpiresAt: expiresAt,
		CreatedAt: now,
	}); err != nil {
		return nil, err
	}

	return &AuthenticateResult{
		SessionToken:      rawToken,
		ExpiresAt:         expiresAt,
		WrappedMkRecovery: meta.WrappedMkRecovery,
	}, nil
}
