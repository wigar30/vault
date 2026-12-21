package usecase

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"vault/internal/domain"
)

type AuthenticatePrfResult struct {
	SessionToken string
	ExpiresAt    time.Time
	WrappedMkPrf []byte
}

type AuthenticatePrfUsecase struct {
	passkeys   domain.PasskeyRepository
	sessions   domain.SessionRepository
	sessionTTL time.Duration
	nowFn      func() time.Time
}

func NewAuthenticatePrfUsecase(passkeys domain.PasskeyRepository, sessions domain.SessionRepository, sessionTTL time.Duration) *AuthenticatePrfUsecase {
	if sessionTTL <= 0 {
		sessionTTL = 12 * time.Hour
	}
	return &AuthenticatePrfUsecase{
		passkeys:   passkeys,
		sessions:   sessions,
		sessionTTL: sessionTTL,
		nowFn:      time.Now,
	}
}

func (u *AuthenticatePrfUsecase) Execute(ctx context.Context, credentialID, prfAuthKey []byte) (*AuthenticatePrfResult, error) {
	if len(credentialID) == 0 || len(prfAuthKey) != 32 {
		return nil, fmt.Errorf("%w: invalid passkey credentials", domain.ErrInvalidArgument)
	}

	cred, err := u.passkeys.GetByCredentialID(ctx, credentialID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, domain.ErrUnauthorized
		}
		return nil, err
	}

	incomingHash := sha256Bytes(prfAuthKey)
	if subtle.ConstantTimeCompare(incomingHash, cred.PrfAuthVerifierHash) != 1 {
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

	return &AuthenticatePrfResult{
		SessionToken: rawToken,
		ExpiresAt:    expiresAt,
		WrappedMkPrf: cred.WrappedMkPrf,
	}, nil
}
