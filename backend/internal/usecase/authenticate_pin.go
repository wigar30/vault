package usecase

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"vault/internal/domain"
)

type AuthenticatePinResult struct {
	SessionToken string
	ExpiresAt    time.Time
	WrappedMkPin []byte
}

type AuthenticatePinUsecase struct {
	tx         domain.TxManager
	sessionTTL time.Duration
	nowFn      func() time.Time
}

func NewAuthenticatePinUsecase(tx domain.TxManager, sessionTTL time.Duration) *AuthenticatePinUsecase {
	if sessionTTL <= 0 {
		sessionTTL = 12 * time.Hour
	}
	return &AuthenticatePinUsecase{
		tx:         tx,
		sessionTTL: sessionTTL,
		nowFn:      time.Now,
	}
}

func (u *AuthenticatePinUsecase) Execute(ctx context.Context, pinAuthKey []byte) (*AuthenticatePinResult, error) {
	if len(pinAuthKey) != 32 {
		return nil, fmt.Errorf("%w: pin_auth_key must be 32 bytes", domain.ErrInvalidArgument)
	}

	var result *AuthenticatePinResult
	var outcomeErr error

	// Important: return nil from WithinTx on wrong PIN or wipe so the failed_attempts
	// increment and DELETE wipe ALWAYS commit atomically to PostgreSQL.
	txErr := u.tx.WithinTx(ctx, func(txCtx context.Context, repos domain.TxRepos) error {
		pinCred, err := repos.Pin.GetForUpdate(txCtx)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				outcomeErr = domain.ErrPinWiped
				return nil
			}
			return err
		}

		now := u.nowFn().UTC()
		incomingHash := sha256Bytes(pinAuthKey)
		if subtle.ConstantTimeCompare(incomingHash, pinCred.PinAuthVerifierHash) != 1 {
			nextFails := pinCred.FailedAttempts + 1
			if nextFails >= pinCred.MaxAttempts {
				if err := repos.Pin.Delete(txCtx); err != nil {
					return err
				}
				if err := repos.Sessions.RevokeAll(txCtx, now); err != nil {
					return err
				}
				outcomeErr = domain.ErrPinWiped
				return nil
			}
			if err := repos.Pin.UpdateFailedAttempts(txCtx, nextFails, now); err != nil {
				return err
			}
			remaining := pinCred.MaxAttempts - nextFails
			outcomeErr = fmt.Errorf("%w: %d attempts remaining", domain.ErrUnauthorized, remaining)
			return nil
		}

		if pinCred.FailedAttempts != 0 {
			if err := repos.Pin.UpdateFailedAttempts(txCtx, 0, now); err != nil {
				return err
			}
		}

		rawToken, tokenHash, err := generateSessionToken()
		if err != nil {
			return err
		}
		expiresAt := now.Add(u.sessionTTL)
		if err := repos.Sessions.Create(txCtx, domain.AuthSession{
			TokenHash: tokenHash,
			ExpiresAt: expiresAt,
			CreatedAt: now,
		}); err != nil {
			return err
		}

		result = &AuthenticatePinResult{
			SessionToken: rawToken,
			ExpiresAt:    expiresAt,
			WrappedMkPin: pinCred.WrappedMkPin,
		}
		return nil
	})
	if txErr != nil {
		return nil, txErr
	}
	if outcomeErr != nil {
		return nil, outcomeErr
	}
	return result, nil
}
