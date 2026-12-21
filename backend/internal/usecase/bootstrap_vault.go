package usecase

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"vault/internal/domain"
)

type BootstrapInput struct {
	BootstrapToken    string
	VaultID           string
	KdfParams         domain.KdfParams
	RecoverySalt      []byte
	WrappedMkRecovery []byte
	AuthKey           []byte
}

type BootstrapResult struct {
	VaultID           string
	LatestSyncVersion int64
	SessionToken      string
	ExpiresAt         time.Time
}

type BootstrapVaultUsecase struct {
	tx                    domain.TxManager
	expectedBootstrapTok  string
	sessionTTL            time.Duration
	nowFn                 func() time.Time
}

func NewBootstrapVaultUsecase(tx domain.TxManager, bootstrapToken string, sessionTTL time.Duration) *BootstrapVaultUsecase {
	if sessionTTL <= 0 {
		sessionTTL = 12 * time.Hour
	}
	return &BootstrapVaultUsecase{
		tx:                   tx,
		expectedBootstrapTok: bootstrapToken,
		sessionTTL:           sessionTTL,
		nowFn:                time.Now,
	}
}

func (u *BootstrapVaultUsecase) Execute(ctx context.Context, in BootstrapInput) (*BootstrapResult, error) {
	if u.expectedBootstrapTok == "" {
		return nil, fmt.Errorf("%w: bootstrap token not configured on server", domain.ErrUnauthorized)
	}
	if subtle.ConstantTimeCompare([]byte(in.BootstrapToken), []byte(u.expectedBootstrapTok)) != 1 {
		return nil, fmt.Errorf("%w: invalid bootstrap token", domain.ErrUnauthorized)
	}
	if _, err := uuid.Parse(in.VaultID); err != nil {
		return nil, fmt.Errorf("%w: invalid vault_id", domain.ErrInvalidArgument)
	}
	if in.KdfParams.Algorithm == "" {
		in.KdfParams.Algorithm = "argon2id"
	}
	if len(in.RecoverySalt) != 16 {
		return nil, fmt.Errorf("%w: recovery_salt must be 16 bytes", domain.ErrInvalidArgument)
	}
	if len(in.WrappedMkRecovery) < 28 {
		return nil, fmt.Errorf("%w: wrapped_mk_recovery too short", domain.ErrInvalidArgument)
	}
	if len(in.AuthKey) != 32 {
		return nil, fmt.Errorf("%w: auth_key must be 32 bytes", domain.ErrInvalidArgument)
	}

	now := u.nowFn().UTC()
	authVerifier := sha256Bytes(in.AuthKey)
	rawToken, tokenHash, err := generateSessionToken()
	if err != nil {
		return nil, err
	}
	expiresAt := now.Add(u.sessionTTL)

	err = u.tx.WithinTx(ctx, func(txCtx context.Context, repos domain.TxRepos) error {
		_, getErr := repos.Vault.GetMeta(txCtx)
		if getErr == nil {
			return domain.ErrAlreadyBootstrapped
		}
		if !errors.Is(getErr, domain.ErrNotBootstrapped) {
			return getErr
		}

		meta := domain.VaultMeta{
			ID:                in.VaultID,
			KdfAlgo:           in.KdfParams.Algorithm,
			KdfParams:         in.KdfParams,
			RecoverySalt:      in.RecoverySalt,
			WrappedMkRecovery: in.WrappedMkRecovery,
			AuthVerifierHash:  authVerifier,
			SchemaVersion:     1,
			LatestSyncVersion: 0,
			TombstoneFloor:    0,
			UpdatedAt:         now,
		}
		if err := repos.Vault.CreateMeta(txCtx, meta); err != nil {
			return err
		}

		return repos.Sessions.Create(txCtx, domain.AuthSession{
			TokenHash: tokenHash,
			ExpiresAt: expiresAt,
			CreatedAt: now,
		})
	})
	if err != nil {
		return nil, err
	}

	return &BootstrapResult{
		VaultID:           in.VaultID,
		LatestSyncVersion: 0,
		SessionToken:      rawToken,
		ExpiresAt:         expiresAt,
	}, nil
}
