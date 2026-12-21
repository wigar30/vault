package usecase

import (
	"context"
	"fmt"
	"time"

	"vault/internal/domain"
)

type EnrollPasskeyInput struct {
	CredentialID []byte
	PrfSalt      []byte
	WrappedMkPrf []byte
	PrfAuthKey   []byte
	Label        string
}

type EnrollPasskeyUsecase struct {
	passkeys domain.PasskeyRepository
	nowFn    func() time.Time
}

func NewEnrollPasskeyUsecase(passkeys domain.PasskeyRepository) *EnrollPasskeyUsecase {
	return &EnrollPasskeyUsecase{
		passkeys: passkeys,
		nowFn:    time.Now,
	}
}

func (u *EnrollPasskeyUsecase) Execute(ctx context.Context, in EnrollPasskeyInput) error {
	if len(in.CredentialID) == 0 || len(in.CredentialID) > 1024 {
		return fmt.Errorf("%w: credential_id length must be 1..1024 bytes", domain.ErrInvalidArgument)
	}
	if len(in.PrfSalt) != 32 {
		return fmt.Errorf("%w: prf_salt must be 32 bytes", domain.ErrInvalidArgument)
	}
	if len(in.WrappedMkPrf) < 28 {
		return fmt.Errorf("%w: wrapped_mk_prf too short", domain.ErrInvalidArgument)
	}
	if len(in.PrfAuthKey) != 32 {
		return fmt.Errorf("%w: prf_auth_key must be 32 bytes", domain.ErrInvalidArgument)
	}
	label := in.Label
	if len(label) > 128 {
		label = label[:128]
	}

	return u.passkeys.Save(ctx, domain.PasskeyCredential{
		CredentialID:        in.CredentialID,
		PrfSalt:             in.PrfSalt,
		WrappedMkPrf:        in.WrappedMkPrf,
		PrfAuthVerifierHash: sha256Bytes(in.PrfAuthKey),
		Label:               label,
		CreatedAt:           u.nowFn().UTC(),
	})
}
