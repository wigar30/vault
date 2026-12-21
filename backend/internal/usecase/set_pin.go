package usecase

import (
	"context"
	"fmt"
	"time"

	"vault/internal/domain"
)

const DefaultPinMaxAttempts int32 = 5

type SetPinInput struct {
	PinSalt      []byte
	WrappedMkPin []byte
	PinAuthKey   []byte
}

type SetPinUsecase struct {
	pin   domain.PinRepository
	nowFn func() time.Time
}

func NewSetPinUsecase(pin domain.PinRepository) *SetPinUsecase {
	return &SetPinUsecase{
		pin:   pin,
		nowFn: time.Now,
	}
}

func (u *SetPinUsecase) Execute(ctx context.Context, in SetPinInput) error {
	if len(in.PinSalt) != 16 {
		return fmt.Errorf("%w: pin_salt must be 16 bytes", domain.ErrInvalidArgument)
	}
	if len(in.WrappedMkPin) < 28 {
		return fmt.Errorf("%w: wrapped_mk_pin too short", domain.ErrInvalidArgument)
	}
	if len(in.PinAuthKey) != 32 {
		return fmt.Errorf("%w: pin_auth_key must be 32 bytes", domain.ErrInvalidArgument)
	}

	return u.pin.Upsert(ctx, domain.PinCredential{
		PinSalt:             in.PinSalt,
		WrappedMkPin:        in.WrappedMkPin,
		PinAuthVerifierHash: sha256Bytes(in.PinAuthKey),
		FailedAttempts:      0,
		MaxAttempts:         DefaultPinMaxAttempts,
		UpdatedAt:           u.nowFn().UTC(),
	})
}
