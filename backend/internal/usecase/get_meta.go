package usecase

import (
	"context"
	"errors"

	"vault/internal/domain"
)

type MetaProjection struct {
	VaultID              string
	IsBootstrapped       bool
	KdfParams            domain.KdfParams
	RecoverySalt         []byte
	SchemaVersion        int32
	PasskeyHints         []domain.PasskeyHint
	HasPin               bool
	PinSalt              []byte
	PinMaxAttempts       uint32
	PinRemainingAttempts uint32
}

type GetMetaUsecase struct {
	vault    domain.VaultRepository
	passkeys domain.PasskeyRepository
	pin      domain.PinRepository
}

func NewGetMetaUsecase(vault domain.VaultRepository, passkeys domain.PasskeyRepository, pin domain.PinRepository) *GetMetaUsecase {
	return &GetMetaUsecase{vault: vault, passkeys: passkeys, pin: pin}
}

func (u *GetMetaUsecase) Execute(ctx context.Context) (*MetaProjection, error) {
	meta, err := u.vault.GetMeta(ctx)
	if err != nil {
		if errors.Is(err, domain.ErrNotBootstrapped) {
			return &MetaProjection{IsBootstrapped: false}, nil
		}
		return nil, err
	}

	hints, err := u.passkeys.ListHints(ctx)
	if err != nil {
		return nil, err
	}

	proj := &MetaProjection{
		VaultID:        meta.ID,
		IsBootstrapped: true,
		KdfParams:      meta.KdfParams,
		RecoverySalt:   meta.RecoverySalt,
		SchemaVersion:  meta.SchemaVersion,
		PasskeyHints:   hints,
	}

	if u.pin != nil {
		pinCred, pinErr := u.pin.Get(ctx)
		if pinErr == nil && pinCred != nil {
			rem := pinCred.MaxAttempts - pinCred.FailedAttempts
			if rem < 0 {
				rem = 0
			}
			proj.HasPin = true
			proj.PinSalt = pinCred.PinSalt
			proj.PinMaxAttempts = uint32(pinCred.MaxAttempts)
			proj.PinRemainingAttempts = uint32(rem)
		} else if pinErr != nil && !errors.Is(pinErr, domain.ErrNotFound) {
			return nil, pinErr
		}
	}

	return proj, nil
}
