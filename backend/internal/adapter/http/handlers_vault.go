package httpadapter

import (
	"github.com/gofiber/fiber/v3"

	"vault/internal/domain"
	vaultv1 "vault/internal/infra/gen/proto/vault/v1"
	"vault/internal/usecase"
)

type VaultHandler struct {
	getMeta   *usecase.GetMetaUsecase
	bootstrap *usecase.BootstrapVaultUsecase
}

func NewVaultHandler(getMeta *usecase.GetMetaUsecase, bootstrap *usecase.BootstrapVaultUsecase) *VaultHandler {
	return &VaultHandler{getMeta: getMeta, bootstrap: bootstrap}
}

func (h *VaultHandler) GetMeta(c fiber.Ctx) error {
	proj, err := h.getMeta.Execute(c.Context())
	if err != nil {
		return WriteProtoError(c, err, 0)
	}

	resp := &vaultv1.GetVaultMetaResponse{
		VaultId:              proj.VaultID,
		IsBootstrapped:       proj.IsBootstrapped,
		RecoverySalt:         proj.RecoverySalt,
		SchemaVersion:        proj.SchemaVersion,
		HasPin:               proj.HasPin,
		PinSalt:              proj.PinSalt,
		PinMaxAttempts:       proj.PinMaxAttempts,
		PinRemainingAttempts: proj.PinRemainingAttempts,
	}
	if proj.IsBootstrapped {
		resp.KdfParams = &vaultv1.KdfParams{
			Algorithm:   proj.KdfParams.Algorithm,
			MemoryKib:   proj.KdfParams.MemoryKiB,
			Iterations:  proj.KdfParams.Iterations,
			Parallelism: proj.KdfParams.Parallelism,
		}
		resp.PasskeyHints = make([]*vaultv1.PasskeyHint, 0, len(proj.PasskeyHints))
		for _, hint := range proj.PasskeyHints {
			resp.PasskeyHints = append(resp.PasskeyHints, &vaultv1.PasskeyHint{
				CredentialId: hint.CredentialID,
				PrfSalt:      hint.PrfSalt,
			})
		}
	}
	return WriteProto(c, fiber.StatusOK, resp)
}

func (h *VaultHandler) Bootstrap(c fiber.Ctx) error {
	var req vaultv1.BootstrapVaultRequest
	if err := ReadProto(c, &req); err != nil {
		return WriteProtoError(c, err, 0)
	}

	var kdf domain.KdfParams
	if req.KdfParams != nil {
		kdf = domain.KdfParams{
			Algorithm:   req.KdfParams.Algorithm,
			MemoryKiB:   req.KdfParams.MemoryKib,
			Iterations:  req.KdfParams.Iterations,
			Parallelism: req.KdfParams.Parallelism,
		}
	}

	res, err := h.bootstrap.Execute(c.Context(), usecase.BootstrapInput{
		BootstrapToken:    c.Get("X-Bootstrap-Token"),
		VaultID:           req.VaultId,
		KdfParams:         kdf,
		RecoverySalt:      req.RecoverySalt,
		WrappedMkRecovery: req.WrappedMkRecovery,
		AuthKey:           req.AuthKey,
	})
	if err != nil {
		return WriteProtoError(c, err, 0)
	}

	return WriteProto(c, fiber.StatusOK, &vaultv1.BootstrapVaultResponse{
		VaultId:           res.VaultID,
		LatestSyncVersion: res.LatestSyncVersion,
		SessionToken:      res.SessionToken,
		ExpiresAtUnix:     res.ExpiresAt.Unix(),
	})
}
