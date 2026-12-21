package httpadapter

import (
	"github.com/gofiber/fiber/v3"

	vaultv1 "vault/internal/infra/gen/proto/vault/v1"
	"vault/internal/usecase"
)

type AuthHandler struct {
	auth          *usecase.AuthenticateUsecase
	enrollPasskey *usecase.EnrollPasskeyUsecase
	authPrf       *usecase.AuthenticatePrfUsecase
	setPin        *usecase.SetPinUsecase
	authPin       *usecase.AuthenticatePinUsecase
	logout        *usecase.LogoutUsecase
}

func NewAuthHandler(
	auth *usecase.AuthenticateUsecase,
	enrollPasskey *usecase.EnrollPasskeyUsecase,
	authPrf *usecase.AuthenticatePrfUsecase,
	setPin *usecase.SetPinUsecase,
	authPin *usecase.AuthenticatePinUsecase,
	logout *usecase.LogoutUsecase,
) *AuthHandler {
	return &AuthHandler{
		auth:          auth,
		enrollPasskey: enrollPasskey,
		authPrf:       authPrf,
		setPin:        setPin,
		authPin:       authPin,
		logout:        logout,
	}
}

func (h *AuthHandler) CreateSession(c fiber.Ctx) error {
	var req vaultv1.CreateSessionRequest
	if err := ReadProto(c, &req); err != nil {
		return WriteProtoError(c, err, 0)
	}
	res, err := h.auth.Execute(c.Context(), req.AuthKey)
	if err != nil {
		return WriteProtoError(c, err, 0)
	}
	return WriteProto(c, fiber.StatusOK, &vaultv1.CreateSessionResponse{
		SessionToken:      res.SessionToken,
		ExpiresAtUnix:     res.ExpiresAt.Unix(),
		WrappedMkRecovery: res.WrappedMkRecovery,
	})
}

func (h *AuthHandler) EnrollPasskey(c fiber.Ctx) error {
	var req vaultv1.EnrollPasskeyRequest
	if err := ReadProto(c, &req); err != nil {
		return WriteProtoError(c, err, 0)
	}
	err := h.enrollPasskey.Execute(c.Context(), usecase.EnrollPasskeyInput{
		CredentialID: req.CredentialId,
		PrfSalt:      req.PrfSalt,
		WrappedMkPrf: req.WrappedMkPrf,
		PrfAuthKey:   req.PrfAuthKey,
		Label:        req.Label,
	})
	if err != nil {
		return WriteProtoError(c, err, 0)
	}
	return WriteProto(c, fiber.StatusOK, &vaultv1.EnrollPasskeyResponse{
		Enrolled: true,
	})
}

func (h *AuthHandler) CreatePrfSession(c fiber.Ctx) error {
	var req vaultv1.CreatePrfSessionRequest
	if err := ReadProto(c, &req); err != nil {
		return WriteProtoError(c, err, 0)
	}
	res, err := h.authPrf.Execute(c.Context(), req.CredentialId, req.PrfAuthKey)
	if err != nil {
		return WriteProtoError(c, err, 0)
	}
	return WriteProto(c, fiber.StatusOK, &vaultv1.CreatePrfSessionResponse{
		SessionToken:  res.SessionToken,
		ExpiresAtUnix: res.ExpiresAt.Unix(),
		WrappedMkPrf:  res.WrappedMkPrf,
	})
}

func (h *AuthHandler) SetPin(c fiber.Ctx) error {
	var req vaultv1.SetPinRequest
	if err := ReadProto(c, &req); err != nil {
		return WriteProtoError(c, err, 0)
	}
	err := h.setPin.Execute(c.Context(), usecase.SetPinInput{
		PinSalt:      req.PinSalt,
		WrappedMkPin: req.WrappedMkPin,
		PinAuthKey:   req.PinAuthKey,
	})
	if err != nil {
		return WriteProtoError(c, err, 0)
	}
	return WriteProto(c, fiber.StatusOK, &vaultv1.SetPinResponse{
		Configured: true,
	})
}

func (h *AuthHandler) CreatePinSession(c fiber.Ctx) error {
	var req vaultv1.CreatePinSessionRequest
	if err := ReadProto(c, &req); err != nil {
		return WriteProtoError(c, err, 0)
	}
	res, err := h.authPin.Execute(c.Context(), req.PinAuthKey)
	if err != nil {
		return WriteProtoError(c, err, 0)
	}
	return WriteProto(c, fiber.StatusOK, &vaultv1.CreatePinSessionResponse{
		SessionToken:  res.SessionToken,
		ExpiresAtUnix: res.ExpiresAt.Unix(),
		WrappedMkPin:  res.WrappedMkPin,
	})
}

func (h *AuthHandler) Logout(c fiber.Ctx) error {
	rawToken, _ := c.Locals(localSessionTokenKey).(string)
	revoked, err := h.logout.Execute(c.Context(), rawToken)
	if err != nil {
		return WriteProtoError(c, err, 0)
	}
	return WriteProto(c, fiber.StatusOK, &vaultv1.LogoutResponse{
		Revoked: revoked,
	})
}
