package httpadapter

import (
	"errors"
	"strings"

	"github.com/gofiber/fiber/v3"
	"google.golang.org/protobuf/proto"

	"vault/internal/domain"
	vaultv1 "vault/internal/infra/gen/proto/vault/v1"
)

const ContentTypeProtobuf = "application/x-protobuf"

func ReadProto(c fiber.Ctx, dst proto.Message) error {
	ct := strings.ToLower(strings.TrimSpace(c.Get(fiber.HeaderContentType)))
	if ct != "" && !strings.HasPrefix(ct, ContentTypeProtobuf) {
		return domain.ErrInvalidArgument
	}
	body := c.Body()
	if len(body) == 0 {
		return nil
	}
	if err := proto.Unmarshal(body, dst); err != nil {
		return domain.ErrInvalidArgument
	}
	return nil
}

func WriteProto(c fiber.Ctx, status int, msg proto.Message) error {
	b, err := proto.Marshal(msg)
	if err != nil {
		return WriteProtoError(c, err, 0)
	}
	c.Set(fiber.HeaderContentType, ContentTypeProtobuf)
	return c.Status(status).Send(b)
}

func WriteProtoError(c fiber.Ctx, err error, retryAfterSeconds int64) error {
	status := fiber.StatusInternalServerError
	code := vaultv1.ErrorCode_ERROR_CODE_INTERNAL
	message := "internal server error"

	switch {
	case errors.Is(err, domain.ErrInvalidArgument):
		status = fiber.StatusBadRequest
		code = vaultv1.ErrorCode_ERROR_CODE_INVALID_ARGUMENT
		message = err.Error()
	case errors.Is(err, domain.ErrUnauthorized):
		status = fiber.StatusUnauthorized
		code = vaultv1.ErrorCode_ERROR_CODE_UNAUTHORIZED
		message = "unauthorized"
	case errors.Is(err, domain.ErrNotBootstrapped):
		status = fiber.StatusPreconditionFailed
		code = vaultv1.ErrorCode_ERROR_CODE_NOT_BOOTSTRAPPED
		message = "vault not bootstrapped"
	case errors.Is(err, domain.ErrAlreadyBootstrapped):
		status = fiber.StatusConflict
		code = vaultv1.ErrorCode_ERROR_CODE_ALREADY_BOOTSTRAPPED
		message = "vault already bootstrapped"
	case errors.Is(err, domain.ErrRateLimited):
		status = fiber.StatusTooManyRequests
		code = vaultv1.ErrorCode_ERROR_CODE_RATE_LIMITED
		message = "too many requests"
	case errors.Is(err, domain.ErrSyncResetRequired):
		status = fiber.StatusConflict
		code = vaultv1.ErrorCode_ERROR_CODE_SYNC_RESET_REQUIRED
		message = "sync reset required"
	case errors.Is(err, domain.ErrPinWiped):
		status = fiber.StatusUnauthorized
		code = vaultv1.ErrorCode_ERROR_CODE_PIN_WIPED
		message = "PIN disabled after 5 failed attempts. Unlock with your Recovery Key."
	}

	b, marshalErr := proto.Marshal(&vaultv1.ErrorResponse{
		Code:              code,
		Message:           message,
		RetryAfterSeconds: retryAfterSeconds,
	})
	if marshalErr != nil {
		return c.SendStatus(fiber.StatusInternalServerError)
	}
	c.Set(fiber.HeaderContentType, ContentTypeProtobuf)
	return c.Status(status).Send(b)
}
