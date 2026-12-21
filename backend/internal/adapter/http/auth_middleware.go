package httpadapter

import (
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"

	"vault/internal/domain"
	"vault/internal/usecase"
)

const localSessionTokenKey = "vault_session_token"

func ExtractBearerToken(c fiber.Ctx) string {
	auth := strings.TrimSpace(c.Get(fiber.HeaderAuthorization))
	if len(auth) < 7 || !strings.EqualFold(auth[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(auth[7:])
}

func AuthMiddleware(sessions domain.SessionRepository) fiber.Handler {
	return func(c fiber.Ctx) error {
		rawToken := ExtractBearerToken(c)
		if rawToken == "" {
			return WriteProtoError(c, domain.ErrUnauthorized, 0)
		}
		tokenHash := usecase.HashSessionToken(rawToken)
		if _, err := sessions.GetActive(c.Context(), tokenHash, time.Now().UTC()); err != nil {
			return WriteProtoError(c, domain.ErrUnauthorized, 0)
		}
		c.Locals(localSessionTokenKey, rawToken)
		return c.Next()
	}
}
