package httpadapter

import (
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/limiter"

	"vault/internal/domain"
)

func RateLimitMiddleware(maxRequests int, expiration time.Duration) fiber.Handler {
	if maxRequests <= 0 {
		maxRequests = 10
	}
	if expiration <= 0 {
		expiration = time.Minute
	}
	return limiter.New(limiter.Config{
		Max:        maxRequests,
		Expiration: expiration,
		LimitReached: func(c fiber.Ctx) error {
			return WriteProtoError(c, domain.ErrRateLimited, int64(expiration.Seconds()))
		},
	})
}
