package httpadapter

import (
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/cors"
	"github.com/gofiber/fiber/v3/middleware/recover"

	"vault/internal/domain"
)

type RouterDeps struct {
	CORSAllowedOrigins string
	AuthRateLimitMax   int
	SyncRateLimitMax   int
	Sessions           domain.SessionRepository
	VaultHandler       *VaultHandler
	AuthHandler        *AuthHandler
	SyncHandler        *SyncHandler
}

func splitOrigins(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func NewApp(deps RouterDeps) *fiber.App {
	app := fiber.New(fiber.Config{
		BodyLimit: 4 * 1024 * 1024,
	})

	app.Use(recover.New())
	app.Use(SecurityHeadersMiddleware())
	app.Use(cors.New(cors.Config{
		AllowOrigins: splitOrigins(deps.CORSAllowedOrigins),
		AllowMethods: []string{"GET", "POST", "OPTIONS"},
		AllowHeaders: []string{"Content-Type", "Authorization", "X-Bootstrap-Token"},
	}))

	app.Get("/healthz", func(c fiber.Ctx) error {
		return c.SendStatus(fiber.StatusOK)
	})

	authLimiter := RateLimitMiddleware(deps.AuthRateLimitMax, time.Minute)
	syncLimiter := RateLimitMiddleware(deps.SyncRateLimitMax, time.Minute)
	authGuard := AuthMiddleware(deps.Sessions)

	api := app.Group("/api/v1")

	api.Get("/vault/meta", deps.VaultHandler.GetMeta)
	api.Post("/vault/bootstrap", authLimiter, deps.VaultHandler.Bootstrap)

	api.Post("/auth/session", authLimiter, deps.AuthHandler.CreateSession)
	api.Post("/auth/session/prf", authLimiter, deps.AuthHandler.CreatePrfSession)
	api.Post("/auth/session/pin", authLimiter, deps.AuthHandler.CreatePinSession)
	api.Post("/auth/pin/set", authGuard, syncLimiter, deps.AuthHandler.SetPin)
	api.Post("/auth/passkey/enroll", authGuard, syncLimiter, deps.AuthHandler.EnrollPasskey)
	api.Post("/auth/logout", authGuard, deps.AuthHandler.Logout)

	api.Post("/sync/pull", authGuard, syncLimiter, deps.SyncHandler.Pull)
	api.Post("/sync/push", authGuard, syncLimiter, deps.SyncHandler.Push)

	return app
}
