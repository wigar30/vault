package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v3"

	httpadapter "vault/internal/adapter/http"
	"vault/internal/adapter/repo/postgres"
	"vault/internal/infra"
	"vault/internal/usecase"
)

func main() {
	logger := infra.NewLogger()
	cfg := infra.LoadConfig()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pool, err := infra.NewPostgresPool(ctx, cfg.DatabaseURL)
	if err != nil {
		logger.Error("postgres connection failed", "err", err)
		os.Exit(1)
	}
	defer pool.Close()

	if err := infra.RunMigrations(ctx, pool); err != nil {
		logger.Error("migrations failed", "err", err)
		os.Exit(1)
	}

	txManager := postgres.NewTxManager(pool)
	vaultRepo := postgres.NewVaultRepo(pool)
	passkeyRepo := postgres.NewPasskeyRepo(pool)
	pinRepo := postgres.NewPinRepo(pool)
	sessionRepo := postgres.NewSessionRepo(pool)

	getMetaUC := usecase.NewGetMetaUsecase(vaultRepo, passkeyRepo, pinRepo)
	bootstrapUC := usecase.NewBootstrapVaultUsecase(txManager, cfg.BootstrapToken, cfg.SessionTTL)
	authUC := usecase.NewAuthenticateUsecase(vaultRepo, sessionRepo, cfg.SessionTTL)
	enrollPasskeyUC := usecase.NewEnrollPasskeyUsecase(passkeyRepo)
	authPrfUC := usecase.NewAuthenticatePrfUsecase(passkeyRepo, sessionRepo, cfg.SessionTTL)
	setPinUC := usecase.NewSetPinUsecase(pinRepo)
	authPinUC := usecase.NewAuthenticatePinUsecase(txManager, cfg.SessionTTL)
	logoutUC := usecase.NewLogoutUsecase(sessionRepo)
	pullUC := usecase.NewPullDeltaUsecase(txManager)
	pushUC := usecase.NewPushMutationsUsecase(txManager)

	app := httpadapter.NewApp(httpadapter.RouterDeps{
		CORSAllowedOrigins: cfg.CORSAllowedOrigins,
		AuthRateLimitMax:   cfg.AuthRateLimitMax,
		SyncRateLimitMax:   cfg.SyncRateLimitMax,
		Sessions:           sessionRepo,
		VaultHandler:       httpadapter.NewVaultHandler(getMetaUC, bootstrapUC),
		AuthHandler:        httpadapter.NewAuthHandler(authUC, enrollPasskeyUC, authPrfUC, setPinUC, authPinUC, logoutUC),
		SyncHandler:        httpadapter.NewSyncHandler(pullUC, pushUC),
	})

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		logger.Info("shutting down server")
		_ = app.ShutdownWithTimeout(10 * time.Second)
	}()

	logger.Info("vault backend listening", "port", cfg.ServerPort)
	if err := app.Listen(":"+cfg.ServerPort, fiber.ListenConfig{
		DisableStartupMessage: true,
	}); err != nil {
		logger.Error("server exited", "err", err)
		os.Exit(1)
	}
}
