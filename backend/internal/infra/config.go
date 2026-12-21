package infra

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	DatabaseURL        string
	ServerPort         string
	BootstrapToken     string
	CORSAllowedOrigins string
	SessionTTL         time.Duration
	AuthRateLimitMax   int
	SyncRateLimitMax   int
}

func loadDotEnvIfPresent(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.Trim(strings.TrimSpace(val), `"'`)
		if key != "" && os.Getenv(key) == "" {
			_ = os.Setenv(key, val)
		}
	}
}

func LoadConfig() Config {
	loadDotEnvIfPresent(".env")
	loadDotEnvIfPresent("../.env")

	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		dbURL = "postgres://vault:vault_dev_password@localhost:5433/vault?sslmode=disable"
	}
	port := os.Getenv("SERVER_PORT")
	if port == "" {
		port = "8080"
	}
	cors := os.Getenv("CORS_ALLOWED_ORIGINS")
	if cors == "" {
		cors = "http://localhost:5173"
	}
	authMax := envInt("AUTH_RATE_LIMIT_MAX", 10)
	syncMax := envInt("SYNC_RATE_LIMIT_MAX", 120)
	sessionHours := envInt("SESSION_TTL_HOURS", 12)

	return Config{
		DatabaseURL:        dbURL,
		ServerPort:         port,
		BootstrapToken:     os.Getenv("VAULT_BOOTSTRAP_TOKEN"),
		CORSAllowedOrigins: cors,
		SessionTTL:         time.Duration(sessionHours) * time.Hour,
		AuthRateLimitMax:   authMax,
		SyncRateLimitMax:   syncMax,
	}
}

func envInt(key string, fallback int) int {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v <= 0 {
		return fallback
	}
	return v
}
