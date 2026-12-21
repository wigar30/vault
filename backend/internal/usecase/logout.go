package usecase

import (
	"context"
	"time"

	"vault/internal/domain"
)

type LogoutUsecase struct {
	sessions domain.SessionRepository
	nowFn    func() time.Time
}

func NewLogoutUsecase(sessions domain.SessionRepository) *LogoutUsecase {
	return &LogoutUsecase{
		sessions: sessions,
		nowFn:    time.Now,
	}
}

func (u *LogoutUsecase) Execute(ctx context.Context, rawToken string) (bool, error) {
	if rawToken == "" {
		return false, domain.ErrUnauthorized
	}
	return u.sessions.Revoke(ctx, sha256Bytes([]byte(rawToken)), u.nowFn().UTC())
}

func HashSessionToken(rawToken string) []byte {
	return sha256Bytes([]byte(rawToken))
}
