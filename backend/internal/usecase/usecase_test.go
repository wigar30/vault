package usecase

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"vault/internal/domain"
)

type memStore struct {
	meta     *domain.VaultMeta
	passkeys map[string]domain.PasskeyCredential
	pin      *domain.PinCredential
	sessions map[string]domain.AuthSession
	records  map[string]domain.VaultRecord
	syncSeq  int64
}

func newMemStore() *memStore {
	return &memStore{
		passkeys: make(map[string]domain.PasskeyCredential),
		sessions: make(map[string]domain.AuthSession),
		records:  make(map[string]domain.VaultRecord),
	}
}

func (s *memStore) GetMeta(context.Context) (*domain.VaultMeta, error) {
	if s.meta == nil {
		return nil, domain.ErrNotBootstrapped
	}
	cp := *s.meta
	return &cp, nil
}

func (s *memStore) CreateMeta(_ context.Context, meta domain.VaultMeta) error {
	if s.meta != nil {
		return domain.ErrAlreadyBootstrapped
	}
	cp := meta
	s.meta = &cp
	return nil
}

func (s *memStore) UpdateLatestSyncVersion(_ context.Context, sv int64) error {
	if s.meta != nil && sv > s.meta.LatestSyncVersion {
		s.meta.LatestSyncVersion = sv
	}
	return nil
}

func (s *memStore) AdvanceTombstoneFloor(_ context.Context, floor int64) error {
	if s.meta != nil && floor > s.meta.TombstoneFloor {
		s.meta.TombstoneFloor = floor
	}
	return nil
}

func (s *memStore) ListHints(context.Context) ([]domain.PasskeyHint, error) {
	var out []domain.PasskeyHint
	for _, p := range s.passkeys {
		out = append(out, domain.PasskeyHint{CredentialID: p.CredentialID, PrfSalt: p.PrfSalt})
	}
	return out, nil
}

func (s *memStore) GetByCredentialID(_ context.Context, id []byte) (*domain.PasskeyCredential, error) {
	c, ok := s.passkeys[string(id)]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := c
	return &cp, nil
}

func (s *memStore) Save(_ context.Context, c domain.PasskeyCredential) error {
	s.passkeys[string(c.CredentialID)] = c
	return nil
}

func (s *memStore) Create(_ context.Context, sess domain.AuthSession) error {
	s.sessions[string(sess.TokenHash)] = sess
	return nil
}

func (s *memStore) GetActive(_ context.Context, hash []byte, now time.Time) (*domain.AuthSession, error) {
	sess, ok := s.sessions[string(hash)]
	if !ok || sess.RevokedAt != nil || !sess.ExpiresAt.After(now) {
		return nil, domain.ErrUnauthorized
	}
	cp := sess
	return &cp, nil
}

func (s *memStore) Revoke(_ context.Context, hash []byte, revokedAt time.Time) (bool, error) {
	sess, ok := s.sessions[string(hash)]
	if !ok {
		return false, nil
	}
	sess.RevokedAt = &revokedAt
	s.sessions[string(hash)] = sess
	return true, nil
}

func (s *memStore) RevokeAll(_ context.Context, revokedAt time.Time) error {
	for k, sess := range s.sessions {
		if sess.RevokedAt == nil {
			t := revokedAt
			sess.RevokedAt = &t
			s.sessions[k] = sess
		}
	}
	return nil
}

func (s *memStore) Get(context.Context) (*domain.PinCredential, error) {
	if s.pin == nil {
		return nil, domain.ErrNotFound
	}
	cp := *s.pin
	return &cp, nil
}

func (s *memStore) GetForUpdate(ctx context.Context) (*domain.PinCredential, error) {
	return s.Get(ctx)
}

func (s *memStore) Upsert(_ context.Context, cred domain.PinCredential) error {
	cp := cred
	s.pin = &cp
	return nil
}

func (s *memStore) UpdateFailedAttempts(_ context.Context, attempts int32, updatedAt time.Time) error {
	if s.pin == nil {
		return domain.ErrNotFound
	}
	s.pin.FailedAttempts = attempts
	s.pin.UpdatedAt = updatedAt
	return nil
}

func (s *memStore) Delete(context.Context) error {
	s.pin = nil
	return nil
}

func (s *memStore) AcquireSyncWriteLock(context.Context) error { return nil }
func (s *memStore) NextSyncVersion(context.Context) (int64, error) {
	s.syncSeq++
	return s.syncSeq, nil
}
func (s *memStore) GetRecordByID(_ context.Context, id string) (*domain.VaultRecord, error) {
	r, ok := s.records[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := r
	return &cp, nil
}
func (s *memStore) InsertRecord(_ context.Context, r domain.VaultRecord) error {
	s.records[r.ID] = r
	return nil
}
func (s *memStore) UpdateRecord(_ context.Context, r domain.VaultRecord) error {
	s.records[r.ID] = r
	return nil
}
func (s *memStore) PullRecords(context.Context, domain.PullParams, int) ([]domain.VaultRecord, error) {
	return nil, nil
}
func (s *memStore) PruneExpiredTombstones(context.Context, time.Time) (int64, int64, error) {
	return 0, 0, nil
}

type memTx struct{ s *memStore }

func (t *memTx) repos() domain.TxRepos {
	return domain.TxRepos{Vault: t.s, Passkeys: t.s, Pin: t.s, Sessions: t.s, Sync: t.s}
}
func (t *memTx) WithinTx(ctx context.Context, fn func(context.Context, domain.TxRepos) error) error {
	return fn(ctx, t.repos())
}
func (t *memTx) WithinReadOnlyRepeatableReadTx(ctx context.Context, fn func(context.Context, domain.TxRepos) error) error {
	return fn(ctx, t.repos())
}

func TestBootstrapAndConstantTimeAuth(t *testing.T) {
	store := newMemStore()
	tx := &memTx{s: store}
	authKey := bytes.Repeat([]byte{0x42}, 32)
	wrongKey := bytes.Repeat([]byte{0x99}, 32)
	salt := bytes.Repeat([]byte{0x11}, 16)
	wrapped := bytes.Repeat([]byte{0x22}, 60)

	bootUC := NewBootstrapVaultUsecase(tx, "secret-token", time.Hour)
	_, err := bootUC.Execute(context.Background(), BootstrapInput{
		BootstrapToken:    "wrong-token",
		VaultID:           "01950f3c-4e1a-7b88-9c10-2a44f1234567",
		KdfParams:         domain.KdfParams{Algorithm: "argon2id", MemoryKiB: 65536, Iterations: 3, Parallelism: 1},
		RecoverySalt:      salt,
		WrappedMkRecovery: wrapped,
		AuthKey:           authKey,
	})
	if !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for bad bootstrap token, got %v", err)
	}

	res, err := bootUC.Execute(context.Background(), BootstrapInput{
		BootstrapToken:    "secret-token",
		VaultID:           "01950f3c-4e1a-7b88-9c10-2a44f1234567",
		KdfParams:         domain.KdfParams{Algorithm: "argon2id", MemoryKiB: 65536, Iterations: 3, Parallelism: 1},
		RecoverySalt:      salt,
		WrappedMkRecovery: wrapped,
		AuthKey:           authKey,
	})
	if err != nil {
		t.Fatalf("bootstrap failed: %v", err)
	}
	if res.SessionToken == "" {
		t.Fatal("expected non-empty session token")
	}

	// Second bootstrap must fail permanently.
	_, err = bootUC.Execute(context.Background(), BootstrapInput{
		BootstrapToken:    "secret-token",
		VaultID:           "01950f3c-4e1a-7b88-9c10-2a44f1234567",
		KdfParams:         domain.KdfParams{Algorithm: "argon2id", MemoryKiB: 65536, Iterations: 3, Parallelism: 1},
		RecoverySalt:      salt,
		WrappedMkRecovery: wrapped,
		AuthKey:           authKey,
	})
	if !errors.Is(err, domain.ErrAlreadyBootstrapped) {
		t.Fatalf("expected ErrAlreadyBootstrapped, got %v", err)
	}

	authUC := NewAuthenticateUsecase(store, store, time.Hour)
	if _, err := authUC.Execute(context.Background(), wrongKey); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong auth key, got %v", err)
	}
	authRes, err := authUC.Execute(context.Background(), authKey)
	if err != nil {
		t.Fatalf("auth failed: %v", err)
	}
	if !bytes.Equal(authRes.WrappedMkRecovery, wrapped) {
		t.Fatal("expected wrapped MK returned post-auth")
	}
}

func TestPinSetAuthAndFiveAttemptWipe(t *testing.T) {
	store := newMemStore()
	tx := &memTx{s: store}
	pinSalt := bytes.Repeat([]byte{0x12}, 16)
	wrappedPin := bytes.Repeat([]byte{0x34}, 60)
	pinAuthKey := bytes.Repeat([]byte{0x56}, 32)
	wrongPinAuthKey := bytes.Repeat([]byte{0x78}, 32)

	// Create an existing session to verify RevokeAll on wipe.
	activeHash := sha256Bytes([]byte("active-token"))
	_ = store.Create(context.Background(), domain.AuthSession{
		TokenHash: activeHash,
		ExpiresAt: time.Now().Add(time.Hour),
		CreatedAt: time.Now(),
	})

	setUC := NewSetPinUsecase(store)
	if err := setUC.Execute(context.Background(), SetPinInput{
		PinSalt:      pinSalt,
		WrappedMkPin: wrappedPin,
		PinAuthKey:   pinAuthKey,
	}); err != nil {
		t.Fatalf("set pin failed: %v", err)
	}

	authPinUC := NewAuthenticatePinUsecase(tx, time.Hour)

	// Attempts 1..4 wrong -> ErrUnauthorized with remaining count decrementing
	for i := 1; i <= 4; i++ {
		_, err := authPinUC.Execute(context.Background(), wrongPinAuthKey)
		if !errors.Is(err, domain.ErrUnauthorized) {
			t.Fatalf("attempt %d: expected ErrUnauthorized, got %v", i, err)
		}
		if store.pin == nil || store.pin.FailedAttempts != int32(i) {
			t.Fatalf("attempt %d: expected failed_attempts=%d, got %+v", i, i, store.pin)
		}
	}

	// Attempt 5 wrong -> WIPES pin_credentials AND revokes sessions -> ErrPinWiped
	_, err := authPinUC.Execute(context.Background(), wrongPinAuthKey)
	if !errors.Is(err, domain.ErrPinWiped) {
		t.Fatalf("attempt 5: expected ErrPinWiped, got %v", err)
	}
	if store.pin != nil {
		t.Fatal("expected pin_credentials deleted on 5th failed attempt")
	}
	if _, err := store.GetActive(context.Background(), activeHash, time.Now()); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected existing sessions revoked on PIN wipe, got %v", err)
	}
}
